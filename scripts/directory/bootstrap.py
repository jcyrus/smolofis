#!/usr/bin/env python3
"""Prepare, validate, manage and snapshot the appliance's native AD directory."""
import argparse
import contextlib
import fcntl
import gc
import hashlib
import inspect
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit
import uuid

sys.dont_write_bytecode = True
ROOT = Path('/var/lib/smolofis')
BASE = ROOT / 'directory'
PLAN = Path('/etc/smolofis/directory-plan.json')
STATE = BASE / 'bootstrap-state.json'
LOCK = ROOT / '.directory-bootstrap.lock'
TLS = Path('/etc/smolofis/directory-tls')
RECOVERY = ROOT / '.directory-recovery'
MANAGED_ACCOUNT = 'SmolOfis-managed office account'
MANAGED_GROUPS = Path('/etc/smolofis/managed-groups.json')
DIRECTORY_UNIT = 'smolofis-directory.service'
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(value) for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_plan(plan):
    required = {'version', 'dns_domain', 'short_domain', 'hostname', 'address', 'forwarder'}
    require(isinstance(plan, dict) and required <= set(plan) <= required | {'bind_loopback'}, 'Plan fields must be explicit')
    require(type(plan['version']) is int and plan['version'] == 1, 'Unsupported plan version')
    require(type(plan.get('bind_loopback', True)) is bool, 'bind_loopback must be a boolean')
    domain, short, host = plan['dns_domain'], plan['short_domain'], plan['hostname']
    require(isinstance(domain, str) and 1 < len(domain) <= 253 and domain == domain.lower(), 'Invalid DNS domain')
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    require(len(domain.split('.')) >= 2 and all(re.fullmatch(label, value) for value in domain.split('.')) and not domain.endswith('.local'), 'Use an explicit DNS domain separate from mDNS')
    require(isinstance(short, str) and re.fullmatch(r'[A-Z][A-Z0-9-]{0,14}', short) and not short.endswith('-'), 'Invalid short domain')
    require(isinstance(host, str) and len(host) <= 15 and re.fullmatch(label, host) and host.upper() != short, 'DC name must differ from the short domain')
    require(isinstance(plan['address'], str), 'IPv4 address required')
    address = ipaddress.IPv4Address(plan['address'])
    require(any(address in network for network in PRIVATE_NETWORKS), 'Private unicast IPv4 address required')
    forwarder = plan['forwarder']
    if forwarder is not None:
        require(isinstance(forwarder, str), 'Invalid DNS forwarder')
        ip = ipaddress.IPv4Address(forwarder)
        require(not ip.is_unspecified and not ip.is_multicast and not ip.is_loopback and not ip.is_link_local and ip != address, 'Invalid or self-referential DNS forwarder')
    return dict(plan)

def directory_interfaces(plan):
    address = plan['address'] + '/32'
    return ['lo', address] if plan.get('bind_loopback', True) else [address]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def trusted(path, directory=False, private=False):
    require(path.is_absolute(), 'Absolute trusted path required')
    for current in (path, *path.parents):
        info = current.lstat()
        require((stat.S_ISDIR(info.st_mode) if current != path or directory else stat.S_ISREG(info.st_mode))
                and info.st_uid == 0 and info.st_mode & 0o022 == 0, 'Untrusted path')
        if current == path and not directory:
            require(info.st_nlink == 1, 'Linked control file')
    if private:
        require(stat.S_IMODE(path.stat().st_mode) == (0o700 if directory else 0o600), 'Owner-only path required')


def read_json(path, limit=65536, private=False):
    trusted(path, private=private)
    with path.open('rb') as stream:
        contents = stream.read(limit + 1)
    require(len(contents) <= limit, 'Control file too large')
    return json.loads(contents, object_pairs_hook=unique_object)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def exclusive(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


def save_state(value):
    path = BASE / ('.bootstrap-state-' + secrets.token_hex(8))
    exclusive(path, (json.dumps(value, sort_keys=True) + '\n').encode())
    os.replace(path, STATE)
    sync_directory(BASE)


def machine_digest():
    path = Path('/etc/machine-id')
    trusted(path)
    with path.open() as stream:
        value = stream.read(130).strip()
    require(re.fullmatch('[a-f0-9]{32}', value) and value != '0' * 32, 'Initialized machine identity required')
    return hashlib.sha256(value.encode()).hexdigest()


def plan_digest(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


@contextlib.contextmanager
def lock(create, *, recovery=False, runtime=False):
    if create:
        try:
            exclusive(LOCK, b'')
        except FileExistsError:
            pass
    trusted(LOCK, private=True)
    descriptor = os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(info.st_ino == LOCK.stat().st_ino and info.st_nlink == 1, 'Lock changed while opening')
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not recovery and os.path.lexists(RECOVERY):
            require(runtime and not os.path.lexists(RECOVERY / 'incomplete'), 'Directory recovery in progress')
        yield
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def private_log():
    path = BASE / 'provision.log'
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    saved = (os.dup(1), os.dup(2))
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.dup2(descriptor, 1)
        os.dup2(descriptor, 2)
        yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.fsync(descriptor)
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        for value in (*saved, descriptor):
            os.close(value)


def samba_api():
    from samba.auth import system_session
    from samba.provision import provision
    import samba
    require(samba.version.startswith('4.22.'), 'This candidate requires the validated Samba 4.22 API')
    required = {'targetdir', 'adminpass', 'skip_sysvolacl', 'use_rfc2307', 'dns_backend'}
    require(required <= set(inspect.signature(provision).parameters), 'Unsupported Samba API')
    return provision, system_session


def set_password_ages(samdb):
    # Samba's defaults expire every password after 42 days, including the
    # console's own reader account, and stop people replacing a password they
    # were given until the next day. AD stores "never expires" as the minimum
    # 64-bit value.
    ages = {'minPwdAge': '0', 'maxPwdAge': str(-2**63)}
    samdb.modify_ldif(f'dn: {samdb.domain_dn()}\nchangetype: modify\n'
                      + ''.join(f'replace: {name}\n{name}: {value}\n-\n' for name, value in ages.items()))
    entry = samdb.search(base=samdb.domain_dn(), scope=0, attrs=list(ages))[0]
    require(all(str(entry[name][0]) == value for name, value in ages.items()), 'Unexpected password age policy')


def provision_domain(plan, password, api):
    import ldb
    from samba.param import LoadParm
    provision, system_session = api
    logger = logging.getLogger('smolofis.directory.bootstrap')
    logger.addHandler(logging.StreamHandler(sys.stderr))
    logger.setLevel(logging.INFO)
    lp = LoadParm()
    lp.set('interfaces', ' '.join(directory_interfaces(plan)))
    lp.set('bind interfaces only', 'yes')
    lp.set('old password allowed period', '0')
    result = provision(logger, system_session(), targetdir=str(BASE / 'domain'),
                       realm=plan['dns_domain'].upper(), domain=plan['short_domain'],
                       hostname=plan['hostname'], hostip=plan['address'],
                       adminpass=password, serverrole='active directory domain controller',
                       dns_backend='SAMBA_INTERNAL', dns_forwarder=plan['forwarder'],
                       use_rfc2307=True, skip_sysvolacl=False, lp=lp)
    require(result.lp.get('bind interfaces only') and result.lp.get('old password allowed period') == 0, 'Unsafe provisioned service policy')
    require(set(result.lp.get('interfaces')) == set(directory_interfaces(plan)), 'Unexpected directory interfaces')
    set_password_ages(result.samdb)
    entries = result.samdb.search(base=result.samdb.domain_dn(), scope=ldb.SCOPE_BASE, attrs=['objectGUID'])
    require(len(entries) == 1, 'Provisioned domain identity missing')
    return {'domain_sid': str(result.samdb.get_domain_sid()),
            'domain_guid': str(uuid.UUID(bytes_le=bytes(entries[0]['objectGUID'][0])))}


def sync_tree():
    for path in sorted(BASE.rglob('*')):
        if path.is_symlink():
            require(path.resolve().is_relative_to(BASE), 'Provisioned path escapes its data tree')
        elif path.is_file():
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        else:
            require(path.is_dir(), 'Unexpected provisioned file type')
    for path in sorted((path for path in BASE.rglob('*') if path.is_dir() and not path.is_symlink()), key=lambda value: len(value.parts), reverse=True):
        sync_directory(path)
    sync_directory(BASE)
    sync_directory(ROOT)


def status_unlocked(plan):
    trusted(BASE, directory=True, private=True)
    state = read_json(STATE, limit=4096, private=True)
    require(set(state) <= {'schema', 'operation_id', 'machine_digest', 'plan_digest', 'phase', 'domain_sid', 'domain_guid'}
            and type(state.get('schema')) is int and state.get('schema') == 1 and re.fullmatch('[a-f0-9]{64}', state.get('operation_id', ''))
            and state.get('phase') in ('preparing', 'failed', 'prepared'), 'Invalid bootstrap state')
    require(state['machine_digest'] == machine_digest(), 'Bootstrap belongs to a different appliance')
    require(state['plan_digest'] == plan_digest(plan), 'Bootstrap plan differs; inspect existing data before continuing')
    if state['phase'] == 'prepared':
        require(re.fullmatch(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+', state.get('domain_sid', '')), 'Invalid prepared domain SID')
        uuid.UUID(state['domain_guid'])
        trusted(BASE / 'bootstrap-admin.secret', private=True)
        for name in ('domain/private/sam.ldb', 'domain/etc/smb.conf', 'bootstrap-admin.secret'):
            path = BASE / name
            require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, 'Prepared artifact missing')
    return state


def prepare(plan):
    api = samba_api()  # Package/API and device validation precede persistent writes.
    device = machine_digest()
    with lock(create=True):
        if BASE.exists() or BASE.is_symlink():
            state = status_unlocked(plan)
            require(state['phase'] == 'prepared', 'Incomplete bootstrap retained; automatic replay is refused')
            return state
        BASE.mkdir(mode=0o700)
        sync_directory(ROOT)
        state = {'schema': 1, 'operation_id': secrets.token_hex(32), 'machine_digest': device,
                 'plan_digest': plan_digest(plan), 'phase': 'preparing'}
        save_state(state)
        try:
            password = secrets.token_urlsafe(32) + 'Aa1!'
            exclusive(BASE / 'bootstrap-admin.secret', password.encode() + b'\n')
            with private_log():
                identity = provision_domain(plan, password, api)
                del password
                gc.collect()
            sync_tree()
            state.update(identity, phase='prepared')
            save_state(state)
        except Exception:
            state['phase'] = 'failed'
            save_state(state)
            raise RuntimeError('Directory preparation failed; protected data retained, automatic retry refused') from None
        return state


def summary(state):
    return {'schema': 1, 'operation_id': state['operation_id'],
            'phase': 'interrupted' if state['phase'] == 'preparing' else state['phase'],
            'service_started_by_command': False, 'dns_changed_by_command': False}


def directory_running():
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--property=ActiveState', '--value', DIRECTORY_UNIT],
                            check=True, capture_output=True, text=True, timeout=10)
    state = result.stdout.strip()
    if state in ('active', 'inactive'):
        return state == 'active'
    # Samba AD can exit 127 on SIGTERM, including a prior operator stop.
    # Recognize the stopped process without clearing systemd's failure record.
    if state == 'failed':
        expected = {'ActiveState': 'failed', 'Result': 'exit-code', 'ExecMainCode': '1',
                    'ExecMainStatus': '127', 'MainPID': '0', 'ControlPID': '0'}
        result = subprocess.run(['/usr/bin/systemctl', 'show', '--property=' + ','.join(expected),
                                 DIRECTORY_UNIT], capture_output=True, text=True, check=True, timeout=10)
        properties = dict(line.split('=', 1) for line in result.stdout.splitlines())
        if properties == expected:
            print('Directory is stopped with Samba exit 127. Check its journal if unexpected.', file=sys.stderr)
            return False
    raise ValueError('Directory service state is uncertain')


def snapshot_paths(plan, running):
    require(status_unlocked(plan)['phase'] == 'prepared', 'Directory is incomplete')
    trusted(BASE / 'domain/etc/smb.conf')
    trusted(BASE / 'domain/private/sam.ldb')
    paths = [BASE, PLAN]
    if running or os.path.lexists(TLS):
        trusted(TLS, directory=True, private=True)
        for name in ('ca.pem', 'cert.pem', 'key.pem'):
            trusted(TLS / name, private=True)
        paths.append(TLS)
    if os.path.lexists(MANAGED_GROUPS):
        trusted(MANAGED_GROUPS)
        paths.append(MANAGED_GROUPS)
    return paths


def archive_directory(plan):
    # stdout must be a newly created private file in the backup staging tree.
    target = os.fstat(1)
    require(stat.S_ISREG(target.st_mode) and target.st_uid == 0 and target.st_nlink == 1
            and target.st_size == 0 and stat.S_IMODE(target.st_mode) == 0o600, 'Unsafe archive output')

    def interrupted(*_):
        raise InterruptedError('Directory backup interrupted')

    restart = False
    stage = 'acquiring the directory lock'
    handlers = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        # Preparation, account writes and the unit's start preflight take this lock too.
        with lock(create=False):
            stage = 'checking the service and prepared directory'
            running = directory_running()
            paths = snapshot_paths(plan, running)
            if running:
                stage = 'stopping the directory service'
                restart = True
                subprocess.run(['/usr/bin/systemctl', 'stop', DIRECTORY_UNIT],
                               check=True, stdout=subprocess.DEVNULL, timeout=150)
            stage = 'confirming directory shutdown'
            require(not directory_running(), 'Directory is still running')
            stage = 'writing the offline directory archive'
            subprocess.run(['/usr/bin/tar', '--numeric-owner', '--acls', '--xattrs', '--xattrs-include=*',
                            '-czf', '-', '-C', '/', '--', *(str(path.relative_to('/')) for path in paths)],
                           check=True)
    except Exception as error:
        print(f'Directory backup failed while {stage} ({type(error).__name__}).', file=sys.stderr)
        raise
    finally:
        # ExecStartPre needs the directory lock. Release it before restarting.
        for sig in handlers:
            signal.signal(sig, signal.SIG_IGN)
        try:
            if restart:
                subprocess.run(['/usr/bin/systemctl', 'start', DIRECTORY_UNIT],
                               check=True, stdout=subprocess.DEVNULL, timeout=150)
                require(directory_running(), 'Directory did not restart')
        except Exception:
            print('Directory restart failed. Check smolofis-directory.service immediately.', file=sys.stderr)
            raise
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)


def check_runtime(plan):
    from samba.param import LoadParm

    samba_api()
    with lock(create=False, runtime=True):
        require(status_unlocked(plan)['phase'] == 'prepared', 'Prepare the office directory first')
    config = BASE / 'domain/etc/smb.conf'
    trusted(config)
    settings = LoadParm()
    settings.load(str(config))
    require(settings.get('bind interfaces only')
            and set(settings.get('interfaces')) == set(directory_interfaces(plan))
            and settings.get('server role') == 'active directory domain controller',
            'Directory configuration differs from the prepared service policy')

    addresses = subprocess.run(['/usr/sbin/ip', '-j', '-4', 'addr', 'show', 'up', 'scope', 'global'],
                               capture_output=True, check=True, timeout=5)
    matches = [address for interface in json.loads(addresses.stdout) for address in interface['addr_info']
               if address.get('local') == plan['address']]
    require(len(matches) == 1, 'The planned directory address must be assigned to one active interface')

    check_tls(plan, TLS)


def check_tls(plan, tls):
    trusted(tls, directory=True, private=True)
    for name in ('ca.pem', 'cert.pem', 'key.pem'):
        trusted(tls / name, private=True)
    name = f"{plan['hostname']}.{plan['dns_domain']}"
    subprocess.run(['/usr/bin/openssl', 'verify', '-x509_strict', '-no-CApath', '-no-CAstore', '-CAfile', str(tls / 'ca.pem'),
                    '-purpose', 'sslserver', '-verify_hostname', name, str(tls / 'cert.pem')],
                   capture_output=True, check=True, timeout=5)
    # Loading the pair also checks that the unencrypted key matches the leaf.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / 'cert.pem', tls / 'key.pem', password='')


def probe_runtime(plan):
    import dns.exception
    import dns.message
    import dns.query
    import dns.rdatatype

    name = f"{plan['hostname']}.{plan['dns_domain']}"
    context = ssl.create_default_context(cafile=str(TLS / 'ca.pem'))
    context.hostname_checks_common_name = False
    service_request = dns.message.make_query(f"_ldap._tcp.{plan['dns_domain']}.", 'SRV')
    address_request = dns.message.make_query(name + '.', 'A')
    deadline = time.monotonic() + 90
    step = 'LDAPS'
    failure = ''
    while time.monotonic() < deadline:
        try:
            step = 'LDAPS'
            with socket.create_connection((plan['address'], 636), timeout=2) as connection:
                with context.wrap_socket(connection, server_hostname=name):
                    pass
            step = 'DNS'
            for query in (dns.query.udp, dns.query.tcp):
                service = query(service_request, plan['address'], timeout=2)
                require(any(record.port == 389 and record.target.to_text().lower() == name + '.'
                            for data in service.answer if data.rdtype == dns.rdatatype.SRV for record in data),
                        'Directory DNS is missing its LDAP service record')
                address = query(address_request, plan['address'], timeout=2)
                require({record.address for data in address.answer if data.rdtype == dns.rdatatype.A for record in data}
                        == {plan['address']}, 'Directory DNS advertises an unexpected address')
            return 0
        except ssl.SSLCertVerificationError as error:
            failure = error.verify_message
            time.sleep(1)
        except (OSError, ValueError, dns.exception.DNSException) as error:
            failure = type(error).__name__
            time.sleep(1)
    print(f'Directory {step} did not become ready at the planned address ({failure}).', file=sys.stderr)
    return 1


def offboarding_identity(domain, username, guid, domain_sid, short_domain):
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    guid_filter = ldb.binary_encode(bytes.fromhex(guid))
    entries = domain.search(
        base=domain.domain_dn(), scope=ldb.SCOPE_SUBTREE,
        expression=f'(&(objectClass=user)(objectGUID={guid_filter}))',
        attrs=['sAMAccountName', 'userAccountControl', 'objectSid', 'description'],
    )
    require(len(entries) == 1, 'Directory target no longer exists')
    entry = entries[0]
    require(list(entry.get('sAMAccountName', [])) == [username.encode()]
            and list(entry.get('userAccountControl', [])) == [b'514']
            and list(entry.get('description', [])) == [MANAGED_ACCOUNT.encode()],
            'Directory target is no longer the disabled managed account')
    sid = str(ndr_unpack(security.dom_sid, entry['objectSid'][0]))
    actual_domain_sid, rid = sid.rsplit('-', 1)
    require(actual_domain_sid == domain_sid and int(rid) >= 1000,
            'Directory target has an unexpected SID')
    return {'sid': sid, 'domain': short_domain}


def change_account(plan, action):
    import ldb
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB

    body = sys.stdin.buffer.read(1025)
    require(len(body) <= 1024, 'Account request too large')
    request = json.loads(body, object_pairs_hook=unique_object)
    creates = action == 'account-create'
    group_change = action in ('group-add', 'group-remove')
    fields = {'username'}
    if not group_change and action not in ('account-disable', 'offboarding-check'):
        fields.add('password')
    if group_change:
        fields.add('group')
    if not creates:
        fields.add('guid')
    require(isinstance(request, dict) and set(request) == fields, 'Invalid account request')
    username, password = request['username'], request.get('password')
    require(isinstance(username, str) and re.fullmatch('[A-Za-z0-9_.-]{1,64}', username), 'Invalid account name')
    if 'password' in fields:
        require(isinstance(password, str) and 0 < len(password.encode()) <= 128
                and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in password), 'Invalid password')
    if not creates:
        require(isinstance(request['guid'], str) and re.fullmatch('[a-fA-F0-9]{32}', request['guid']), 'Invalid account GUID')
    group = request.get('group')
    if group_change:
        require(isinstance(group, dict) and set(group) == {'guid', 'name'}
                and isinstance(group['guid'], str) and re.fullmatch('[a-fA-F0-9]{32}', group['guid'])
                and isinstance(group['name'], str) and 0 < len(group['name'].encode()) <= 128
                and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in group['name']), 'Invalid group target')
    directory = read_json(Path('/etc/smolofis/panel-auth.json'))['directory']
    endpoint = urlsplit(directory['url'])
    require(directory['realm'].upper() == plan['dns_domain'].upper()
            and endpoint.scheme == 'ldaps' and endpoint.port in (None, 636)
            and endpoint.hostname == f"{plan['hostname']}.{plan['dns_domain']}",
            'Console directory must be the local office domain')
    subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', 'smolofis-directory.service'], check=True, timeout=2)
    samba_api()
    with lock(create=False):
        state = status_unlocked(plan)
        require(state['phase'] == 'prepared', 'Prepare the directory first')
        config = BASE / 'domain/etc/smb.conf'
        database = BASE / 'domain/private/sam.ldb'
        trusted(config)
        trusted(database)
        settings = LoadParm()
        settings.load(str(config))
        domain = SamDB(url=str(database), session_info=system_session(), lp=settings)
        require(str(domain.get_domain_sid()) == state['domain_sid'], 'Wrong directory database')
        if action == 'offboarding-check':
            print(json.dumps(offboarding_identity(domain, username, request['guid'],
                                                   state['domain_sid'], plan['short_domain'])))
            return 0
        try:
            if not creates:
                return change_managed_account(domain, directory, request['guid'], username, password, action, group)
            if domain.search(base=domain.domain_dn(), scope=ldb.SCOPE_SUBTREE,
                             expression=f'(sAMAccountName={ldb.binary_encode(username)})', attrs=['1.1']):
                return 3
            domain.newuser(username, password, description=MANAGED_ACCOUNT)
        except ldb.LdbError as error:
            if creates and error.args[0] == ldb.ERR_ENTRY_ALREADY_EXISTS:
                return 3
            if error.args[0] == ldb.ERR_CONSTRAINT_VIOLATION:
                return 4
            raise
    return 0


def managed_group_ids():
    try:
        values = read_json(MANAGED_GROUPS, limit=4096)
    except FileNotFoundError:
        return set()
    require(isinstance(values, list) and len(values) <= 64
            and all(isinstance(value, str) and re.fullmatch('[a-f0-9]{32}', value) for value in values)
            and len(set(values)) == len(values), 'Invalid managed group policy')
    return set(values)


def ordinary_group(domain, entry, allowed, console_admin_dn):
    import ldb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack
    sid = str(ndr_unpack(security.dom_sid, entry['objectSid'][0]))
    domain_sid, rid = sid.rsplit('-', 1)
    return (bytes(entry['objectGUID'][0]).hex() in allowed
            and domain_sid == str(domain.get_domain_sid()) and int(rid) >= 1000
            and entry.dn != ldb.Dn(domain, console_admin_dn)
            and list(entry.get('groupType', [])) == [b'-2147483646']
            and not any(entry.get(attr) for attr in ('memberOf', 'adminCount', 'sIDHistory'))
            and not any(attr.lower().startswith('memberof;') for attr in entry.keys())
            and list(entry.get('isCriticalSystemObject', [])) != [b'TRUE'])


def change_managed_account(domain, directory, guid, username, password, action, group):
    import ldb
    from samba import dsdb
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    selector = f'(&(objectClass=user)(objectGUID={ldb.binary_encode(bytes.fromhex(guid))}))'
    domain.transaction_start()
    try:
        entries = domain.search(base=domain.domain_dn(), scope=ldb.SCOPE_SUBTREE,
                                expression=selector, attrs=['sAMAccountName', 'description', 'objectSid',
                                    'userAccountControl', 'primaryGroupID', 'memberOf', 'adminCount',
                                    'sIDHistory', 'servicePrincipalName', 'isCriticalSystemObject'])
        entry = entries[0] if len(entries) == 1 else None
        users = ldb.Dn(domain, str(domain.get_wellknown_dn(domain.get_default_basedn(), dsdb.DS_GUID_USERS_CONTAINER)))
        allowed_flags = ([b'512'], [b'514']) if action == 'account-disable' else ([b'512'],)
        if (entry is None or entry.dn.parent() != users or entry.dn == ldb.Dn(domain, directory['reader_dn'])
                or list(entry.get('sAMAccountName', [])) != [username.encode()]
                or list(entry.get('description', [])) != [MANAGED_ACCOUNT.encode()]
                or list(entry.get('userAccountControl', [])) not in allowed_flags
                or list(entry.get('primaryGroupID', [])) != [b'513']
                or any(entry.get(name) for name in ('adminCount', 'sIDHistory', 'servicePrincipalName'))
                or any(attr.lower().startswith('memberof;') for attr in entry.keys())
                or list(entry.get('isCriticalSystemObject', [])) == [b'TRUE']
                or int(str(ndr_unpack(security.dom_sid, entry['objectSid'][0])).rsplit('-', 1)[1]) < 1000):
            domain.transaction_cancel()
            return 5
        direct_groups = [ldb.Dn(domain, value.decode()) for value in entry.get('memberOf', [])]
        if direct_groups or group is not None:
            allowed = managed_group_ids()
            attrs = ['sAMAccountName', 'objectGUID', 'objectSid', 'groupType', 'memberOf',
                     'adminCount', 'sIDHistory', 'isCriticalSystemObject']
            for dn in direct_groups:
                matches = domain.search(base=dn, scope=ldb.SCOPE_BASE, expression='(objectClass=group)', attrs=attrs)
                if len(matches) != 1 or not ordinary_group(domain, matches[0], allowed, directory['admin_group_dn']):
                    domain.transaction_cancel()
                    return 5
            if group is not None:
                guid_filter = ldb.binary_encode(bytes.fromhex(group['guid']))
                matches = domain.search(base=domain.domain_dn(), scope=ldb.SCOPE_SUBTREE,
                                        expression=f'(&(objectClass=group)(objectGUID={guid_filter}))', attrs=attrs)
                if (len(matches) != 1 or not ordinary_group(domain, matches[0], allowed, directory['admin_group_dn'])
                        or list(matches[0].get('sAMAccountName', [])) != [group['name'].encode()]):
                    domain.transaction_cancel()
                    return 5
                group_dn = matches[0].dn
                adding = action == 'group-add'
                if adding != (group_dn in direct_groups):
                    change = ldb.Message()
                    change.dn = group_dn
                    flags = ldb.FLAG_MOD_ADD if adding else ldb.FLAG_MOD_DELETE
                    change['member'] = ldb.MessageElement([str(entry.dn)], flags, 'member')
                    domain.modify(change)
        if action == 'account-disable':
            domain.disable_account(selector)
        elif action == 'account-reset':
            domain.setpassword(selector, password, False)
    except Exception:
        domain.transaction_cancel()
        raise
    domain.transaction_commit()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    restore = sys.argv[1:2] in (['restore-directory'], ['office-restore'])
    parser.add_argument('command', choices=('prepare', 'status', 'backup', 'restore-directory', 'verify-snapshot', 'office-backup', 'office-restore', 'office-vault', 'sample-backup-health', 'backup-alert', 'runtime-check', 'runtime-probe', 'account-create', 'account-reset', 'account-disable', 'group-add', 'group-remove', 'offboarding-check'))
    if restore:
        parser.add_argument('name')
        parser.add_argument('--yes', action='store_true', required=True)
    if sys.argv[1:2] == ['office-vault']:
        parser.add_argument('vault_args', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Local root access required')
    os.umask(0o077)
    trusted(Path('/etc/smolofis-release'))
    trusted(ROOT, directory=True)
    filesystem = subprocess.run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '--mountpoint', str(ROOT)], capture_output=True, text=True, timeout=5, check=True).stdout.strip()
    require(filesystem in ('ext4', 'xfs', 'btrfs'), 'Validated native ACL-capable data filesystem required')
    if args.command == 'backup-alert':
        sys.path.insert(0, '/usr/local/lib/smolofis')
        import office_alerts
        return office_alerts.execute(sys.modules[__name__])
    if args.command == 'sample-backup-health':
        sys.path.insert(0, '/usr/local/lib/smolofis')
        import office_alerts
        import office_schedule
        office_schedule.publish_health(sys.modules[__name__])
        office_alerts.publish_health(sys.modules[__name__])
        return 0
    if args.command == 'office-vault':
        sys.path.insert(0, '/usr/local/lib/smolofis')
        import office_vault
        return office_vault.execute(sys.modules[__name__], args.vault_args) or 0
    plan = validate_plan(read_json(PLAN))
    if args.command in ('office-backup', 'office-restore'):
        sys.path.insert(0, '/usr/local/lib/smolofis')
        import office_recovery
        name = office_recovery.execute(sys.modules[__name__], plan, args)
        if name:
            print(name)
        return 0
    if args.command in ('restore-directory', 'verify-snapshot'):
        sys.path.insert(0, '/usr/local/lib/smolofis')
        import directory_recovery
        if args.command == 'verify-snapshot':
            directory_recovery.verify_database(sys.modules[__name__], plan)
        else:
            directory_recovery.restore(sys.modules[__name__], plan, args.name)
        return 0
    if args.command == 'backup':
        archive_directory(plan)
        return 0
    if args.command in ('account-create', 'account-reset', 'account-disable', 'group-add', 'group-remove', 'offboarding-check'):
        return change_account(plan, args.command)
    if args.command == 'runtime-check':
        check_runtime(plan)
        return 0
    if args.command == 'runtime-probe':
        return probe_runtime(plan)
    if args.command == 'prepare':
        state = prepare(plan)
    elif not BASE.exists() and not BASE.is_symlink():
        print(json.dumps({'schema': 1, 'phase': 'absent', 'service_started_by_command': False, 'dns_changed_by_command': False}))
        return 1
    else:
        with lock(create=False):
            state = status_unlocked(plan)
    print(json.dumps(summary(state)))
    return 0 if state['phase'] == 'prepared' else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        if sys.argv[1:2] == ['office-vault']:
            print('Office vault operation failed. Check repository access, recovery set and local storage.', file=sys.stderr)
        elif sys.argv[1:2] in (['office-backup'], ['office-restore']):
            print('Office operation failed. Keep writers offline and inspect recovery state on both hosts.', file=sys.stderr)
        elif sys.argv[1:2] in (['restore-directory'], ['verify-snapshot']):
            print('Directory recovery failed. Inspect directory state and recovery diagnostics.', file=sys.stderr)
        elif sys.argv[1:] == ['backup']:
            print('Directory backup failed. Check service health, directory state, lock and storage.', file=sys.stderr)
        elif len(sys.argv) == 2 and sys.argv[1] in ('runtime-check', 'runtime-probe'):
            print('Directory runtime check failed; inspect the prepared state, address, DNS and LDAPS material.', file=sys.stderr)
        else:
            print('Directory bootstrap refused or incomplete; inspect protected setup state and prerequisites.', file=sys.stderr)
        raise SystemExit(1)
