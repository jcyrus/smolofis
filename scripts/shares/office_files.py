"""Office file service: a Samba domain member joined to the appliance directory.

Commands (root):
  render         write the member configuration from office-files.json
  join           join the member to the directory (one time, persistent)
  run            run the member in the foreground (systemd ExecStart)
  status         report configuration, join and container state as JSON
  grant-signed-in-read [--confirm]
                 give Domain Users read on files already in guest-read shares
                 that have no entry for it, from the serving member
  migrate-plan   read the standalone file server and propose office-files.json
  migrate-prepare [--confirm]
                 create the planned directory groups, approve them for the
                 console, stage office-files.pending.json and join. The
                 standalone server keeps serving.
  migrate-cutover [--confirm] [--allow-empty-groups]
                 back up, grant the groups on existing files, stop the
                 standalone server and start the member; roll back on failure
  migrate-rollback [--confirm]
                 stop the member and restore the standalone server

Without --confirm, migrate-* and grant-signed-in-read only report what they would do.

Inputs:
  /etc/smolofis/office-files.json     address, NetBIOS name, shares and groups
  /etc/smolofis/directory-plan.json   directory domain, host and address
  /etc/smolofis/office-files.pending.json   staged by migrate-prepare until cutover
Outputs:
  /etc/smolofis/office-files/         smb.conf, ACL list, resolver, Kerberos, hosts
  /var/lib/smolofis/office-files/     Samba state, including the machine secret
  /var/lib/smolofis/office-files/migration/   cutover record and backups
  /etc/smolofis/managed-groups.json   share groups approved for console membership changes
"""
import argparse
import base64
import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

ETC = Path(os.environ.get('SMOLOFIS_ETC', '/etc/smolofis'))
DATA = Path(os.environ.get('SMOLOFIS_DATA', '/var/lib/smolofis'))
CONFIG = ETC / 'office-files.json'
# Staged by migrate-prepare. The unit starts only on CONFIG, so a prepared but
# not cut-over member never competes with the standalone server for its address.
PENDING = ETC / 'office-files.pending.json'
MANAGED_GROUPS = ETC / 'managed-groups.json'
OFFICE_PERMISSIONS = ETC / 'office-permissions'
OFFICE_GROUPS = ETC / 'office-groups.json'
CONSOLE_UNITS = ('smolofis-admin-worker.service', 'smolofis-console-preview.service')
CONSOLE_HTTPS = 'smolofis-console-https-preview.service'
DIRECTORY_CONF = DATA / 'directory' / 'domain' / 'etc' / 'smb.conf'
MIGRATION = DATA / 'office-files' / 'migration'
CUTOVER = MIGRATION / 'cutover.json'
UNIT = 'smolofis-office-files.service'
GROUP_DESCRIPTION = 'SmolOfis office file access'
ACL_XATTRS = ('system.posix_acl_access', 'system.posix_acl_default')
PLAN = ETC / 'directory-plan.json'
RENDERED = ETC / 'office-files'
STATE = DATA / 'office-files'
ADMIN_SECRET = DATA / 'directory' / 'bootstrap-admin.secret'
IMAGE_RECORD = Path('/usr/share/smolofis/office-files-image')
CONTAINER = 'smolofis-office-files'
STANDALONE = 'smolofis-standalone-smb'

SHARE = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,31}')
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}')
NETBIOS = re.compile(r'[A-Z0-9][A-Z0-9-]{0,14}')
DOMAIN = re.compile(r'[A-Z][A-Z0-9-]{0,14}')
DNS = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+')
HOST = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')
RESERVED = {'global', 'homes', 'printers', 'ipc$', 'print$', 'netlogon', 'sysvol'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        raise ValueError(f'missing {path}') from None


def directory_plan(raw):
    require(raw.get('version') == 1, 'unsupported directory plan version')
    domain = raw.get('dns_domain', '')
    short = raw.get('short_domain', '')
    host = raw.get('hostname', '')
    require(isinstance(domain, str) and DNS.fullmatch(domain), 'invalid directory DNS domain')
    require(isinstance(short, str) and DOMAIN.fullmatch(short), 'invalid directory short domain')
    require(isinstance(host, str) and HOST.fullmatch(host), 'invalid directory hostname')
    address = ipaddress.ip_address(raw.get('address', ''))
    require(address.version == 4, 'the directory address must be IPv4')
    return {'domain': domain, 'realm': domain.upper(), 'short': short,
            'fqdn': f'{host}.{domain}', 'host': host, 'address': str(address)}


def office_config(raw):
    require(raw.get('version') == 1, 'unsupported office-files.json version')
    address = ipaddress.ip_address(raw.get('address', ''))
    require(address.version == 4 and not address.is_loopback, 'address must be a LAN IPv4 address')
    name = raw.get('netbios_name', '')
    require(isinstance(name, str) and NETBIOS.fullmatch(name), 'invalid netbios_name')
    networks = [str(ipaddress.ip_network(n, strict=True)) for n in raw.get('allowed_networks', [])]
    shares, seen = [], set()
    for item in raw.get('shares', []):
        share = item.get('name', '')
        require(isinstance(share, str) and SHARE.fullmatch(share), f'invalid share name: {share!r}')
        require(share.lower() not in RESERVED and share.lower() not in seen, f'duplicate or reserved share: {share}')
        seen.add(share.lower())
        path = Path(item.get('path', ''))
        require(path.is_absolute() and path == Path(os.path.normpath(path))
                and DATA in path.parents, f'{share}: path must be a folder under {DATA}')
        groups = {}
        for key in ('read_group', 'write_group'):
            value = item.get(key)
            require(value is None or (isinstance(value, str) and GROUP.fullmatch(value)),
                    f'{share}: invalid {key}')
            groups[key] = value
        guest = item.get('guest_read', False)
        require(isinstance(guest, bool), f'{share}: guest_read must be true or false')
        require(guest or groups['read_group'] or groups['write_group'],
                f'{share}: grant at least one group or guest reads')
        encrypt = item.get('encrypt', True)
        require(isinstance(encrypt, bool), f'{share}: encrypt must be true or false')
        hosts = [str(ipaddress.ip_address(h)) for h in item.get('hosts', [])]
        shares.append({'name': share, 'path': str(path), 'mount': f'/shares/{share.lower()}',
                       **groups, 'guest_read': guest, 'encrypt': encrypt, 'hosts': hosts})
    require(shares, 'configure at least one share')
    return {'address': str(address), 'netbios': name, 'networks': networks, 'shares': shares}


def connection(office, plan):
    """What the console tells people: the address, the user name domain and the shares."""
    return {
        'version': 1,
        'domain': plan['short'],
        'address': str(office['address']),
        'shares': [{'name': share['name'], 'read_group': share['read_group'],
                    'write_group': share['write_group'], 'guest_read': share['guest_read']}
                   for share in office['shares']],
    }


def render_files(office, plan):
    short = plan['short']
    qualified = lambda group: f'"@{short}\\{group}"'
    guest = any(share['guest_read'] for share in office['shares'])
    lines = [
        '# Generated by smolofis-admin office-files render. Edit office-files.json instead.',
        '[global]',
        f'    workgroup = {short}',
        f'    realm = {plan["realm"]}',
        '    security = ADS',
        '    server role = member server',
        f'    netbios name = {office["netbios"]}',
        '    idmap config * : backend = tdb',
        '    idmap config * : range = 3000-7999',
        f'    idmap config {short} : backend = rid',
        f'    idmap config {short} : range = 10000-999999',
        '    winbind use default domain = yes',
        '    winbind refresh tickets = yes',
        '    template shell = /usr/sbin/nologin',
        f'    interfaces = 127.0.0.1 {office["address"]}',
        '    bind interfaces only = yes',
        '    smb ports = 445',
        '    disable netbios = yes',
        '    server min protocol = SMB2_02',
        '    load printers = no',
        '    printing = bsd',
        '    printcap name = /dev/null',
        '    disable spoolss = yes',
        '    access based share enum = yes',
        '    inherit acls = yes',
        '    log level = 1 auth_audit:2',
    ]
    if guest:
        lines += ['    map to guest = Bad User', '    guest account = nobody']
    if office['networks']:
        lines += [f'    hosts allow = 127.0.0.1 {" ".join(office["networks"])}', '    hosts deny = ALL']
    acls = ['# path\tgroup\tpermissions']
    for share in office['shares']:
        readers = [g for g in (share['read_group'], share['write_group']) if g]
        lines += ['', f'[{share["name"]}]', f'    path = {share["mount"]}', '    read only = yes',
                  '    create mask = 0660', '    directory mask = 0770']
        if share['guest_read']:
            lines.append('    guest ok = yes')
        else:
            lines += ['    guest ok = no', f'    valid users = {" ".join(map(qualified, readers))}']
        if share['write_group']:
            lines.append(f'    write list = {qualified(share["write_group"])}')
            acls.append(f'{share["mount"]}\t{share["write_group"]}\trwx')
        if share['read_group']:
            acls.append(f'{share["mount"]}\t{share["read_group"]}\tr-x')
        if share['guest_read']:
            # The guest account ("nobody") reads through its own ACL entry:
            # a migrated share's files may give "other" no access at all.
            # Signed-in people are not the guest, so every directory account
            # gets the same read access through Domain Users.
            acls.append(f'{share["mount"]}\t@guest\tr-x')
            acls.append(f'{share["mount"]}\tDomain Users\tr-x')
        if share['encrypt']:
            lines.append('    smb encrypt = required')
        if share['hosts']:
            lines += [f'    hosts allow = 127.0.0.1 {" ".join(share["hosts"])}', '    hosts deny = ALL']
    krb5 = '\n'.join([
        '[libdefaults]', f'    default_realm = {plan["realm"]}', '    dns_lookup_realm = false',
        '    dns_lookup_kdc = false', '', '[realms]', f'    {plan["realm"]} = {{',
        f'        kdc = {plan["fqdn"]}', f'        admin_server = {plan["fqdn"]}', '    }', '',
        '[domain_realm]', f'    .{plan["domain"]} = {plan["realm"]}', f'    {plan["domain"]} = {plan["realm"]}', ''])
    return {
        'smb.conf': '\n'.join(lines) + '\n',
        'office-files-acl.tsv': '\n'.join(acls) + '\n',
        'connection.json': json.dumps(connection(office, plan), indent=2) + '\n',
        'krb5.conf': krb5,
        'resolv.conf': f'search {plan["domain"]}\nnameserver {plan["address"]}\n',
        'hosts': f'127.0.0.1 localhost\n{plan["address"]} {plan["fqdn"]} {plan["host"]}\n',
    }


def write_atomic(path, text):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as handle:
        handle.write(text)
        temporary = Path(handle.name)
    temporary.chmod(0o644)
    temporary.replace(path)


def load(config=CONFIG):
    return office_config(read_json(config)), directory_plan(read_json(PLAN))


def render(config=CONFIG):
    office, plan = load(config)
    for name, text in render_files(office, plan).items():
        write_atomic(RENDERED / name, text)
    # The console reads connection.json as its own user; mkdir's mode is cut by
    # the umask, so a strict one would hide the folder from it.
    RENDERED.chmod(0o755)
    for folder in ('samba', 'cache'):
        (STATE / folder).mkdir(mode=0o700, parents=True, exist_ok=True)
    return office, plan


def image():
    override = os.environ.get('SMOLOFIS_OFFICE_FILES_IMAGE')
    if override:
        return override
    try:
        return IMAGE_RECORD.read_text().strip()
    except FileNotFoundError:
        raise ValueError('this image does not ship the office file service') from None


def docker_args(office, *, interactive=False, name=None, detach=False, serving=True):
    network = os.environ.get('SMOLOFIS_OFFICE_FILES_NETWORK', 'host')
    args = ['docker', 'run', '--rm', '--init']
    if interactive:
        args.append('-i')
    if detach:
        args.append('-d')
    if name:
        args += ['--name', name]
    args += ['--network', network]
    # Only the serving container takes the share address. One-shot containers
    # (join, ACL grants) must not, so they can run while another server holds it.
    if network != 'host' and serving:
        args += ['--ip', office['address']]
    for file, target in (('smb.conf', '/etc/samba/smb.conf'),
                         ('office-files-acl.tsv', '/etc/samba/office-files-acl.tsv'),
                         ('krb5.conf', '/etc/krb5.conf'), ('resolv.conf', '/etc/resolv.conf'),
                         ('hosts', '/etc/hosts')):
        args += ['-v', f'{RENDERED / file}:{target}:ro']
    args += ['-v', f'{STATE / "samba"}:/var/lib/samba', '-v', f'{STATE / "cache"}:/var/cache/samba']
    for share in office['shares']:
        args += ['-v', f'{share["path"]}:{share["mount"]}']
    return args + [image()]


def join(config=CONFIG):
    office, plan = render(config)
    secret = ADMIN_SECRET.read_bytes().strip() + b'\n'
    result = subprocess.run(docker_args(office, interactive=True, serving=False) + ['join', plan['fqdn']],
                            input=secret, capture_output=True, timeout=120)
    sys.stderr.buffer.write(result.stdout + result.stderr)
    require(result.returncode == 0, 'joining the directory failed')
    return {'joined': True, 'netbios_name': office['netbios'], 'directory': plan['fqdn']}


def run():
    office, _ = render()
    for share in office['shares']:
        require(Path(share['path']).is_dir(), f'share folder {share["path"]} is missing')
    os.execvp('docker', docker_args(office, name=CONTAINER) + ['serve'])


def status():
    report = {'configured': CONFIG.exists(), 'joined': (STATE / 'samba/private/secrets.tdb').exists()}
    try:
        report['image'] = image()
        present = subprocess.run(['docker', 'image', 'inspect', report['image']], capture_output=True)
        report['image_present'] = present.returncode == 0
    except ValueError as error:
        report['image'], report['image_present'] = None, False
        report['problem'] = str(error)
    running = subprocess.run(['docker', 'inspect', '-f', '{{.State.Running}}', CONTAINER],
                             capture_output=True, text=True)
    report['running'] = running.stdout.strip() == 'true'
    if report['running']:
        trust = subprocess.run(['docker', 'exec', CONTAINER, 'wbinfo', '-t'], capture_output=True)
        report['trust_ok'] = trust.returncode == 0
    if report['configured']:
        try:
            load()
            report['config_valid'] = True
        except ValueError as error:
            report['config_valid'], report['problem'] = False, str(error)
    return report


# ---------------------------------------------------------------- migration --

def parse_samba(text):
    parser = configparser.ConfigParser(interpolation=None, strict=False,
                                       comment_prefixes=('#', ';'), inline_comment_prefixes=None)
    parser.optionxform = lambda option: ' '.join(option.lower().split())
    parser.read_string(text)
    return parser


def names(value):
    return [item.strip('"') for item in re.findall(r'"[^"]*"|\S+', value or '')]


def migrate_plan(conf_text, accounts, address=None):
    parser = parse_samba(conf_text)
    glob = parser['global'] if parser.has_section('global') else {}
    if address is None:
        found = [a for a in names(glob.get('interfaces', '')) if not a.startswith('127.')]
        address = found[0].split('/')[0] if found else None
    # Samba expresses a network restriction either as "hosts allow = ..." or
    # as "hosts deny = ALL EXCEPT ...". Both become allowed_networks.
    deny = names(glob.get('hosts deny', ''))
    excepted = deny[deny.index('EXCEPT') + 1:] if [d.upper() for d in deny[:2]] == ['ALL', 'EXCEPT'] else []
    networks = []
    for entry in names(glob.get('hosts allow', '')) + excepted:
        if entry.startswith('127.') or entry.upper() in ('ALL', 'EXCEPT'):
            continue
        try:
            network = str(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
        if network not in networks:
            networks.append(network)
    guest_account = glob.get('guest account', 'nobody')
    people = sorted(a for a in accounts if a != guest_account)
    shares, proposed, warnings = [], [], []
    for section in parser.sections():
        if section.lower() in RESERVED:
            continue
        options = parser[section]
        valid = [n for n in names(options.get('valid users')) if n != guest_account]
        writers = names(options.get('write list'))
        if options.get('read only', 'yes').lower() in ('no', 'false', '0') or options.get('writable', 'no').lower() in ('yes', 'true', '1'):
            writers = writers or valid or people
        readers = sorted(set(valid) - set(writers))
        guest = options.get('guest ok', 'no').lower() in ('yes', 'true', '1')
        hosts = [h for h in names(options.get('hosts allow')) if not h.startswith('127.')
                 and h.upper() not in ('ALL', 'EXCEPT')]
        shares.append({'name': section, 'path': options.get('path'), 'guest_read': guest,
                       'writers': writers, 'readers': readers, 'hosts': hosts,
                       'encrypt': options.get('smb encrypt', '').lower() in ('required', 'mandatory')})
        shared = [a for a in sorted(set(writers) | set(readers)) if a in people]
        if shared:
            groups = f'{section} Editors' if guest else f'{section} Editors or {section} Viewers'
            warnings.append(f'{section}: accessed through {", ".join(shared)}. Give each person '
                            f'a directory account and add them to {groups}. '
                            'The standalone logins do not carry over.')
        proposed.append({'name': section,
                         'path': f'{DATA}/standalone-smb/{section.lower()}',
                         'read_group': None if guest else f'{section} Viewers',
                         'write_group': f'{section} Editors' if writers else None,
                         'guest_read': guest,
                         'encrypt': shares[-1]['encrypt'],
                         'hosts': hosts})
    plan = {'version': 1, 'standalone': {'address': address, 'accounts': people,
                                         'guest_account': guest_account, 'shares': shares},
            'proposed_config': {'version': 1, 'address': address, 'netbios_name': 'SMOLOFIS-FILES',
                                'allowed_networks': networks, 'shares': proposed},
            'groups_to_create': sorted({g for s in proposed for g in (s['read_group'], s['write_group']) if g}),
            'warnings': warnings}
    return plan


def standalone_accounts():
    result = subprocess.run(['docker', 'exec', STANDALONE, 'pdbedit', '-L', '-s', '/config/smb.conf'],
                            capture_output=True, text=True, timeout=20)
    require(result.returncode == 0, 'could not list standalone accounts')
    return [line.split(':', 1)[0] for line in result.stdout.splitlines() if ':' in line]


# -------------------------------------------------------------- migrate apply --

def samba_tool(*args, check=True):
    """Run samba-tool against the appliance directory database.

    SMOLOFIS_SAMBA_TOOL replaces the command (for example, a docker exec into a
    lab directory); the appliance default reads the native directory's config.
    """
    override = os.environ.get('SMOLOFIS_SAMBA_TOOL')
    command = (shlex.split(override) if override else ['samba-tool']) + list(args)
    if not override:
        command.append(f'--configfile={DIRECTORY_CONF}')
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    require(result.returncode == 0 or not check,
            f'samba-tool {args[0]} {args[1]} failed: {result.stderr.strip()[-300:]}')
    return result


def group_guid(name):
    """The group's GUID in the managed-groups.json form, or None if missing."""
    result = samba_tool('group', 'show', name, '--attributes=objectGUID', check=False)
    if result.returncode != 0:
        return None
    found = re.search(r'^objectGUID: (\S+)$', result.stdout, re.M)
    require(found, f'directory group {name} has no objectGUID')
    return uuid.UUID(found.group(1)).bytes_le.hex()


def group_members(name):
    result = samba_tool('group', 'listmembers', name)
    return sorted(line.strip() for line in result.stdout.splitlines() if line.strip())


def share_groups(office):
    return sorted({g for share in office['shares'] for g in (share['read_group'], share['write_group']) if g})


def managed_ids():
    if not MANAGED_GROUPS.exists():
        return []
    values = read_json(MANAGED_GROUPS)
    require(isinstance(values, list) and all(isinstance(v, str) and re.fullmatch('[a-f0-9]{32}', v)
                                             for v in values), f'{MANAGED_GROUPS} is not a GUID list')
    return values


def write_json(path, value, mode=0o644):
    write_atomic(path, json.dumps(value, indent=2) + '\n')
    path.chmod(mode)


def staged_config(conf_text, accounts):
    """The pending config: the administrator's edited copy, else the proposal."""
    if PENDING.exists():
        return read_json(PENDING), False
    return migrate_plan(conf_text, accounts)['proposed_config'], True


def migrate_prepare(conf_text, accounts, confirm):
    require(not CUTOVER.exists(), 'already cut over; use migrate-rollback first')
    raw, proposed = staged_config(conf_text, accounts)
    office = office_config(raw)
    directory_plan(read_json(PLAN))
    groups = share_groups(office)
    missing = [g for g in groups if group_guid(g) is None]
    joined = (STATE / 'samba/private/secrets.tdb').exists()
    report = {'pending_config': str(PENDING), 'pending_written': proposed,
              'groups': groups, 'groups_to_create': missing, 'joined_before': joined,
              'confirmed': confirm}
    if not confirm:
        report['next'] = 'review the plan, then run again with --confirm'
        return report
    if proposed:
        write_json(PENDING, raw)
    for group in missing:
        samba_tool('group', 'add', group, f'--description={GROUP_DESCRIPTION}')
    ids = managed_ids()
    for group in groups:
        guid = group_guid(group)
        require(guid is not None, f'directory group {group} was not created')
        if guid not in ids:
            ids.append(guid)
    require(len(ids) <= 64, 'managed-groups.json allows at most 64 groups')
    write_json(MANAGED_GROUPS, ids)
    if not joined:
        join(PENDING)
    else:
        render(PENDING)
    report.update(managed_groups=str(MANAGED_GROUPS), joined=True,
                  next='add people to the groups in the console (People), then run migrate-cutover')
    return report


def acl_snapshot(paths):
    """Record mode and POSIX ACL xattrs for every entry under paths."""
    entries = []
    for root in paths:
        for folder, dirs, files in os.walk(root):
            for name in [''] + dirs + files:
                path = os.path.join(folder, name) if name else folder
                if name and name in dirs and os.path.islink(path):
                    continue
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    continue
                record = {'path': path, 'mode': stat.S_IMODE(info.st_mode)}
                for attr in ACL_XATTRS if hasattr(os, 'getxattr') else ():
                    try:
                        record[attr] = base64.b64encode(os.getxattr(path, attr)).decode()
                    except OSError:
                        pass
                entries.append(record)
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
    return entries


def acl_restore(entries):
    for record in entries:
        path = record['path']
        if not os.path.lexists(path):
            continue
        for attr in ACL_XATTRS if hasattr(os, 'setxattr') else ():
            try:
                if attr in record:
                    os.setxattr(path, attr, base64.b64decode(record[attr]))
                else:
                    os.removexattr(path, attr)
            except OSError:
                pass
        os.chmod(path, record['mode'])


def docker(*args, check=True):
    result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=120)
    require(result.returncode == 0 or not check, f'docker {args[0]} failed: {result.stderr.strip()[-300:]}')
    return result


def systemd_control():
    return os.environ.get('SMOLOFIS_OFFICE_FILES_CONTROL', 'systemd') == 'systemd'


def start_member(office):
    if systemd_control():
        subprocess.run(['systemctl', 'start', UNIT], check=True, timeout=180)
    else:
        docker('rm', '-f', CONTAINER, check=False)
        result = subprocess.run(docker_args(office, name=CONTAINER, detach=True) + ['serve'],
                                capture_output=True, text=True, timeout=120)
        require(result.returncode == 0, f'could not start the member: {result.stderr.strip()[-300:]}')


def stop_member():
    if systemd_control():
        subprocess.run(['systemctl', 'stop', UNIT], check=False, timeout=60)
    docker('stop', '--time', '20', CONTAINER, check=False)
    docker('rm', '-f', CONTAINER, check=False)


def wait_member(office, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        report = status()
        if report.get('running') and report.get('trust_ok'):
            try:
                with socket.create_connection((office['address'], 445), timeout=2):
                    return True
            except OSError:
                pass
        time.sleep(2)
    return False


def standalone_state():
    result = docker('inspect', STANDALONE, check=False)
    require(result.returncode == 0, f'the standalone container {STANDALONE} does not exist')
    info = json.loads(result.stdout)[0]
    return info['State']['Running'], info['HostConfig']['RestartPolicy']['Name'] or 'no'


def start_standalone(policy):
    docker('update', f'--restart={policy}', STANDALONE)
    docker('start', STANDALONE)


# --------------------------------------------------------- console handover --
#
# Before cutover the console runs in standalone Office mode (the persistent
# office-permissions marker): the worker edits the standalone server's
# smb.conf. Once the member serves, that container is stopped, so the console
# must leave standalone mode. People then manages Office access through
# directory group membership, using the viewer and editor groups recorded in
# office-groups.json. Rollback puts both back as they were.

def office_group_pair(office):
    """GUIDs of the Office share's viewer and editor groups, or None."""
    for share in office['shares']:
        if share['name'].lower() == 'office' and share['read_group'] and share['write_group']:
            reader, writer = group_guid(share['read_group']), group_guid(share['write_group'])
            require(reader and writer, f'the {share["name"]} groups are missing from the directory')
            return reader, writer
    return None


def restart_console():
    if not systemd_control():
        return
    https = subprocess.run(['systemctl', 'is-active', '--quiet', CONSOLE_HTTPS], timeout=30).returncode == 0
    subprocess.run(['systemctl', 'daemon-reload'], check=True, timeout=60)
    subprocess.run(['systemctl', 'try-restart', *CONSOLE_UNITS], check=True, timeout=120)
    if https:
        subprocess.run(['systemctl', 'start', CONSOLE_HTTPS], check=True, timeout=60)


def console_to_member(office, record):
    """Leave standalone mode and point People at the Office groups.

    Records what it changes in the cutover record first, so a rollback after an
    interruption can undo it."""
    pair = office_group_pair(office)
    record['console'] = {
        'office_permissions': OFFICE_PERMISSIONS.exists(),
        'office_groups_previous': OFFICE_GROUPS.read_text() if OFFICE_GROUPS.exists() else None,
    }
    write_json(CUTOVER, record, 0o600)
    if pair:
        write_json(OFFICE_GROUPS, {'version': 1, 'reader': pair[0], 'writer': pair[1]})
    OFFICE_PERMISSIONS.unlink(missing_ok=True)
    restart_console()
    return {'standalone_mode': False, 'office_groups': bool(pair)}


def console_to_standalone(record):
    console = record.get('console')
    if not console:
        return
    previous = console['office_groups_previous']
    if previous is None:
        OFFICE_GROUPS.unlink(missing_ok=True)
    else:
        write_atomic(OFFICE_GROUPS, previous)
        OFFICE_GROUPS.chmod(0o644)
    if console['office_permissions'] and not OFFICE_PERMISSIONS.exists():
        os.close(os.open(OFFICE_PERMISSIONS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    restart_console()


def migrate_cutover(confirm, allow_empty):
    require(not CUTOVER.exists(), 'already cut over; use migrate-rollback first')
    require(PENDING.exists(), 'run migrate-prepare first')
    require(not CONFIG.exists(), f'{CONFIG} already exists')
    office, _ = load(PENDING)
    report = status()
    require(report.get('joined'), 'the member is not joined; run migrate-prepare --confirm')
    require(report.get('image_present'), 'the office file service image is missing')
    running, policy = standalone_state()
    require(running, 'the standalone server is not running, so there is nothing to cut over from')
    problems, access = [], {}
    for share in office['shares']:
        writers = group_members(share['write_group']) if share['write_group'] else []
        readers = group_members(share['read_group']) if share['read_group'] else []
        access[share['name']] = {'editors': writers, 'viewers': readers, 'guest_read': share['guest_read']}
        if not share['write_group'] and not share['read_group']:
            continue
        if not writers and not readers:
            problems.append(f'{share["name"]}: nobody is in {share["write_group"] or share["read_group"]}')
        elif not writers and share['write_group']:
            problems.append(f'{share["name"]}: nobody could write; {share["write_group"]} is empty')
    plan = {'access_after_cutover': access, 'problems': problems,
            'standalone_restart_policy': policy, 'confirmed': confirm}
    if problems and not allow_empty:
        plan['next'] = 'add people to the groups in the console, or pass --allow-empty-groups'
        if confirm:
            raise ValueError('; '.join(problems))
        return plan
    if not confirm:
        plan['next'] = 'run again with --confirm during a maintenance window'
        return plan

    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    backup = MIGRATION / stamp
    backup.mkdir(mode=0o700, parents=True)
    (backup / 'standalone-inspect.json').write_text(docker('inspect', STANDALONE).stdout)
    shutil.copytree(ETC / 'standalone-smb', backup / 'standalone-smb', symlinks=True)
    entries = acl_snapshot([share['path'] for share in office['shares']])
    write_json(backup / 'acl-snapshot.json', entries, 0o600)
    record = {'version': 1, 'started': stamp, 'backup': str(backup),
              'standalone_restart_policy': policy, 'state': 'cutting-over'}
    write_json(CUTOVER, record, 0o600)
    try:
        docker('update', '--restart=no', STANDALONE)
        docker('stop', '--time', '20', STANDALONE)
        render(PENDING)
        # Grant the groups on files that already exist, before anyone connects.
        result = subprocess.run(docker_args(office, serving=False) + ['acl-existing'],
                                capture_output=True, text=True, timeout=1800)
        require(result.returncode == 0, f'granting access on existing files failed: {result.stderr.strip()[-300:]}')
        os.replace(PENDING, CONFIG)
        start_member(office)
        require(wait_member(office), 'the member did not start serving with a trusted directory connection')
    except Exception as error:
        rollback_from(record, office)
        raise ValueError(f'cutover failed and was rolled back: {error}') from None
    record['state'] = 'completed'
    write_json(CUTOVER, record, 0o600)
    plan.update(backup=str(backup), state='completed',
                next='check access from a client; migrate-rollback restores the standalone server')
    # Files are already served by the member; a console problem must not undo that.
    try:
        plan['console'] = console_to_member(office, record)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        plan['console_warning'] = (f'the console is still in standalone mode: {error}. Remove '
                                   f'{OFFICE_PERMISSIONS}, run systemctl daemon-reload and restart '
                                   + ' and '.join(CONSOLE_UNITS))
    return plan


def grant_signed_in_read(confirm):
    office, plan = load(CONFIG)
    shares = [share['name'] for share in office['shares'] if share['guest_read']]
    report = {'confirmed': confirm, 'shares': shares,
              'grant': 'Domain Users read, on files and folders with no entry for Domain Users; '
                       'other entries and the ACL mask stay as they are'}
    require(shares, 'no share allows guest reads, so there is nothing to grant')
    running = docker('inspect', '-f', '{{.State.Running}}', CONTAINER, check=False)
    require(running.stdout.strip() == 'true',
            f'the office file service is not running; start it with systemctl start {UNIT}')
    # The member applies the ACL list it was started with; it must be the current one.
    loaded = docker('exec', CONTAINER, 'cat', '/etc/samba/office-files-acl.tsv').stdout
    require(loaded == render_files(office, plan)['office-files-acl.tsv'],
            f'the office file service runs an older configuration; restart it with systemctl restart {UNIT}')
    if not confirm:
        report['next'] = 'run again with --confirm'
        return report
    try:
        result = subprocess.run(['docker', 'exec', CONTAINER, '/usr/local/sbin/office-files-entrypoint',
                                 'grant-signed-in-read'], capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        raise ValueError('no answer after 30 minutes; the grant may still be running in the member. '
                         'Run again later: it skips files that already have the entry') from None
    require(result.returncode == 0, f'granting read on existing files failed: {result.stderr.strip()[-300:]}')
    report['state'] = 'completed'
    return report


def rollback_from(record, office):
    stop_member()
    if CONFIG.exists():
        os.replace(CONFIG, PENDING)
    snapshot = Path(record['backup']) / 'acl-snapshot.json'
    if snapshot.exists():
        acl_restore(json.loads(snapshot.read_text()))
    start_standalone(record['standalone_restart_policy'])
    console_to_standalone(record)
    os.replace(CUTOVER, MIGRATION / f'rolled-back-{record["started"]}.json')


def migrate_rollback(confirm):
    require(CUTOVER.exists(), 'there is no cutover to roll back')
    record = read_json(CUTOVER)
    office, _ = load(CONFIG if CONFIG.exists() else PENDING)
    report = {'cutover': record, 'confirmed': confirm,
              'steps': ['stop the member', f'move {CONFIG.name} back to {PENDING.name}',
                        'restore file modes and ACLs from the backup',
                        f'start {STANDALONE} with restart policy {record["standalone_restart_policy"]}',
                        'return the console to standalone Office mode as it was before cutover']}
    if not confirm:
        report['next'] = 'run again with --confirm'
        return report
    rollback_from(record, office)
    running, _ = standalone_state()
    require(running, 'the standalone server did not start')
    report['state'] = 'rolled-back'
    return report


def main(argv):
    parser = argparse.ArgumentParser(prog='smolofis-admin office-files')
    parser.add_argument('command', choices=['render', 'join', 'run', 'status', 'grant-signed-in-read',
                                            'migrate-plan', 'migrate-prepare', 'migrate-cutover',
                                            'migrate-rollback'])
    parser.add_argument('--confirm', action='store_true',
                        help='make the changes (migrate-* and grant-signed-in-read only)')
    parser.add_argument('--allow-empty-groups', action='store_true',
                        help='cut over even if a share would have no editors (migrate-cutover only)')
    args = parser.parse_args(argv)
    if args.confirm and not (args.command.startswith('migrate-') or args.command == 'grant-signed-in-read'):
        parser.error('--confirm applies only to migrate-* and grant-signed-in-read')
    if args.allow_empty_groups and args.command != 'migrate-cutover':
        parser.error('--allow-empty-groups applies only to migrate-cutover')
    try:
        if args.command == 'render':
            office, plan = render()
            result = {'rendered': str(RENDERED), 'shares': [s['name'] for s in office['shares']],
                      'directory': plan['fqdn']}
        elif args.command == 'join':
            result = join()
        elif args.command == 'run':
            run()
            return 1
        elif args.command == 'status':
            result = status()
        elif args.command == 'grant-signed-in-read':
            result = grant_signed_in_read(args.confirm)
        elif args.command == 'migrate-cutover':
            result = migrate_cutover(args.confirm, args.allow_empty_groups)
        elif args.command == 'migrate-rollback':
            result = migrate_rollback(args.confirm)
        else:
            conf = (ETC / 'standalone-smb' / 'smb.conf').read_text()
            if args.command == 'migrate-prepare':
                result = migrate_prepare(conf, standalone_accounts(), args.confirm)
            else:
                result = migrate_plan(conf, standalone_accounts())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'office-files: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
