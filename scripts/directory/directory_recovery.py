"""Same-appliance offline directory restore, invoked by directory-bootstrap.py."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import uuid

DATA = 'var/lib/smolofis/directory'
CONFIG = 'etc/smolofis'
PLAN = CONFIG + '/directory-plan.json'
TLS = CONFIG + '/directory-tls'
POLICY = CONFIG + '/managed-groups.json'
HELPER = '/usr/local/lib/smolofis/directory-bootstrap.py'
ADMIN = '/usr/local/bin/smolofis-admin'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, timeout=180):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout).stdout


def validate_members(members):
    """Only accept the directory backup layout. Reject links, aliases and special files."""
    seen = set()
    for item in members:
        name = item.name
        require(name not in seen and str(Path(name)) == name and '..' not in Path(name).parts,
                'Invalid archive path')
        require(item.isfile() or item.isdir(), 'Unsupported archive member')
        if name in (DATA, TLS):
            require(item.isdir(), 'Expected an archive directory')
        elif not name.startswith(DATA + '/'):
            require(item.isfile() and name in (PLAN, POLICY, TLS + '/key.pem', TLS + '/ca.pem',
                                               TLS + '/cert.pem'), 'Unexpected configuration file')
        seen.add(name)
    required = {DATA, PLAN, DATA + '/bootstrap-state.json', DATA + '/bootstrap-admin.secret',
                DATA + '/domain/private/sam.ldb', DATA + '/domain/etc/smb.conf'}
    require(required <= seen, 'Incomplete directory archive')
    tls = {name for name in seen if name == TLS or name.startswith(TLS + '/')}
    require(not tls or tls == {TLS, TLS + '/key.pem', TLS + '/ca.pem', TLS + '/cert.pem'},
            'Incomplete TLS material')
    return seen


def extract(ad, source, data, config):
    archive = source / 'directory.tar.gz'
    checksum = source / 'directory.tar.gz.sha256'
    ad.trusted(source, directory=True, private=True)
    for path in (archive, checksum):
        ad.trusted(path, private=True)
    with archive.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    require(checksum.stat().st_size < 128 and checksum.read_bytes() == f'{digest}  directory.tar.gz\n'.encode(),
            'Directory checksum mismatch')
    with tarfile.open(archive, 'r:gz') as reader:
        names = validate_members(reader)
    # GNU tar retains native SYSVOL ACLs and NTACL extended attributes. Stage
    # each half on its destination mount so all live replacements are renames.
    run('/usr/bin/tar', '--numeric-owner', '--acls', '--xattrs', '--xattrs-include=*',
        '-xzf', archive, '-C', data, DATA, '-C', config, PLAN,
        *(name for name in (TLS, POLICY) if name in names), timeout=600)


def verify_database(ad, plan):
    """Run in a private mount namespace with the staged database at its original path."""
    import ldb
    from samba.param import LoadParm
    from samba.samdb import SamDB

    _, system_session = ad.samba_api()
    state = ad.status_unlocked(plan)
    require(state['phase'] == 'prepared', 'Incomplete bootstrap')
    config = ad.BASE / 'domain/etc/smb.conf'
    database = ad.BASE / 'domain/private/sam.ldb'
    ad.trusted(config)
    ad.trusted(database)
    params = LoadParm()
    params.load(str(config))
    domain = SamDB(url=str(database), session_info=system_session(), lp=params)
    records = domain.search(base=domain.domain_dn(), scope=ldb.SCOPE_BASE, attrs=['objectGUID'])
    require(len(records) == 1 and str(domain.get_domain_sid()) == state['domain_sid']
            and str(uuid.UUID(bytes_le=bytes(records[0]['objectGUID'][0]))) == state['domain_guid'],
            'Directory database identity mismatch')
    run('/usr/bin/samba-tool', 'ntacl', 'sysvolcheck', '--configfile=' + str(config))


def validate_stage(ad, plan, data, config, running):
    staged = data / DATA
    ad.trusted(staged, directory=True, private=True)
    ad.trusted(ad.BASE, directory=True, private=True)
    current = ad.read_json(ad.STATE, limit=4096, private=True)
    saved = ad.read_json(staged / 'bootstrap-state.json', limit=4096, private=True)
    require(current == saved and saved['phase'] == 'prepared', 'Different directory bootstrap')
    require(ad.validate_plan(ad.read_json(config / PLAN)) == plan, 'Different directory plan')
    # Never run a different Samba configuration taken from an archive.
    for root in (staged, ad.BASE):
        ad.trusted(root / 'domain/etc/smb.conf')
    require((staged / 'domain/etc/smb.conf').read_bytes() == (ad.BASE / 'domain/etc/smb.conf').read_bytes(),
            'Different Samba configuration')
    if running or os.path.lexists(ad.TLS) or (config / TLS).exists():
        ad.check_tls(plan, config / TLS)
    if os.path.lexists(ad.MANAGED_GROUPS) or (config / POLICY).exists():
        ids = ad.read_json(config / POLICY, limit=4096)
        require(isinstance(ids, list) and len(ids) <= 64 and len(ids) == len(set(ids)) and
                all(re.fullmatch('[a-f0-9]{32}', value) and value != '0' * 32 for value in ids),
                'Invalid group mapping')
    run('/usr/bin/unshare', '--mount', '--propagation', 'private', '/bin/bash', '-ec',
        'mount --bind "$1" "$2"; exec /usr/bin/python3 -I "$3" verify-snapshot',
        '_', staged, ad.BASE, HELPER)
    sync_mounts(data, config)


def console_report(command, output):
    try:
        return json.loads(output)
    except (json.JSONDecodeError, UnicodeDecodeError):
        # Never include console output or credentials in recovery diagnostics.
        print(f'{command} returned invalid JSON ({len(output)} bytes).', file=sys.stderr)
        raise


def check_enrollment(ad, running):
    path = ad.PLAN.parent / 'panel-enrollment.json'
    if not os.path.lexists(path):
        return
    status = console_report('console-status', run(ADMIN, 'console-status'))
    if status['locked']:
        return  # Recovery never unlocks a locked console.
    config = path.parent / 'panel-auth.json'
    ad.trusted(config)
    record = ad.read_json(path, limit=4096)
    require(record['config_digest'] == hashlib.sha256(config.read_bytes()).hexdigest(),
            'Console enrollment configuration mismatch')
    if running:
        # The full setup check can also report unrelated pending deployment tasks.
        command = [ADMIN, 'console-setup-check']
        hosts = path.parent / 'console-hosts'
        if os.path.lexists(hosts):
            ad.trusted(hosts)
            command = ['/usr/bin/unshare', '--mount', '--propagation', 'private', '/bin/bash', '-ec',
                       'mount --bind "$1" /etc/hosts; exec "$2" console-setup-check', '_', hosts, ADMIN]
        result = subprocess.run(command, capture_output=True, timeout=30)
        if result.returncode not in (0, 1):
            result.check_returncode()
        report = console_report('console-setup-check', result.stdout)
        passed = {item['id'] for item in report['checks'] if item['passed'] is True}
        require({'device_enrollment', 'directory_reader_and_group'} <= passed, 'Console verification failed')


def service(ad, action):
    run('/usr/bin/systemctl', action, ad.DIRECTORY_UNIT)
    require(ad.directory_running() == (action == 'start'), 'Unexpected directory service state')


def replace_paths(pairs, undo):
    for live, fresh, old in pairs:
        if os.path.lexists(live):
            require(not live.is_symlink(), 'Invalid live path')
            live.rename(old)
            undo.append((old, live))
        fresh.rename(live)
        undo.append((live, fresh))


def sync_mounts(data, config):
    for path in (data, config):
        run('/usr/bin/sync', '-f', path)


def install(ad, data, config, running, office=None):
    pairs = [(ad.BASE, data / DATA, data / 'previous')]
    for live, name in ((ad.TLS, TLS), (ad.MANAGED_GROUPS, POLICY)):
        if (config / name).exists():
            pairs.append((live, config / name, config / ('previous-' + live.name)))
    marker = data / 'incomplete'
    pending = data / 'pending'
    if office:
        pairs.append((ad.ROOT / 'gitea', data / 'gitea', data / 'previous-gitea'))
    committed = False
    undo = []
    # Finish the current rename pair before handling a catchable interruption.
    interrupted = False

    def cancel(*_):
        nonlocal interrupted
        interrupted = True

    handlers = {sig: signal.signal(sig, cancel) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        with ad.lock(create=False, recovery=True):
            require(ad.directory_running() == running, 'Directory service changed during staging')
            ad.exclusive(pending, b'')
            ad.exclusive(marker, b'')
            if running:
                service(ad, 'stop')
            if interrupted:
                raise InterruptedError
            replace_paths(pairs, undo)
            sync_mounts(data, config)
            marker.unlink()
            ad.sync_directory(data)
        if running:
            service(ad, 'start')  # Includes the packaged DNS and LDAPS probes.
        check_enrollment(ad, running)
        if interrupted:
            raise InterruptedError
        if office:
            office.finish(data)
            committed = True
        pending.unlink()
    except BaseException:
        if committed or (not undo and not marker.exists()):
            raise
        # Until both mounts are consistent, start preflight must remain blocked.
        with ad.lock(create=False, recovery=True):
            marker.touch(mode=0o600, exist_ok=True)
            ad.sync_directory(data)
            if running:
                # A candidate that failed ExecStartPre need not have an exit
                # code recognized by the normal backup path.
                run('/usr/bin/systemctl', 'stop', ad.DIRECTORY_UNIT)
                properties = run('/usr/bin/systemctl', 'show', '--property=ActiveState,MainPID,ControlPID',
                                 ad.DIRECTORY_UNIT).decode()
                state = dict(line.split('=', 1) for line in properties.splitlines())
                require(state['ActiveState'] in ('failed', 'inactive')
                        and state['MainPID'] == state['ControlPID'] == '0', 'Controller is still running')
            else:
                require(not ad.directory_running(), 'Rollback requires a stopped controller')
            for source, destination in reversed(undo):
                source.rename(destination)
            sync_mounts(data, config)
            marker.unlink()
            ad.sync_directory(data)
        if running:
            service(ad, 'start')
        pending.unlink()
        print('Directory recovery rolled back to the previous files and service state.', file=sys.stderr)
        raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def check_maintenance():
    # Do not carry live console sessions across a password or membership rewind.
    for unit in ('smolofis-admin-worker', 'smolofis-console-preview', 'smolofis-console-https-preview'):
        state = run('/usr/bin/systemctl', 'show', '--property=ActiveState', '--value', unit + '.service')
        require(state.strip() == b'inactive', 'Stop console services before directory recovery')


def restore(ad, plan, name, office=None):
    require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', name), 'Invalid backup name')
    data = ad.RECOVERY
    config = ad.PLAN.parent / '.directory-recovery'
    source = office.source if office else ad.ROOT / 'backups' / name
    created = []
    stage = 'preflight (stop the console and administration worker before restoring)'
    try:
        with ad.lock(create=False, recovery=True):
            check_maintenance()
            running = ad.directory_running()
            for path in (data, config):
                path.mkdir(mode=0o700)
                created.append(path)
            stage = 'archive verification'
            extract(ad, source, data, config)
            stage = 'staged domain validation'
            validate_stage(ad, plan, data, config, running)
            if office:
                stage = 'Gitea and member verification'
                require(running, 'Office recovery needs the directory online for Winbind')
                office.stage(data)
        stage = 'directory replacement and health checks'
        install(ad, data, config, running, office)
        print(('Office' if office else 'Directory') +
              ' restored. Review account changes and application access before reconnecting clients.')
    except BaseException as error:
        print(f'Failed during {stage} ({type(error).__name__}).', file=sys.stderr)
        raise
    finally:
        if any((data / flag).exists() for flag in ('pending', 'incomplete', 'member-uncertain')):
            print('Recovery incomplete. Retain both .directory-recovery directories for manual repair.', file=sys.stderr)
        else:
            for path in reversed(created):
                shutil.rmtree(path)
