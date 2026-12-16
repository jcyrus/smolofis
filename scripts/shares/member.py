"""Manage the dedicated Samba include on an explicitly configured office member."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path('/srv/smolofis-shares')
MAIN = Path('/etc/samba/smb.conf')
INCLUDE = MAIN.with_name('smolofis-shares.conf')
POLICY = Path('/etc/smolofis/shared-folders-member.json')
LOCK = Path('/run/smolofis-shared-folders.lock')
FILE_OWNER = 'smolofis-share-data'
PREFIX = '# smolofis-shares-v1 '
LIMIT = 65536
GROUP_LIMIT = 16
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,31}')
LABEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,63}')
SID = re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}')
DOMAIN = re.compile(r'[A-Z][A-Z0-9-]{0,14}')
RESERVED = {'global', 'homes', 'printers', 'ipc', 'print', 'netlogon', 'sysvol'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    entries = dict(pairs)
    require(len(entries) == len(pairs), 'Duplicate configuration key')
    return entries


def trusted(path, *, directory=False, private=False):
    for item in (path, *path.parents):
        info = item.lstat()
        kind = stat.S_ISREG if item == path and not directory else stat.S_ISDIR
        require(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                f'Untrusted path: {path}')
        if item == path and not directory:
            require(info.st_nlink == 1 and info.st_size <= LIMIT, f'Invalid file: {path}')
    if private:
        require(stat.S_IMODE(path.lstat().st_mode) == 0o600, f'Expected owner-only file: {path}')


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=12)
    require(result.returncode == 0, f'{Path(args[0]).name} failed')
    return result.stdout


def valid_server(server):
    if not isinstance(server, str) or not 1 <= len(server) <= 253:
        return False
    try:
        return isinstance(ipaddress.ip_address(server), ipaddress.IPv4Address)
    except ValueError:
        return all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                   for part in server.split('.'))


def load_policy():
    trusted(POLICY, private=True)
    policy = json.loads(POLICY.read_text(), object_pairs_hook=unique)
    require(type(policy) is dict and set(policy) == {'version', 'server', 'domain', 'group_sids'}
            and type(policy['version']) is int and policy['version'] == 1
            and valid_server(policy['server']) and DOMAIN.fullmatch(policy['domain'])
            and type(policy['group_sids']) is list and len(policy['group_sids']) <= 64
            and all(SID.fullmatch(value) for value in policy['group_sids'])
            and len(set(policy['group_sids'])) == len(policy['group_sids']),
            'Invalid member policy')
    require(command('testparm', '-s', '--parameter-name=security', str(MAIN)).strip().upper()
            == 'ADS' and command('testparm', '-s', '--parameter-name=server role', str(MAIN))
            .strip().lower() in ('auto', 'member server'), 'A Samba domain member is required')
    require(command('testparm', '-s', '--parameter-name=workgroup', str(MAIN)).strip().upper()
            == policy['domain'], 'Member workgroup differs from policy')
    return policy


@contextmanager
def locked():
    fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600, 'Invalid member lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def validate_name(name):
    require(isinstance(name, str) and NAME.fullmatch(name) and name not in RESERVED,
            'Use a lowercase share name with up to 32 letters, numbers, hyphens or underscores')


def resolve(sid, policy):
    require(sid in policy['group_sids'], 'Group SID is outside the member allowlist')
    fields = command('wbinfo', '--sid-to-name', sid).strip().rsplit(' ', 1)
    require(len(fields) == 2 and fields[1] == '2', 'Expected an office domain group')
    domain, separator, name = fields[0].partition('\\')
    require(separator and domain.upper() == policy['domain'] and LABEL.fullmatch(name),
            'Group name cannot be represented in this member configuration')
    require(command('wbinfo', '--name-to-sid', fields[0]).strip().split(' ', 1)[0] == sid,
            'Group resolution did not confirm the same SID')
    return {'sid': sid, 'name': name}


def render(shares, domain):
    metadata = {'domain': domain, 'shares': shares}
    lines = [PREFIX + json.dumps(metadata, sort_keys=True, separators=(',', ':'))]
    for share in shares:
        name = share['name']
        groups = share['groups']
        lines.extend(['', f'[{name}]', f'    path = {ROOT / name}',
                      '    read only = yes', '    guest ok = no', '    admin users =',
                      f'    force user = {FILE_OWNER}', '    force group =', '    follow symlinks = no',
                      '    wide links = no', '    nt acl support = no', '    create mask = 0600',
                      '    directory mask = 0700', '    inherit permissions = no',
                      '    inherit acls = no', '    access based share enum = yes'])
        if not groups:
            lines.append('    available = no')
        else:
            allowed = [group['sid'] for group in groups]
            writers = [group['sid'] for group in groups if group['access'] == 'write']
            lines.extend(['    valid users = ' + ' '.join(allowed), '    write list = ' + ' '.join(writers)])
    return '\n'.join(lines) + '\n'


def load_shares(policy):
    try:
        trusted(INCLUDE)
    except FileNotFoundError:
        return [], None
    previous = INCLUDE.read_text()
    first = previous.splitlines()[0]
    require(first.startswith(PREFIX), 'Managed Samba include has an unexpected format')
    data = json.loads(first[len(PREFIX):], object_pairs_hook=unique)
    require(data['domain'] == policy['domain'] and len(data['shares']) <= 64,
            'Managed include differs from the member policy')
    for share in data['shares']:
        validate_name(share['name'])
        require(len(share['groups']) <= GROUP_LIMIT, 'Too many groups on the share')
        seen = set()
        for group in share['groups']:
            require(SID.fullmatch(group['sid']) and group['sid'] not in seen and LABEL.fullmatch(group['name'])
                    and group['access'] in ('read', 'write'), 'Invalid managed group entry')
            seen.add(group['sid'])
    require(len({share['name'] for share in data['shares']}) == len(data['shares'])
            and previous == render(data['shares'], policy['domain']),
            'Managed file differs from its generated configuration')
    return data['shares'], previous


def file_owner():
    account = pwd.getpwnam(FILE_OWNER)
    require(account.pw_uid > 0 and account.pw_gid > 0
            and account.pw_shell in ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false'),
            'A dedicated non-login file owner is required')
    return account.pw_uid, account.pw_gid


def storage(name, *, create=False):
    trusted(ROOT, directory=True)
    owner = file_owner()
    path = ROOT / name
    if create and not os.path.lexists(path):
        path.mkdir(mode=0o700)
        os.chown(path, *owner)
    info = path.lstat()
    with open('/proc/self/mountinfo') as mounts:
        mounted = any(line.split(' ', 5)[4] == str(path) for line in mounts)
    require(stat.S_ISDIR(info.st_mode) and info.st_dev == ROOT.stat().st_dev and not mounted
            and (info.st_uid, info.st_gid) == owner
            and stat.S_IMODE(info.st_mode) == 0o700, 'Share data must be a private managed directory')


def validate_live_config(new, shares):
    trusted(MAIN)
    original = MAIN.read_text()
    includes = list(re.finditer(r'^[ \t]*include[ \t]*=[ \t]*(.*)$', original, re.M | re.I))
    require(len(includes) == 1 and includes[0][1].strip() == str(INCLUDE),
            'Configure the fixed managed include as the sole Samba include')
    require(not re.search(r'^\s*(?:config backend|registry shares)\s*=', original, re.M | re.I),
            'Registry-backed shares are outside the managed member layout')
    names = {share['name'] for share in shares}
    with tempfile.TemporaryDirectory(prefix='.smolofis-shares-', dir=MAIN.parent) as scratch:
        include = Path(scratch) / 'shares.conf'
        base = Path(scratch) / 'member.conf'
        span = includes[0].span(1)
        base.write_text(original[:span[0]] + str(include) + original[span[1]:])

        def configured_names():
            rendered = command('testparm', '-s', str(base))
            return {name.strip().casefold() for name in re.findall(r'^\[([^\]]+)\]', rendered, re.M)}

        include.write_text('')
        require(not names.intersection(configured_names()), 'A share already exists outside the managed include')
        include.write_text(new)
        require(names <= configured_names(), 'Samba did not load the proposed managed shares')


def sync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, text):
    if text is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            try:
                output.write(text)
                output.flush()
                os.fchmod(output.fileno(), 0o644)
                os.fsync(output.fileno())
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
    sync_parent(path)


def apply(new, previous, share, reconnect):
    try:
        publish(INCLUDE, new)
        command('smbcontrol', 'smbd', 'reload-config')
        if reconnect:
            command('smbcontrol', 'smbd', 'close-share', share)
    except (OSError, ValueError, subprocess.SubprocessError):
        try:
            publish(INCLUDE, previous)
            command('smbcontrol', 'smbd', 'reload-config')
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError('Share change failed and runtime rollback needs operator review') from error
        raise ValueError('Share change failed and the previous configuration was restored') from None


def snapshot(shares, policy):
    for share in shares:
        storage(share['name'])
        for group in share['groups']:
            require(resolve(group['sid'], policy)['name'] == group['name'],
                    'A configured group changed or could not be verified')
    return {'version': 1, 'server': policy['server'], 'observed_at': int(time.time()), 'shares': shares}


def revision(previous, policy):
    payload = json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(payload + b'\0' + (previous or '').encode()).hexdigest()


def prepare_change(action, name, readers, writers, shares, policy):
    validate_name(name)
    old = next((row for row in shares if row['name'] == name), None)
    require((old is None) == (action == 'create'), 'Share conflicts with the requested operation')
    desired = [share for share in shares if share is not old]
    if action != 'unshare':
        groups = [(sid, access) for access, items in (('read', readers), ('write', writers))
                  for sid in items]
        require(len(groups) <= GROUP_LIMIT and len({sid for sid, _ in groups}) == len(groups),
                'Use at most sixteen distinct approved groups with one access level each')
        desired.append({'name': name, 'groups': [
            {**resolve(sid, policy), 'access': access} for sid, access in sorted(groups)
        ]})
    require(len(desired) <= 64, 'Managed share limit reached')
    desired.sort(key=lambda share: share['name'])
    new = render(desired, policy['domain'])
    require(len(new.encode()) <= LIMIT, 'Managed share configuration is too large')
    validate_live_config(new, desired)
    if action != 'unshare':
        storage(name, create=action == 'create')
    return new, old is not None


def remote_input():
    frame = sys.stdin.buffer.read(2049)
    require(len(frame) <= 2048, 'Share request too large')
    body = json.loads(frame, object_pairs_hook=unique)
    require(isinstance(body, dict) and type(body.get('version')) is int and body['version'] == 1,
            'Invalid share request version')
    if body.get('action') == 'inventory':
        require(set(body) == {'version', 'action'}, 'Invalid inventory request')
    else:
        require(set(body) == {'version', 'action', 'name', 'read', 'write', 'revision'}
                and body['action'] in ('create', 'set-access', 'unshare')
                and isinstance(body['revision'], str) and re.fullmatch('[0-9a-f]{64}', body['revision'])
                and all(type(body[key]) is list and len(body[key]) <= GROUP_LIMIT
                        and all(isinstance(sid, str) and SID.fullmatch(sid) for sid in body[key])
                        for key in ('read', 'write'))
                and (body['action'] != 'unshare' or not (body['read'] or body['write'])),
                'Invalid share change request')
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    operations = parser.add_subparsers(dest='action', required=True)
    operations.add_parser('inventory')
    operations.add_parser('remote')
    operations.add_parser('backup')
    operations.add_parser('backups')
    operations.add_parser('office')
    restore = operations.add_parser('restore', allow_abbrev=False)
    restore.add_argument('timestamp')
    restore.add_argument('name')
    restore.add_argument('--yes', action='store_true', required=True)
    for action in ('create', 'set-access', 'unshare'):
        edit = operations.add_parser(action)
        edit.add_argument('name')
        if action != 'unshare':
            edit.add_argument('--read', action='append', default=[], metavar='GROUP-SID')
            edit.add_argument('--write', action='append', default=[], metavar='GROUP-SID')
    request = parser.parse_args()
    require(os.geteuid() == 0, 'Root is required on the Samba member')
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    remote = request.action == 'remote'
    body = remote_input() if remote else vars(request)
    action = body['action']
    with locked():
        if action != 'backups':
            require(not os.path.lexists(ROOT / '.member-restore'),
                    'Inspect interrupted member restore before managing shares')
        if not remote and action in ('backup', 'backups', 'restore', 'office'):
            sys.path.insert(0, '/usr/local/lib/smolofis')
            import member_backup
            return member_backup.execute(sys.modules[__name__], request)
        trusted(MAIN)
        policy = load_policy()
        shares, previous = load_shares(policy)
        if action == 'inventory':
            validate_live_config(render(shares, policy['domain']), shares)
            data = snapshot(shares, policy)
            if remote:
                data['revision'] = revision(previous, policy)
                data['approved_groups'] = sorted((resolve(sid, policy) for sid in policy['group_sids']),
                                                 key=lambda group: (group['name'].casefold(), group['sid']))
            print(json.dumps(data))
            return
        if remote and body['revision'] != revision(previous, policy):
            print('{"version":1,"outcome":"stale"}')
            return
        try:
            name = body['name']
            new, reconnect = prepare_change(action, name, body.get('read', []), body.get('write', []),
                                            shares, policy)
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
            if not remote:
                raise
            print('{"version":1,"outcome":"refused"}')
            return
        apply(new, previous, name, reconnect)
        if remote:
            print('{"version":1,"outcome":"applied"}')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        print(f'Shared folders: {error}', file=sys.stderr)
        sys.exit(1)
