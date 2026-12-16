"""Worker-only Office write-list management for a local standalone file server."""
import configparser
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

CONFIG = Path('/etc/smolofis/standalone-smb/smb.conf')
LOCK = Path('/run/smolofis-gitea-maintenance.lock')
CONTAINER = 'smolofis-standalone-smb'
ACCOUNT = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')
SECTION = re.compile(r'^\s*\[([^\]]+)\]\s*$')


def require(condition):
    if not condition:
        raise ValueError('Unsupported standalone Office configuration')


def docker(*args):
    return subprocess.run(['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', *args], check=True, capture_output=True,
                          timeout=8, text=True).stdout


def command(*args):
    return docker('exec', CONTAINER, *args)


def tokens(value):
    entries = value.replace(',', ' ').split()
    require(all(ACCOUNT.fullmatch(entry.removeprefix('@')) for entry in entries))
    return entries


def rewrite(original, entries, parameter='write list'):
    require(parameter in ('write list', 'read list'))
    lines = original.splitlines(keepends=True)
    sections = [(i, match[1].casefold()) for i, line in enumerate(lines)
                if (match := SECTION.fullmatch(line.rstrip('\r\n')))]
    starts = [i for i, section in sections if section == 'office']
    require(len(starts) == 1 and not any(line.rstrip().endswith('\\') for line in lines))
    start = starts[0]
    end = next((i for i, _ in sections if i > start), len(lines))
    positions = [i for i in range(start + 1, end) if re.match(rf'^\s*{parameter}\s*=', lines[i], re.I)]
    require(len(positions) <= 1)
    previous = tokens(lines[positions[0]].split('=', 1)[1]) if positions else []
    if entries is not None:
        line = f'    {parameter} = ' + ' '.join(entries) + '\n'
        if positions:
            lines[positions[0]] = line
        else:
            require(lines[start].endswith('\n'))
            lines.insert(start + 1, line)
    return previous, ''.join(lines)


def config_path():
    mounts = json.loads(docker('inspect', '--format', '{{json .Mounts}}', CONTAINER))
    destinations = [m['Destination'] for m in mounts if m['Type'] == 'bind'
                    and m['Source'] == str(CONFIG.parent) and m['Destination'] in ('/config', '/etc/samba')]
    require(len(destinations) == 1)
    path = destinations[0] + '/smb.conf'
    launch = docker('inspect', '--format', '{{json .Path}}\n{{json .Args}}', CONTAINER).splitlines()
    program, args = map(json.loads, launch)
    explicit = []
    for index, arg in enumerate(args):
        if arg in ('-s', '--configfile'):
            require(index + 1 < len(args))
            explicit.append(args[index + 1])
        elif arg.startswith('--configfile='):
            explicit.append(arg.split('=', 1)[1])
        elif arg.startswith('-s') and not arg.startswith('--') and len(arg) > 2:
            explicit.append(arg[2:])
    if explicit:
        require(Path(program).name == 'smbd' and explicit == [path])
    else:
        default = re.search(r'^\s*CONFIGFILE:\s*(/[^\s]+)$', command('smbd', '-b'), re.M)
        require(default)
        command('test', default[1], '-ef', path)
    return path


def inventory(original, config):
    conf = configparser.ConfigParser(interpolation=None)
    conf.read_string(command('testparm', '-s', config))
    sections = {s.lower(): conf[s] for s in conf.sections()}
    office, public = sections['office'], sections['public']
    # Inherited service parameters or external includes can override local grants.
    require(not re.search(r'^\s*(?:include|config backend|registry shares)\s*=', original, re.M | re.I))
    supported = {'path', 'comment', 'read only', 'guest ok', 'write list', 'force user',
                 'create mask', 'directory mask', 'force create mode', 'force directory mode',
                 'browseable', 'inherit permissions', 'valid users'}
    require(not (set(office) - supported - {'hosts allow', 'hosts deny', 'server smb encrypt', 'read list'}))
    global_options = sections['global']
    require(not (set(global_options) & (supported | {'admin users', 'invalid users', 'read list',
                'force group', 'guest only', 'vfs objects'})))
    require(command('testparm', '-s', '--parameter-name=server role', config).strip() == 'standalone server')
    require(office['path'] == '/shares/office' and public['path'] == '/shares/public'
            and office.get('guest ok', 'No') == 'No'
            and public.get('guest ok') == 'Yes' and public.get('read only', 'Yes') == 'Yes'
            and not public.get('admin users'))
    default_write = office.get('read only', 'Yes') == 'No'
    parameter = 'read list' if default_write else 'write list'
    entries, _ = rewrite(original, None, parameter)
    require(tokens(office.get(parameter, '')) == entries)
    if default_write:
        require(not office.get('write list') and not any(e.startswith('@') for e in entries))
    else:
        require(not office.get('read list'))
    admitted = tokens(office.get('valid users', ''))
    if default_write:
        require(admitted and not any(e.startswith('@') for e in admitted))
    forced = office.get('force user', '')
    require(not forced or ACCOUNT.fullmatch(forced))
    names = []
    identities = {}
    guest = command('testparm', '-s', '--parameter-name=guest account', config).strip()
    public_writers = tokens(public.get('write list', ''))
    guest_groups = command('id', '-Gn', guest).split()
    require(guest not in public_writers and not any('@' + g in public_writers for g in guest_groups))
    records = command('pdbedit', '-s', config, '-L', '-v').split('Unix username:')
    for record in records[1:]:
        name = record.splitlines()[0].strip()
        flags = re.search(r'^Account Flags:\s*\[([^\]]+)\]', record, re.M)
        require(flags)
        if 'D' in flags[1] or 'U' not in flags[1] or name == guest:
            continue
        require(ACCOUNT.fullmatch(name))
        sid = re.search(r'^User SID:\s*(S-1-[0-9-]+)\s*$', record, re.M)
        require(sid)
        identities[name] = sid[1]
        names.append(name)
    require(len(names) <= 200 and len(set(names)) == len(names))
    # Pass account names as positional arguments, and ask the kernel to check the
    # root directory under Samba's Unix identity (including groups and ACL mask).
    probe = """
        set -eu
        forced=$1
        shift
        for name do
            unix_user=${forced:-$name}
            test "$(id -u "$unix_user")" != 0
            rights=$(runuser -u "$unix_user" -- sh -ec '
                cd /shares/office
                test -r .
                if test -w .; then echo write; else echo read; fi')
            printf '%s:%s:%s\n' "$name" "$rights" "$(id -Gn "$name")"
        done
    """
    output = command('sh', '-c', probe, 'office-access', forced, *names)
    rows = []
    for expected, line in zip(names, output.splitlines(), strict=True):
        name, rights, memberships = line.split(':', 2)
        require(name == expected and rights in ('read', 'write'))
        groups = memberships.split()
        require(not admitted or name in admitted or any('@' + g in admitted for g in groups))
        rows.append(dict(name=name, direct=(name not in entries if default_write else name in entries),
                         groups=[] if default_write else [g for g in groups if '@' + g in entries],
                         writable=rights == 'write'))
    rows.sort(key=lambda row: row['name'])
    revision = hashlib.sha256(original.encode() + json.dumps([rows, identities], sort_keys=True).encode()).hexdigest()
    return dict(revision=revision, accounts=rows), entries, parameter


def publish(body, mode):
    with tempfile.NamedTemporaryFile(dir=CONFIG.parent, delete=False) as tmp:
        path = Path(tmp.name)
    try:
        with path.open('wb') as output:
            output.write(body.encode())
            os.fchown(output.fileno(), 0, 0)
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        os.replace(path, CONFIG)
        fd = os.open(CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        path.unlink(missing_ok=True)


def execute(request):
    for path in (CONFIG, *CONFIG.parents):
        info = path.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022
                and (stat.S_ISDIR(info.st_mode) if path != CONFIG else
                     stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 65536
                     and info.st_gid == 0))
    mode = stat.S_IMODE(CONFIG.stat().st_mode)
    original = CONFIG.read_bytes().decode()
    try:
        config = config_path()
        state, entries, parameter = inventory(original, config)
    except (ValueError, KeyError, configparser.Error, subprocess.SubprocessError):
        if request['action'] == 'inventory':
            raise
        return {'version': 1, 'outcome': 'refused'}
    if request['action'] == 'inventory':
        return state
    require(request['action'] in ('grant-write', 'revoke-write') and request['name'] == 'office')
    if request['revision'] != state['revision']:
        return {'version': 1, 'outcome': 'stale'}
    name = request['user']
    row = next((r for r in state['accounts'] if r['name'] == name), None)
    if row is None or (request['action'] == 'grant-write' and not row['writable']):
        return {'version': 1, 'outcome': 'refused'}
    desired = [entry for entry in entries if entry != name]
    action_that_adds_entry = 'grant-write' if parameter == 'write list' else 'revoke-write'
    if request['action'] == action_that_adds_entry:
        desired.append(name)
    if set(desired) != set(entries):
        _, new = rewrite(original, desired, parameter)
        if CONFIG.read_bytes() != original.encode():
            return {'version': 1, 'outcome': 'stale'}
        try:
            publish(new, mode)
            actual = command('testparm', '-s', '--section-name=Office', f'--parameter-name={parameter}', config)
            require(tokens(actual) == desired)
            command('smbcontrol', '-s', config, 'smbd', 'reload-config')
        except Exception:
            publish(original, mode)
            command('smbcontrol', '-s', config, 'smbd', 'reload-config')
            return {'version': 1, 'outcome': 'restored'}
    return {'version': 1, 'outcome': 'applied'}


if __name__ == '__main__':
    request = json.load(sys.stdin)
    with LOCK.open('rb') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if request['action'] == 'inventory':
                raise
            result = {'version': 1, 'outcome': 'busy'}
        else:
            result = execute(request)
        print(json.dumps(result))
