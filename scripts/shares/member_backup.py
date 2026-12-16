"""Offline snapshots of private managed folders on one Samba member."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

BACKUPS = Path('/var/backups/smolofis-shares')
STAMP = re.compile(r'[0-9]{8}T[0-9]{6}Z')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def offline():
    # Winbind stays online for SID checks. smbd may be managed outside systemd.
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if (process / 'comm').read_bytes().startswith(b'smbd'):
                state = (process / 'stat').read_bytes().rsplit(b') ', 1)[1].split()[0]
                require(state == b'Z', 'Stop smbd and keep writers offline during member maintenance')
        except (FileNotFoundError, ProcessLookupError):
            continue


def check_mounts(*roots):
    with open('/proc/self/mountinfo') as mounts:
        for line in mounts:
            mount = line.split(' ', 5)[4]
            require(not any(mount.startswith(str(root) + '/') for root in roots),
                    'Nested mounts are unsupported in managed storage and backups')


def private(member, path):
    member.trusted(path, directory=True)
    require(stat.S_IMODE(path.stat().st_mode) == 0o700, 'Expected a private backup directory')


def fingerprint(root, owner):
    """Hash paths, numeric ownership, permissions, ACLs, xattrs and file contents."""
    digest = hashlib.sha256()

    def visit(path):
        info = path.lstat()
        directory = stat.S_ISDIR(info.st_mode)
        require(directory or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                'Links and special files are unsupported')
        require((info.st_uid, info.st_gid) == owner and not info.st_mode & 0o6000,
                'Unexpected owner or set-ID bit in share data')
        if path == root:
            require(directory and stat.S_IMODE(info.st_mode) == 0o700, 'Expected a private share root')
        attrs = [(key, os.getxattr(path, key).hex()) for key in sorted(os.listxattr(path))]
        record = [str(path.relative_to(root)), info.st_mode, info.st_uid, info.st_gid,
                  info.st_mtime_ns, attrs]
        if not directory:
            with path.open('rb') as stream:
                record.append(hashlib.file_digest(stream, 'sha256').hexdigest())
        digest.update(json.dumps(record, separators=(',', ':')).encode() + b'\n')
        if directory:
            for child in sorted(path.iterdir()):
                visit(child)

    visit(root)
    return digest.hexdigest()


def identity(member):
    member.trusted(member.MAIN)
    policy = member.load_policy()
    shares, _ = member.load_shares(policy)
    member.validate_live_config(member.render(shares, policy['domain']), shares)
    member.command('wbinfo', '-t')
    sids = member.command('net', 'getdomainsid').splitlines()
    require(len(sids) == 2 and all(re.search(r' S-1-5-21-[0-9]+-[0-9]+-[0-9]+$', row) for row in sids),
            'Could not verify member and domain SIDs')
    server = {'domain': policy['domain'], 'server': policy['server'], 'sids': sids,
              'config': hashlib.sha256(member.MAIN.read_bytes()).hexdigest()}
    return server, policy, {share['name']: share['groups'] for share in shares}


def grants(member, policy, groups):
    # None is a retained unshared folder. [] is a configured private share.
    for group in groups or []:
        require(member.resolve(group['sid'], policy)['name'] == group['name'],
                'A configured group has changed')
    return groups


def copy_verified(source, target, owner, expected):
    subprocess.run(['/usr/bin/cp', '--archive', '--one-file-system', '--reflink=auto',
                    '--', source, target], check=True)
    require(fingerprint(target, owner) == expected, 'Copy lost file contents or metadata')


def sync(path):
    subprocess.run(['/usr/bin/sync', '-f', path], check=True)


def backup(member, server, policy, shares, owner, *, office=None):
    names = sorted(path.name for path in member.ROOT.iterdir())
    require(names and shares.keys() <= set(names), 'Missing managed share data')
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    destination = BACKUPS / stamp
    require(not os.path.lexists(destination), 'Backup timestamp already exists')
    stage = Path(tempfile.mkdtemp(prefix='.partial-', dir=BACKUPS))
    try:
        folders = {}
        for name in names:
            member.validate_name(name)
            member.storage(name)
            source = member.ROOT / name
            groups = grants(member, policy, shares.get(name))
            digest = fingerprint(source, owner)
            copy_verified(source, stage / name, owner, digest)
            folders[name] = {'groups': groups, 'sha256': digest}
        record = {'version': 1, 'member': server, 'folders': folders}
        if office:
            record['office'] = office
        index = json.dumps(record, sort_keys=True)
        require(len(index.encode()) <= member.LIMIT, 'Member backup index too large')
        (stage / 'index.json').write_text(index)
        sync(stage)
        offline()
        stage.rename(destination)
        member.sync_parent(destination)
        return stamp, hashlib.sha256(index.encode()).hexdigest()
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def read_index(member, source):
    private(member, source)
    path = source / 'index.json'
    member.trusted(path, private=True)
    index = json.loads(path.read_text(), object_pairs_hook=member.unique)
    require(index['version'] == 1 and isinstance(index['folders'], dict), 'Invalid backup index')
    for name in index['folders']:
        member.validate_name(name)
    return index


def exchange(staged, live):
    # Debian 13 coreutils uses renameat2(RENAME_EXCHANGE). Never fall back to copying.
    subprocess.run(['/usr/bin/mv', '--exchange', '--no-copy', '-T', '--', staged, live], check=True)


def install(member, name, stage, expected, owner):
    live = member.ROOT / name
    staged = stage / name
    candidate = staged.stat().st_ino
    replacing = os.path.lexists(live)
    if replacing:
        member.storage(name)
    offline()
    try:
        if replacing:
            exchange(staged, live)
        else:
            staged.rename(live)
        sync(live)
        member.storage(name)
        require(fingerprint(live, owner) == expected, 'Installed folder verification failed')
        offline()
    except BaseException:
        # The exchange may have finished even if the child was interrupted.
        if os.path.lexists(live) and live.lstat().st_ino == candidate:
            if replacing:
                exchange(staged, live)
            else:
                live.rename(staged)
            sync(stage)
        raise


def restore(member, request, server, policy, shares, owner, stage):
    name = request.name
    member.validate_name(name)
    require(STAMP.fullmatch(request.timestamp), 'Invalid member backup timestamp')
    source = BACKUPS / request.timestamp
    index = read_index(member, source)
    require(index['member'] == server, 'Member identity or Samba configuration differs')
    require(name in index['folders'], 'Folder absent from backup')
    saved = index['folders'][name]
    require(saved['groups'] == grants(member, policy, shares.get(name)),
            'Share grants or publication state differ from the backup')
    expected = saved['sha256']
    require(fingerprint(source / name, owner) == expected, 'Backup contents or metadata changed')
    if os.path.lexists(member.ROOT / name):
        fingerprint(member.ROOT / name, owner)  # Refuse to discard an unexpected live tree.
    stage.mkdir(mode=0o700)
    try:
        copy_verified(source / name, stage / name, owner, expected)
        sync(stage)
        install(member, name, stage, expected, owner)
    except BaseException:
        # Never delete a possible displaced original after an ambiguous exchange.
        print(f'Restore failed. Keep SMB offline and inspect {stage} and {member.ROOT / name}.',
              file=sys.stderr)
        raise
    shutil.rmtree(stage)
    print('Folder restored. Review permissions before restarting SMB.')


def office_request(member):
    """Separate forced command. Accept no paths, folder selectors or access changes."""
    data = sys.stdin.buffer.read(1025)
    require(len(data) <= 1024, 'Oversized office request')
    request = json.loads(data, object_pairs_hook=member.unique)
    keys = {'action', 'set', 'domain_sid'}
    require(isinstance(request, dict) and request.get('action') in
            ('backup', 'confirm', 'verify', 'restore', 'vault-store', 'vault-fetch'),
            'Unknown office request')
    if request['action'] != 'backup':
        keys.update(('timestamp', 'sha256'))
        require(STAMP.fullmatch(request['timestamp']) and re.fullmatch('[a-f0-9]{64}', request['sha256']),
                'Invalid snapshot reference')
    require(set(request) == keys and re.fullmatch('[a-f0-9]{64}', request['set'])
            and re.fullmatch(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+', request['domain_sid']),
            'Invalid office request')
    return request


def checked_index(member, request, server, source):
    index = read_index(member, source)
    require(index.get('office') == request['set'] and index['member'] == server
            and hashlib.sha256((source / 'index.json').read_bytes()).hexdigest() == request['sha256'],
            'Wrong member or recovery set')
    require({entry.name for entry in source.iterdir()} == set(index['folders']) | {'index.json'},
            'Unexpected member backup layout')
    return index['folders']


def office_restore(member, request, server, policy, shares, owner, stage):
    source = BACKUPS / request['timestamp']
    folders = checked_index(member, request, server, source)
    require(folders and {p.name for p in member.ROOT.iterdir()} <= folders.keys()
            and shares.keys() == {name for name, item in folders.items() if item['groups'] is not None},
            'Folder inventory changed')
    for name, item in folders.items():
        require(item['groups'] == grants(member, policy, shares.get(name))
                and fingerprint(source / name, owner) == item['sha256'], 'Changed grants or backup data')
        if request['action'] == 'confirm':
            require(fingerprint(member.ROOT / name, owner) == item['sha256'], 'Files changed during backup')
        elif os.path.lexists(member.ROOT / name):
            fingerprint(member.ROOT / name, owner)
    if request['action'] in ('verify', 'confirm'):
        offline()
        return
    stage.mkdir(mode=0o700)
    installed = []
    try:
        for name, item in folders.items():
            copy_verified(source / name, stage / name, owner, item['sha256'])
        sync(stage)
        for name, item in folders.items():
            install(member, name, stage, item['sha256'], owner)
            installed.append(name)
        offline()
    except BaseException:
        # Preserve the stage even on successful rollback for operator inspection.
        for name in reversed(installed):
            if (stage / name).exists():
                exchange(stage / name, member.ROOT / name)
            else:
                (member.ROOT / name).rename(stage / name)
        sync(stage)
        raise
    shutil.rmtree(stage)


def execute(member, request):
    office = office_request(member) if request.action == 'office' else None
    if request.action == 'backup' or (office and office['action'] in ('backup', 'vault-fetch')):
        member.trusted(BACKUPS.parent, directory=True)
        BACKUPS.mkdir(mode=0o700, exist_ok=True)
    private(member, BACKUPS)
    if request.action == 'backups':
        for source in sorted(BACKUPS.iterdir()):
            if STAMP.fullmatch(source.name):
                print(source.name, *sorted(read_index(member, source)['folders']))
        return
    member.trusted(member.ROOT, directory=True)
    stage = member.ROOT / '.member-restore'
    check_mounts(member.ROOT, BACKUPS)
    # Upload reads only the private, previously sealed snapshot. The member
    # lock still excludes concurrent backup, recovery and share edits.
    if not office or office['action'] != 'vault-store':
        offline()
    server, policy, shares = identity(member)
    owner = member.file_owner()
    if office:
        require(server['sids'][1].split()[-1] == office['domain_sid'], 'Wrong office domain')
        if office['action'] in ('vault-store', 'vault-fetch'):
            import office_vault

            def validate(source):
                folders = checked_index(member, office, server, source)
                for name, item in folders.items():
                    require(fingerprint(source / name, owner) == item['sha256'], 'Member integrity failure')
                return folders

            office_vault.member_transfer(member, office, BACKUPS / office['timestamp'], validate)
        elif office['action'] == 'backup':
            stamp, digest = backup(member, server, policy, shares, owner, office=office['set'])
            office.update(timestamp=stamp, sha256=digest)
        else:
            office_restore(member, office, server, policy, shares, owner, stage)
        print(json.dumps(office))
    elif request.action == 'backup':
        print(backup(member, server, policy, shares, owner)[0])
    else:
        restore(member, request, server, policy, shares, owner, stage)
