"""Encrypted SFTP storage for matched appliance and member snapshots."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

CONFIG = Path('/etc/smolofis')
APPLIANCE = Path('/var/lib/smolofis/office-backups')
MEMBER = Path('/var/backups/smolofis-shares')
STAMP = re.compile(r'[0-9]{8}T[0-9]{6}Z')
HEX = re.compile(r'[a-f0-9]{64}')
MARK = 'smolofis-office-v1'
READY = 'verified'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def catalog(rows, machine=None):
    """Ignore unrelated and unfinished uploads. Never choose between duplicates."""
    members, appliances = {}, {}
    for row in rows:
        tags = set(row.get('tags') or [])
        if not {MARK, READY} <= tags:
            continue
        role = row['hostname']
        if role == 'smolofis-member':
            root, records = MEMBER, members
        elif role == 'smolofis-appliance' and machine and 'device-' + machine in tags:
            root, records = APPLIANCE, appliances
            tags.remove('device-' + machine)
        else:
            continue
        keys = tags - {MARK, READY}
        require(len(keys) == 1 and HEX.fullmatch(row['id']), 'Invalid vault record')
        key = keys.pop()
        require(HEX.fullmatch(key) and len(row['paths']) == 1, 'Invalid vault set')
        name = Path(row['paths'][0]).name
        require(STAMP.fullmatch(name) and row['paths'] == [str(root / name)], 'Invalid snapshot path')
        require(key not in records, 'Duplicate verified snapshot')
        records[key] = (name, row['id'])
    pairs = {}
    for key, (name, snapshot) in appliances.items():
        require(key in members and name not in pairs, 'Missing member snapshot or ambiguous timestamp')
        pairs[name] = (key, snapshot, members[key][1])
    return members, pairs


class Vault:
    def __init__(self, helper, *, member=False):
        def private(name):
            path = CONFIG / ('office-vault-' + name)
            helper.trusted(path, private=True)
            return path

        address = str(ipaddress.IPv4Address(private('address').read_text().strip()))
        password = private('member-password' if member else 'password')
        require(32 <= password.stat().st_size <= 1024, 'Invalid vault password file')
        phrase = password.read_bytes().strip()
        require(len(phrase) >= 32 and len(phrase.splitlines()) == 1, 'Invalid vault password')
        if not member:
            peer_password = private('member-password')
            require(peer_password.stat().st_size <= 1024 and peer_password.read_bytes().strip() != phrase,
                    'Use separate repository passwords')
        host = ('smolofis-member-vault@' if member else 'smolofis-vault@') + address
        ssh = ('/usr/bin/ssh -T -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes '
               '-o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o IdentityAgent=none '
               '-o ClearAllForwardings=yes -o ConnectTimeout=10 '
               f'-o UserKnownHostsFile={private("known-hosts")} -i {private("key")} -s {host} sftp')
        self.command = ['/usr/bin/restic', '--no-cache', '--password-file', str(password),
                        '-r', 'sftp:' + host + ':office', '-o', 'sftp.command=' + ssh]
        self.peer = None if member else Vault(helper, member=True)

    def run(self, *args):
        return subprocess.run([*self.command, *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, check=True, timeout=3600,
                              env={'PATH': '/usr/bin:/bin', 'HOME': '/root', 'LC_ALL': 'C'}).stdout

    def inventory(self, machine=None):
        # Never accept a controller snapshot or deletion ID from the member repository.
        def rows(repository, role):
            return [row for row in json.loads(repository.run('snapshots', '--json'))
                    if row['hostname'] == role]

        if not self.peer:
            return catalog(rows(self, 'smolofis-member'))
        return catalog(rows(self.peer, 'smolofis-member') + rows(self, 'smolofis-appliance'), machine)

    def retrieve(self, snapshot, destination, validate, *, publish, before_publish=None):
        require(HEX.fullmatch(snapshot), 'Invalid snapshot ID')
        with tempfile.TemporaryDirectory(dir=destination.parent, prefix='.vault-') as tmp:
            self.run('restore', snapshot, '--verify', '--target', tmp)
            source = Path(tmp) / destination.relative_to('/')
            result = validate(source)
            if publish:
                existing = os.path.lexists(destination)
                if existing:
                    require(validate(destination) == result, 'Conflicting local snapshot')
                if before_publish:
                    before_publish(result)
                if not existing:
                    require(not os.path.lexists(destination), 'Local snapshot appeared during fetch')
                    subprocess.run(['/usr/bin/sync', '-f', tmp], check=True)
                    source.rename(destination)
                    subprocess.run(['/usr/bin/sync', '-f', destination.parent], check=True)
            return result

    def store(self, source, key, validate, machine=None):
        members, pairs = self.inventory(machine)
        existing = pairs.get(source.name) if machine else members.get(key)
        if existing:
            require(existing[0] == (key if machine else source.name), 'Conflicting vault snapshot')
            require(self.retrieve(existing[1], source, validate, publish=False) == validate(source),
                    'Vault content differs')
            return
        if machine:
            require(key in members, 'Member upload missing from this repository')
        tags = ['--tag', MARK, '--tag', key]
        if machine:
            tags.extend(['--tag', 'device-' + machine])
        role = 'smolofis-appliance' if machine else 'smolofis-member'
        result = self.run('backup', '--json', '--host', role, *tags, str(source))
        snapshot = json.loads(result.splitlines()[-1])['snapshot_id']
        require(self.retrieve(snapshot, source, validate, publish=False) == validate(source),
                'Restored snapshot differs from source')
        self.run('tag', '--add', READY, snapshot)

    def prune(self, machine, keep, confirmed, *, expected=None):
        require(keep > 0, 'Keep at least one complete recovery set')
        _, pairs = self.inventory(machine)
        if expected is not None:
            name, key = expected
            require(name == max(pairs, default=None) and pairs[name][0] == key,
                    'Latest upload does not match the newest verified pair')
        expired = sorted(pairs)[:-keep]
        for name in expired:
            print('Expire' if confirmed else 'Would expire', name, flush=True)
        if confirmed and expired:
            self.run('check', '--read-data')
            self.peer.run('check', '--read-data')
            require(self.inventory(machine)[1] == pairs, 'Vault changed during retention check')
            # Remove controller records first. An interruption can leave an
            # orphan member copy, never a published set missing its member.
            self.run('forget', '--prune', *(pairs[name][1] for name in expired))
            self.peer.run('forget', '--prune', *(pairs[name][2] for name in expired))
        return len(expired)


def member_transfer(member, request, source, validate):
    vault = Vault(member, member=True)
    key = request['set']
    if request['action'] == 'vault-store':
        validate(source)
        vault.store(source, key, validate)
    else:
        name, snapshot = vault.inventory()[0][key]
        require(name == source.name, 'Member timestamp differs')
        vault.retrieve(snapshot, source, validate, publish=True)


def arguments(argv):
    parser = argparse.ArgumentParser(prog='smolofis-backup office-vault', allow_abbrev=False)
    actions = parser.add_subparsers(dest='action', required=True)
    for action in ('list', 'run', 'status', 'test-alert'):
        actions.add_parser(action)
    actions.add_parser('init').add_argument('repository', choices=('appliance', 'member'))
    for action in ('store', 'fetch'):
        actions.add_parser(action).add_argument('name')
    prune = actions.add_parser('prune', allow_abbrev=False)
    prune.add_argument('--keep', required=True, type=int)
    prune.add_argument('--yes', action='store_true')
    return parser.parse_args(argv)


def execute(ad, argv):
    args = arguments(argv)
    if args.action == 'test-alert':
        import office_alerts
        return office_alerts.execute(ad, test=True)
    if args.action in ('run', 'status'):
        import office_schedule
        return office_schedule.execute(ad, args.action)
    machine = ad.machine_digest()
    vault = Vault(ad)
    if args.action == 'init':
        (vault.peer if args.repository == 'member' else vault).run('init')
        return
    if args.action == 'prune':
        vault.prune(machine, args.keep, args.yes)
        return
    if args.action == 'list':
        for name in sorted(vault.inventory(machine)[1]):
            print(name)
        return
    transfer(ad, args, vault, machine)
    print(args.name)


def transfer(ad, args, vault, machine):
    import office_recovery as office

    require(STAMP.fullmatch(args.name), 'Invalid office timestamp')
    root = ad.ROOT / 'office-backups'
    root.mkdir(mode=0o700, exist_ok=True)
    ad.trusted(root, directory=True, private=True)
    source = root / args.name
    sid = ad.read_json(ad.STATE, limit=4096, private=True)['domain_sid']

    def validate(path):
        require({entry.name for entry in path.iterdir()} ==
                {'office.json', 'directory.tar.gz', 'directory.tar.gz.sha256', 'gitea.tar.gz'},
                'Unexpected appliance backup layout')
        receipt = office.OfficeRestore(ad, path.parent, args.name, None, sid).reference
        checksum = path / 'directory.tar.gz.sha256'
        ad.trusted(checksum, private=True)
        require(checksum.stat().st_size < 128 and checksum.read_text() ==
                office.digest(path / 'directory.tar.gz') + '  directory.tar.gz\n', 'Invalid sidecar')
        return receipt, office.digest(path / 'office.json')

    if args.action == 'store':
        reference, _ = validate(source)
        office.contact(ad, 'vault-store', reference)
        vault.store(source, reference['set'], validate, machine)
        return reference['set']
    else:
        key, snapshot, _ = vault.inventory(machine)[1][args.name]

        def fetch(path):
            result = validate(path)
            require(result[0]['set'] == key, 'Wrong recovery set')
            return result

        vault.retrieve(snapshot, source, fetch, publish=True,
                       before_publish=lambda result: office.contact(ad, 'vault-fetch', result[0]))
