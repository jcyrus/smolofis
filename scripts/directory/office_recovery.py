"""One recovery set for the native directory, stopped Gitea and one offline SMB member."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

import directory_recovery as directory
from directory_recovery import require, run
import gitea_browser

CONFIG = Path('/etc/smolofis')
STAMP = re.compile(r'[0-9]{8}T[0-9]{6}Z')
HEX = re.compile(r'[a-f0-9]{64}')
GITEA = Path('/var/lib/smolofis/gitea')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def ssh_command(ad):
    endpoint = ad.read_json(CONFIG / 'office-member.json', limit=512, private=True)
    require(set(endpoint) == {'address'} and type(endpoint['address']) is str, 'Invalid member endpoint')
    address = ipaddress.IPv4Address(endpoint['address'])
    key = CONFIG / 'office-member-key'
    hosts = CONFIG / 'office-member-known-hosts'
    for path in (key, hosts):
        ad.trusted(path, private=True)
    return ['/usr/bin/ssh', '-T', '-F', '/dev/null', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(hosts), '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=10',
            '-i', str(key), 'smolofis-recovery@' + str(address)]


def validate_receipt(request, reply):
    expected = dict(request)
    if request['action'] == 'backup':
        require(STAMP.fullmatch(reply['timestamp']) and HEX.fullmatch(reply['sha256']),
                'Invalid member backup receipt')
        expected.update(timestamp=reply['timestamp'], sha256=reply['sha256'])
    require(reply == expected, 'Mismatched member receipt')
    return {key: expected[key] for key in ('set', 'domain_sid', 'timestamp', 'sha256')}


def contact(ad, action, reference):
    print(f'Checking member response for {action}.', file=sys.stderr, flush=True)
    request = dict(reference, action=action)
    with tempfile.TemporaryFile() as output:
        subprocess.run(ssh_command(ad), input=json.dumps(request).encode(), stdout=output,
                       timeout=3600, check=True)
        require(output.tell() <= 1024, 'Member receipt too large')
        output.seek(0)
        return validate_receipt(request, json.load(output, object_pairs_hook=ad.unique_object))


def docker(*args):
    return run('/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', *args, timeout=30)


def stopped_gitea():
    """Check actual container settings, including any Compose overrides."""
    info, runner = json.loads(docker('inspect', '--type', 'container', 'smolofis-gitea', 'smolofis-gitea-runner'))
    for container in (info, runner):
        state = container['State']
        require(state['Status'] in ('exited', 'created') and not state['Running'] and state['Pid'] == 0,
                'Stop Gitea and its runner before office maintenance')
    config = info['Config']
    image, = json.loads(docker('image', 'inspect', info['Image']))
    require(config['Image'] == 'gitea/gitea:' + gitea_browser.VERSION
            and config['Labels']['com.docker.compose.project'] == 'smolofis'
            and all(config[k] == image['Config'][k] for k in ('Cmd', 'Entrypoint')),
            'Unexpected Gitea image or command')
    mounts = [m for m in info['Mounts'] if m['Destination'] == '/data' or m['Destination'].startswith('/data/')]
    require(len(mounts) == 1 and mounts[0]['Type'] == 'bind' and mounts[0]['Destination'] == '/data'
            and mounts[0]['Source'] == str(GITEA) and mounts[0]['RW']
            and GITEA.resolve(strict=True) == GITEA and GITEA.is_dir(), 'Unexpected Gitea storage')
    active = docker('ps', '--no-trunc', '--quiet').split()
    if active:
        for other in json.loads(docker('inspect', '--type', 'container', *active)):
            for mount in other['Mounts']:
                if mount.get('RW') and mount.get('Source'):
                    source = Path(mount['Source']).resolve()
                    require(not (GITEA.is_relative_to(source) or source.is_relative_to(GITEA)),
                            'Another container can write Gitea storage')
    env = dict(item.split('=', 1) for item in config['Env'])
    service = {'image': config['Image'], 'container_name': 'smolofis-gitea', 'environment': env,
               'volumes': [{'type': 'bind', 'source': str(GITEA), 'target': '/data'}]}
    return {'services': {'gitea': service}}


def settings_hash(compose):
    return hashlib.sha256(json.dumps(compose, sort_keys=True).encode()).hexdigest()


def backup(ad, root, server, sid):
    name = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    destination = root / name
    require(not os.path.lexists(destination), 'Duplicate office backup timestamp')
    stage = Path(tempfile.mkdtemp(dir=root, prefix='.partial-'))
    try:
        reference = contact(ad, 'backup', {'set': secrets.token_hex(32), 'domain_sid': sid})
        with (stage / 'directory.tar.gz').open('xb') as output:
            subprocess.run(['/usr/bin/python3', '-I', directory.HELPER, 'backup'], stdout=output, check=True)
        directory_hash = digest(stage / 'directory.tar.gz')
        ad.exclusive(stage / 'directory.tar.gz.sha256', (directory_hash + '  directory.tar.gz\n').encode())
        archive = stage / 'gitea.tar.gz'
        run('/usr/bin/tar', '--numeric-owner', '-czf', archive, '-C', ad.ROOT, 'gitea', timeout=3600)
        for item in (archive, stage / 'directory.tar.gz'):
            run('/usr/bin/gzip', '-t', item, timeout=3600)
        require(stopped_gitea() == server, 'Gitea changed during backup')
        directory.check_maintenance()
        contact(ad, 'confirm', reference)
        manifest = {'version': 1, 'name': name, 'member': reference, 'directory': directory_hash,
                    'gitea': digest(archive), 'settings': settings_hash(server)}
        ad.exclusive(stage / 'office.json', json.dumps(manifest, sort_keys=True).encode())
        run('/usr/bin/sync', '-f', stage)
        stage.rename(destination)
        ad.sync_directory(root)
        return name
    finally:
        if stage.exists():
            shutil.rmtree(stage)


class OfficeRestore:
    def __init__(self, ad, root, name, server, sid):
        require(STAMP.fullmatch(name), 'Invalid office timestamp')
        self.ad = ad
        self.server = server
        self.source = root / name
        ad.trusted(self.source, directory=True, private=True)
        manifest = ad.read_json(self.source / 'office.json', limit=2048, private=True)
        self.reference = manifest['member']
        require(manifest['version'] == 1 and manifest['name'] == name
                and HEX.fullmatch(manifest['settings'])
                and (server is None or manifest['settings'] == settings_hash(server))
                and set(self.reference) == {'set', 'domain_sid', 'timestamp', 'sha256'}
                and self.reference['domain_sid'] == sid and HEX.fullmatch(self.reference['set'])
                and STAMP.fullmatch(self.reference['timestamp']) and HEX.fullmatch(self.reference['sha256']),
                'Wrong recovery set, domain or Gitea settings')
        for component in ('directory', 'gitea'):
            path = self.source / (component + '.tar.gz')
            ad.trusted(path, private=True)
            require(digest(path) == manifest[component], 'Office archive checksum mismatch')

    def stage(self, data):
        print('Checking staged Gitea storage and removing old browser sessions.', file=sys.stderr)
        run('/usr/bin/tar', '--numeric-owner', '-xzf', self.source / 'gitea.tar.gz',
            '-C', data, 'gitea', timeout=3600)
        gitea_browser.state_path(data / 'gitea', directory=True)
        gitea_browser.sanitize_restore(data / 'gitea/gitea', self.server)
        contact(self.ad, 'verify', self.reference)
        require(stopped_gitea() == self.server, 'Gitea changed during verification')
        directory.check_maintenance()
        run('/usr/bin/sync', '-f', data)

    def finish(self, data):
        # Called only after the restored directory passes DNS, LDAPS and enrollment.
        require(stopped_gitea() == self.server, 'Gitea changed during recovery')
        marker = data / 'member-uncertain'
        self.ad.exclusive(marker, json.dumps(self.reference).encode())
        try:
            contact(self.ad, 'restore', self.reference)
        except BaseException:
            print('Member outcome uncertain. Check the member before any retry.', file=sys.stderr)
            raise
        marker.unlink()


def execute(ad, plan, args):
    root = ad.ROOT / 'office-backups'
    if args.command == 'office-backup':
        root.mkdir(mode=0o700, exist_ok=True)
    ad.trusted(root, directory=True, private=True)
    print('Checking that the console, worker, Gitea and runner are stopped.', file=sys.stderr)
    directory.check_maintenance()
    server = stopped_gitea()
    require(ad.directory_running(), 'Office recovery requires the directory online')
    state = ad.read_json(ad.STATE, limit=4096, private=True)
    if args.command == 'office-backup':
        return backup(ad, root, server, state['domain_sid'])
    else:
        office = OfficeRestore(ad, root, args.name, server, state['domain_sid'])
        directory.restore(ad, plan, args.name, office)
