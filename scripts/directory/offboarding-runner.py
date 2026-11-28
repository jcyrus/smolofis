"""Root-only coordinator and restricted SMB member entry point."""

import base64
from contextlib import contextmanager
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time

sys.path.insert(0, '/usr/local/lib/smolofis')
from offboarding import disconnect_smb, require, revoke_gitea
from gitea_browser import VERSION as GITEA_VERSION, revoke_browser_sessions

CONFIG = Path('/etc/smolofis')
LIB = Path('/usr/local/lib/smolofis')
PANEL = '/usr/local/bin/smolofis-panel'
JOURNAL = '/var/lib/smolofis/operations'
OPERATION_ID = r'[a-fA-F0-9]{64}'
USERNAME = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}'
SID = r'S-1-5-21-(?:[0-9]+-){3}[0-9]+'


def private_file(path, directory=False):
    for entry in (path, *path.parents):
        info = entry.lstat()
        is_directory = directory or entry != path
        require(info.st_uid == 0 and info.st_mode & 0o022 == 0
                and (stat.S_ISDIR(info.st_mode) if is_directory else stat.S_ISREG(info.st_mode)),
                'Untrusted offboarding path')
    mode = 0o700 if directory else 0o600
    require(stat.S_IMODE(path.stat().st_mode) == mode
            and (directory or path.stat().st_nlink == 1), 'Offboarding path must be owner-only')
    return path


@contextmanager
def exclusive_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and info.st_mode & 0o022 == 0, 'Unsafe offboarding lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def exclusive_runner(name):
    runtime = Path('/run/smolofis-offboarding')
    runtime.mkdir(mode=0o700, exist_ok=True)
    return exclusive_file(private_file(runtime, directory=True) / name)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'Duplicate offboarding field')
    return result


def read_json(stream, maximum=32768):
    data = stream.read(maximum + 1)
    require(len(data) <= maximum, 'Offboarding input exceeds capacity')
    return json.loads(data, object_pairs_hook=unique_object)


def policy(name, fields):
    with private_file(CONFIG / name).open('rb') as stream:
        document = read_json(stream)
    require(type(document) is dict and set(document) == {'version', *fields}
            and type(document['version']) is int and document['version'] == 1,
            'Invalid offboarding policy')
    return document


def panel(command, *args, data=None):
    for attempt in range(12 if command == 'record' else 1):
        reply = subprocess.run([PANEL, f'--operation-offboarding-{command}', JOURNAL, *args],
                               input=data, capture_output=True, timeout=10)
        if reply.returncode == 0:
            return json.loads(reply.stdout)
        if (command != 'record' or attempt == 11
                or b'another operation or recovery is active' not in reply.stderr):
            reply.check_returncode()
        time.sleep(1)


def directory_identity(plan):
    request = {'guid': plan['directory_guid'], 'username': plan['directory_username']}
    reply = subprocess.run(['/usr/bin/python3', '-I', str(LIB / 'directory-bootstrap.py'),
                            'offboarding-check'], input=json.dumps(request).encode(),
                           check=True, capture_output=True, timeout=15)
    return json.loads(reply.stdout)


def gitea_client():
    auth = policy('offboarding-gitea.json', ('username', 'password'))
    require(re.fullmatch(USERNAME, auth['username']) and isinstance(auth['password'], str)
            and 0 < len(auth['password']) <= 1024, 'Invalid Gitea credential policy')
    basic = base64.b64encode(f"{auth['username']}:{auth['password']}".encode()).decode()

    def api(path, method='GET', data=None, expected=(200,)):
        connection = http.client.HTTPConnection('127.0.0.1', 3000, timeout=5)
        try:
            connection.request(method, '/api/v1' + path,
                               body=json.dumps(data) if data is not None else None,
                               headers={'Authorization': 'Basic ' + basic, 'Content-Type': 'application/json'})
            response = connection.getresponse()
            require(response.status in expected, f'Gitea {method} returned HTTP {response.status}')
            body = response.read(1048577)
            require(len(body) <= 1048576, 'Gitea response exceeds capacity')
            return response.status, json.loads(body) if body else None
        finally:
            connection.close()

    return api


def emit(receipt):
    print(json.dumps(receipt, separators=(',', ':')), flush=True)


def gitea_worker():
    request = read_json(sys.stdin.buffer, maximum=1024)
    require(type(request) is dict and set(request) == {'id', 'username', 'source_id', 'directory_username'},
            'Invalid Gitea request')
    api = gitea_client()
    _, version = api('/version')
    require(version.get('version') == GITEA_VERSION, 'Unsupported offboarding Gitea version')
    target = (request['id'], request['username'], request['source_id'], request['directory_username'])
    with exclusive_runner('gitea.lock'):
        revoke_gitea(api, target, emit)


def docker(*args):
    return subprocess.run(['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock', *args],
                          capture_output=True, text=True, check=True, timeout=30,
                          env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}).stdout


class GiteaMaintenance:
    container = 'smolofis-gitea'
    data = Path('/var/lib/smolofis/gitea')

    def inspect(self):
        info, = json.loads(docker('inspect', '--type', 'container', self.container))
        return info

    def same_container(self):
        info = self.inspect()
        require(info['Id'] == self.container_id, 'Gitea container changed during maintenance')
        return info['State']

    def check_version(self):
        _, version = self.api('/version')
        require(version.get('version') == GITEA_VERSION, 'Unsupported offboarding Gitea version')

    def preflight(self):
        self.api = gitea_client()
        info = self.inspect()
        self.container_id = info['Id']
        require(re.fullmatch(r'[a-f0-9]{64}', self.container_id)
                and info['Config']['Image'] == 'gitea/gitea:' + GITEA_VERSION
                and info['Config']['Labels'].get('com.docker.compose.project') == 'smolofis',
                'Unexpected Gitea container or image')
        image, = json.loads(docker('image', 'inspect', info['Image']))
        for process_setting in ('Entrypoint', 'Cmd'):
            require(info['Config'][process_setting] == image['Config'][process_setting],
                    'Gitea startup differs from the shipped image')
        mounts = [mount for mount in info['Mounts'] if mount['Destination'] == '/data']
        require(len(mounts) == 1 and mounts[0]['Type'] == 'bind'
                and mounts[0]['Source'] == str(self.data) and mounts[0]['RW']
                and self.data.resolve(strict=True) == self.data,
                'Gitea data mount differs from the appliance layout')
        require(all(not mount['Destination'].startswith('/data/') for mount in info['Mounts']),
                'Unexpected mount inside Gitea data')
        state = info['State']
        require(state['Running'] and not state['Paused'] and state['Health']['Status'] == 'healthy',
                'Gitea must be healthy before scheduling sign-out')
        self.original_start = state['StartedAt']
        pinned = docker('exec', '--user', 'git', self.container_id, 'gitea', '--version')
        require(pinned.startswith('gitea version ' + GITEA_VERSION + ' '),
                'Unsupported Gitea binary version')
        self.check_version()
        for entry in info['Config']['Env']:
            name, _, value = entry.partition('=')
            expected = {
                'gitea__session__provider': 'memory', 'gitea__security__login_remember_days': '0',
                'gitea__database__db_type': 'sqlite3', 'gitea__database__path': '/data/gitea/gitea.db',
                'gitea_custom': '/data/gitea',
            }
            require(name.casefold() not in expected or expected[name.casefold()] == value,
                    'Gitea container environment overrides the sign-out configuration')
        return self.data / 'gitea'

    def stop(self):
        self.same_container()
        docker('stop', '--timeout', '15', self.container_id)
        state = self.same_container()
        require(not state['Running'] and not state['Restarting'] and state['Pid'] == 0,
                'Gitea did not stop')
        running = docker('ps', '--no-trunc', '--quiet').splitlines()
        require(len(running) <= 256, 'Cannot bound the Gitea writer check')
        if running:
            for info in json.loads(docker('inspect', '--type', 'container', *running)):
                for mount in info['Mounts']:
                    if mount.get('Source') and mount.get('RW'):
                        source = Path(mount['Source']).resolve()
                        require(not (source.is_relative_to(self.data) or self.data.is_relative_to(source)),
                                'Another running container can write Gitea data')

    def start(self):
        self.same_container()
        docker('start', self.container_id)
        state = self.same_container()
        require(state['Running'] and state['StartedAt'] != self.original_start,
                'Could not verify a new Gitea process')

    def wait_healthy(self):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            state = self.same_container()
            if state['Running'] and state['Health']['Status'] == 'healthy':
                self.check_version()
                return
            time.sleep(2)
        raise ValueError('Gitea did not become healthy after browser sign-out')


def browser_sign_out(operation, retry):
    require(re.fullmatch(OPERATION_ID, operation) and (not retry or re.fullmatch(OPERATION_ID, retry[0])),
            'Invalid browser sign-out request')
    with exclusive_runner('dispatch.lock'), exclusive_file(Path('/run/smolofis-gitea-maintenance.lock')):
        status = panel('status', operation)
        require(status.get('gitea', {}).get('state') == 'verified',
                'Complete targeted Gitea credential revocation first')
        plan = status['plan']
        directory_identity(plan)
        attempt = panel('begin', operation, 'gitea_browser', *retry)
        require(plan == attempt['history']['plan'], 'Offboarding mapping changed')
        directory_identity(plan)
        target = {**plan['gitea']['account'], 'directory_username': plan['directory_username']}
        print('Office-wide browser sign-out will interrupt Gitea web, Git and API access.', file=sys.stderr)
        receipt = revoke_browser_sessions(target, GiteaMaintenance())
        status = panel('record', operation, data=json.dumps({
            'attempt_id': attempt['attempt_id'], 'result': receipt,
        }).encode())
        print(json.dumps(status, indent=2))
        return 0 if status['gitea_browser']['state'] == 'verified' else 1


def smb_member():
    request = read_json(sys.stdin.buffer, maximum=1024)
    require(type(request) is dict and set(request) == {'username', 'sid', 'domain'}
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', request['username']) and re.fullmatch(SID, request['sid']),
            'Invalid SMB request')
    approved = policy('offboarding-member.json', ('domain', 'accounts'))
    require(re.fullmatch(r'[A-Z][A-Z0-9-]{0,14}', approved['domain'])
            and approved['domain'] == request['domain'] and type(approved['accounts']) is dict
            and approved['accounts'].get(request['username']) == request['sid'],
            'SMB target is outside the approved member policy')
    with exclusive_runner('member.lock'):
        disconnect_smb(f"{approved['domain']}\\{request['username']}", request['sid'], emit)


def smb_command():
    endpoint = policy('offboarding-smb.json', ('address',))
    host = str(ipaddress.ip_address(endpoint['address']))
    return [
        '/usr/bin/ssh', '-T', '-F', '/dev/null', '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
        '-o', f"UserKnownHostsFile={private_file(CONFIG / 'offboarding-known-hosts')}",
        '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
        '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=5',
        '-i', str(private_file(CONFIG / 'offboarding-smb-key')), f'smolofis-offboarding@{host}',
    ]


def run_worker(command, request, timeout=100):
    """Collect the last complete receipt within the worker time and output bounds."""
    latest = None
    total = 0
    pending = b''
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as child:
        try:
            child.stdin.write(json.dumps(request).encode())
            child.stdin.close()
            while True:
                remaining = max(0, deadline - time.monotonic())
                if not select.select([child.stdout], [], [], remaining)[0]:
                    return latest
                chunk = os.read(child.stdout.fileno(), 4096)
                if not chunk:
                    return latest
                total += len(chunk)
                if total > 65536:
                    return latest
                *lines, pending = (pending + chunk).split(b'\n')
                for line in lines:
                    if len(line) > 4096:
                        return latest
                    decoded = json.loads(line, object_pairs_hook=unique_object)
                    if type(decoded) is not dict:
                        return latest
                    latest = decoded
        except (BrokenPipeError, ValueError):
            return latest
        finally:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def dispatch(operation, service, retry):
    require(re.fullmatch(OPERATION_ID, operation) and service in ('smb', 'gitea')
            and (not retry or re.fullmatch(OPERATION_ID, retry[0])), 'Invalid offboarding dispatch')
    if service == 'gitea':
        private_file(CONFIG / 'offboarding-gitea.json')
        command = [sys.executable, '-I', str(LIB / 'offboarding-runner.py'), 'gitea-worker']
    else:
        command = smb_command()

    with exclusive_runner('dispatch.lock'):
        status = panel('status', operation)
        plan = status.get('plan') or panel('plan', operation)
        require(plan[service]['state'] == 'mapped', 'Service has no approved mapping')
        identity = directory_identity(plan)
        if service == 'smb':
            require(identity['sid'] == plan[service]['sid'], 'Live directory SID differs from the SMB mapping')
        attempt = panel('begin', operation, service, *retry)
        frozen = attempt['history']['plan']
        require(plan == frozen, 'Mapping changed while reserving the service attempt')
        identity = directory_identity(frozen)
        username = frozen['directory_username']
        if service == 'smb':
            require(identity['sid'] == frozen[service]['sid'], 'Live directory SID differs from the SMB mapping')
            request = {'username': username, 'sid': identity['sid'], 'domain': identity['domain']}
        else:
            request = {**frozen[service]['account'], 'directory_username': username}
        receipt = run_worker(command, request)
        require(receipt is not None, 'Service result is unknown; inspect offboarding status')
        result = panel('record', operation, data=json.dumps({
            'attempt_id': attempt['attempt_id'], 'result': receipt,
        }).encode())
        print(json.dumps(result, indent=2))
        return 0 if result[service]['state'] == 'verified' else 1


def main():
    require(os.geteuid() == 0, 'Root required for offboarding')
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    args = sys.argv[1:]
    if args == ['gitea-worker']:
        signal.alarm(90)
        gitea_worker()
    elif args == ['smb-member']:
        signal.alarm(90)
        smb_member()
    elif len(args) in (3, 4) and args[0] == 'dispatch':
        return dispatch(args[1], args[2], args[3:])
    elif len(args) in (3, 4) and args[0] == 'browser-sign-out' and args[2] == '--confirm-office-sign-out':
        return browser_sign_out(args[1], args[3:])
    else:
        raise ValueError('Invalid offboarding runner invocation')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, http.client.HTTPException):
        print('Offboarding refused or incomplete. Inspect mapping, runner policy and operation history.',
              file=sys.stderr)
        raise SystemExit(1)
