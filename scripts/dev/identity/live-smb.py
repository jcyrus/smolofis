"""Synthetic live-session tests; server control is fixed to the lab's Alice UID."""
import json
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import sys
import tempfile
import time



def fail(message):
    raise SystemExit('FAIL: ' + message)


def client(user):
    if user not in ('alice', 'reader'):
        fail('unsupported synthetic user')
    passwords = json.loads(Path('/lab/passwords.json').read_text())
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        auth = root / 'auth'
        auth.write_text(f'username = {user}\ndomain = LAB\npassword = {passwords[user]}\n')
        auth.chmod(0o600)
        master, slave = pty.openpty()
        child = subprocess.Popen(['smbclient', '//files/projects', '-A', str(auth)],
                                 stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        remote = 'live-session-' + os.urandom(8).hex() + '.txt'
        payload = root / 'payload'
        payload.write_bytes(os.urandom(64))

        def prompt(command=None):
            if command is not None:
                if child.poll() is not None:
                    return False
                os.write(master, (command + '\n').encode())
            data = b''
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        block = os.read(master, 8192)
                    except OSError:
                        return False
                    if not block:
                        return False
                    data += block
                    if re.search(rb'smb: [^\r\n]*>\s*$', data):
                        return b'NT_STATUS_' not in data
                if child.poll() is not None:
                    return False
            return False

        def probe():
            if user == 'reader':
                return prompt('ls')
            downloaded = root / ('download-' + os.urandom(6).hex())
            allowed = prompt(f'get {remote} {downloaded}')
            return allowed and downloaded.is_file() and downloaded.read_bytes() == payload.read_bytes()

        try:
            if not prompt():
                fail('persistent SMB client did not authenticate')
            if user == 'alice' and not prompt(f'put {payload} {remote}'):
                fail('could not create a synthetic shared file')
            print(json.dumps({'ready': probe()}), flush=True)
            for line in sys.stdin:
                action = line.strip()
                if action == 'probe':
                    print(json.dumps({'allowed': probe()}), flush=True)
                elif action == 'finish':
                    break
                else:
                    fail('unknown live-session request')
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=10)
            os.close(master)
            if user == 'alice':
                # The host restores the synthetic account/group before finishing.
                subprocess.run(['smbclient', '//files/projects', '-A', str(auth), '-c', f'del {remote}'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)


def host():
    compose = ['docker', 'compose', '-f', str(Path(__file__).resolve().parent / 'compose.yml')]

    def run(*args):
        result = subprocess.run(compose + list(args), capture_output=True, timeout=30)
        if result.returncode:
            # These fixed control commands contain no passwords or auth files.
            detail = result.stderr.decode(errors='replace').strip().splitlines()
            fail('fixed lab control ' + ' '.join(args[:5]) + ' failed: ' + (detail[-1] if detail else 'no diagnostic'))
        return result.stdout

    def control(action):
        run('exec', '-T', 'dc', 'python3', '/usr/local/bin/lab-control', action)

    def group(action):
        run('exec', '-T', 'dc', 'samba-tool', 'group', action, 'Engineering', 'alice')

    def receive(process):
        if not select.select([process.stdout], [], [], 25)[0]:
            fail('live SMB client timed out')
        line = process.stdout.readline()
        if not line:
            fail('live SMB client exited unexpectedly')
        return json.loads(line)

    def start(user):
        process = subprocess.Popen(compose + [
            'run', '--rm', '-T', '--no-deps', 'verify', 'live-smb', user,
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            if not receive(process).get('ready'):
                fail('live SMB initial access failed')
        except BaseException:
            process.terminate()
            process.communicate(timeout=10)
            raise
        return process

    def probe(process):
        process.stdin.write('probe\n')
        process.stdin.flush()
        return receive(process)['allowed']

    identity = run('exec', '-T', 'dc', 'samba-tool', 'user', 'show', 'alice',
                   '--attributes=objectSid').decode()
    matches = re.findall(r'^objectSid: (S-1-5-21-(?:[0-9]+-){3}[0-9]+)$', identity, re.MULTILINE)
    if len(matches) != 1:
        fail('could not resolve a unique directory SID for Alice')
    sid = matches[0]
    run('exec', '-T', 'files', 'python3', '/usr/local/bin/lab-live-smb', 'configure-member', sid)
    observations = {}
    for scenario in ('account-disable', 'group-removal'):
        alice = reader = None
        removed = False
        try:
            alice = start('alice')
            reader = start('reader')
            if scenario == 'account-disable':
                wrong_sid = sid.rsplit('-', 1)[0] + '-500'
                run('exec', '-T', 'files', 'python3', '/usr/local/bin/lab-live-smb',
                    'check-mapping-refusal', wrong_sid)
                if not probe(alice) or not probe(reader):
                    fail('refused SMB mapping affected an existing client')
                print('PASS: mismatched SMB directory SID preserves both active clients', flush=True)
            if scenario == 'account-disable':
                control('disable')
            else:
                group('removemembers')
                removed = True
                run('exec', '-T', 'files', 'net', 'cache', 'flush')
            observations[scenario + '-old-session-before-disconnect'] = probe(alice)
            result = json.loads(run('exec', '-T', 'files', 'python3',
                                    '/usr/local/bin/lab-live-smb', 'disconnect', sid, scenario))
            if not result['closed_workers'] or result['steps']['sessions'] != 'verified' or probe(alice):
                fail('Alice retained access after targeted worker revocation')
            if not probe(reader):
                fail('targeted revocation interrupted the unrelated reader session')
            print('PASS: ' + scenario + ' revokes existing Alice access and preserves the live reader', flush=True)
        finally:
            if removed:
                group('addmembers')
                run('exec', '-T', 'files', 'net', 'cache', 'flush')
            control('enable')
            for process in (alice, reader):
                if process:
                    try:
                        process.stdin.write('finish\n')
                        process.stdin.flush()
                        process.communicate(timeout=20)
                    except (BrokenPipeError, subprocess.TimeoutExpired):
                        process.terminate()
                        process.communicate(timeout=10)
    run('exec', '-T', 'files', 'python3', '-c',
        'import json; from pathlib import Path; Path("/evidence/live-smb-report.json").write_text(json.dumps(' +
        repr({**observations, 'targeted_revocation_passed': True, 'unrelated_session_preserved': True}) + '))')
    print('PASS: synthetic account and group membership restored', flush=True)


if __name__ == '__main__':
    if sys.argv[1] == 'host':
        host()
    elif sys.argv[1] == 'configure-member':
        from offboarding import save_receipt
        path = Path('/etc/smolofis/offboarding-member.json')
        path.parent.mkdir(mode=0o700, exist_ok=True)
        save_receipt(path, {'version': 1, 'domain': 'LAB', 'accounts': {'alice': sys.argv[2]}})
    elif sys.argv[1] == 'disconnect' and sys.argv[3] in ('account-disable', 'group-removal'):
        from offboarding import save_receipt
        path = Path(f'/evidence/smb-{sys.argv[3]}.json')
        request = {'domain': 'LAB', 'username': 'alice', 'sid': sys.argv[2]}
        result = subprocess.run(
            ['/usr/bin/python3', '-I', '/usr/local/lib/smolofis/offboarding-runner.py', 'smb-member'],
            input=json.dumps(request), check=True, capture_output=True, text=True, timeout=25,
        )
        receipt = json.loads(result.stdout.splitlines()[-1])
        save_receipt(path, receipt)
        print(json.dumps(receipt), flush=True)
    elif sys.argv[1] == 'check-mapping-refusal':
        from offboarding import disconnect_smb, save_receipt
        path = Path('/evidence/smb-mapping-refusal.json')
        try:
            disconnect_smb('LAB\\alice', sys.argv[2], lambda result: save_receipt(path, result))
        except ValueError:
            if json.loads(path.read_text())['steps'] != {'mapping': 'refused', 'sessions': 'pending'}:
                raise
        else:
            fail('mismatched SMB SID was accepted')
    elif sys.argv[1] == 'client':
        client(sys.argv[2])
    else:
        fail('unknown mode')
