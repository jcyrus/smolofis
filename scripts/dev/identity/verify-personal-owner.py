"""Exercise an explicit personal-file mapping inside the disposable domain member."""
import json
import os
from pathlib import Path
import pwd
import subprocess
import tempfile


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=20).stdout.strip()


passwords = json.loads(Path('/lab/passwords.json').read_text())
owner = 'LAB\\alice'
sid = run('wbinfo', '--name-to-sid', owner).split()[0]
uid = int(run('wbinfo', '--sid-to-uid', sid))
assert pwd.getpwnam(owner).pw_uid == uid and run('wbinfo', '--uid-to-sid', str(uid)) == sid
legacy_uid = 250001
assert uid != legacy_uid
root = Path('/srv/shares/projects')
with tempfile.TemporaryDirectory(dir=root) as folder, tempfile.TemporaryDirectory() as local:
    directory = Path(folder)
    work = Path(local)
    old = directory / 'existing.txt'
    old.write_text('original')
    os.chown(old, legacy_uid, legacy_uid)
    os.chown(directory, legacy_uid, legacy_uid)
    directory.chmod(0o755)
    run('setfacl', '-b', str(old))
    old.chmod(0o644)
    os.setxattr(old, 'user.fixture', b'preserve')
    remote = directory.name + '/existing.txt'
    (work / 'replacement').write_text('edited')

    def client(user, operation, *, denied=False):
        auth = work / 'auth'
        auth.touch(mode=0o600)
        auth.write_text(f'username = {user}\ndomain = LAB\npassword = {passwords[user]}\n')
        result = subprocess.run(['smbclient', '//localhost/projects', '-A', str(auth), '-c', operation],
                                cwd=work, capture_output=True, text=True, timeout=20)
        if denied:
            assert result.returncode and 'NT_STATUS_ACCESS_DENIED' in result.stdout + result.stderr
        else:
            assert result.returncode == 0

    client('alice', 'put replacement ' + remote, denied=True)
    run('setfacl', '-m', f'u:{uid}:rw', str(old))
    assert old.read_text() == 'original'
    client('alice', 'put replacement ' + remote)
    client('reader', 'get ' + remote + ' downloaded')
    assert (work / 'downloaded').read_text() == 'edited'
    client('reader', 'put replacement ' + remote, denied=True)
    client('outsider', 'get ' + remote + ' forbidden', denied=True)
    assert old.stat().st_uid == legacy_uid and os.getxattr(old, 'user.fixture') == b'preserve'
    run('setfacl', '-x', f'u:{uid}', str(old))
    client('alice', 'put replacement ' + remote, denied=True)
print('PASS: mapped directory owner edits an existing file; reader, outsider, rollback and metadata verified')
