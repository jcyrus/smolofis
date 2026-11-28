"""Targeted SMB and Gitea revocation with typed progress receipts."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save_receipt(path, receipt):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(receipt, stream)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def set_result(checkpoint, receipt, step, state):
    receipt['steps'][step] = state
    checkpoint(receipt)


def positive_id(value):
    return type(value) is int and 0 < value < 2**63


def list_gitea(api, route, **query):
    seen = set()
    for page in range(1, 21):
        _, rows = api(route + '?' + urlencode(dict(query, page=page, limit=50)))
        require(isinstance(rows, list) and len(rows) <= 50, 'Unexpected Gitea listing')
        if not rows:
            return
        for row in rows:
            require(isinstance(row, dict) and positive_id(row.get('id')) and row['id'] not in seen,
                    'Malformed or repeated Gitea listing entry')
            seen.add(row['id'])
            yield row
    raise ValueError('Gitea listing exceeded the bounded scan')


def gitea_account(api, target):
    account_id, login, source_id, directory_name = target
    matches = [row for row in list_gitea(api, '/admin/users', q=login)
               if isinstance(row.get('login'), str) and row['login'].casefold() == login.casefold()]
    require(len(matches) == 1, 'Gitea login must resolve to one account')
    account = matches[0]
    require(account['id'] == account_id and account.get('login') == login
            and positive_id(account.get('source_id')) and account['source_id'] == source_id
            and account.get('login_name') == directory_name
            and account.get('is_admin') is False and type(account.get('prohibit_login')) is bool,
            'Gitea account no longer matches the supplied directory mapping')
    return account


def revoke_gitea(api, target, checkpoint):
    account_id, login, source_id, directory_name = target
    require(positive_id(account_id) and positive_id(source_id)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', login)
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', directory_name), 'Invalid Gitea account mapping')
    receipt = {
        'version': 1, 'service': 'gitea', 'account_id': account_id, 'source_id': source_id,
        'steps': dict(mapping='pending', sign_in='pending', api_tokens='pending', ssh_keys='pending'),
    }
    checkpoint(receipt)
    try:
        account = gitea_account(api, target)
    except ValueError:
        set_result(checkpoint, receipt, 'mapping', 'refused')
        raise
    set_result(checkpoint, receipt, 'mapping', 'verified')

    user = quote(login, safe='')
    set_result(checkpoint, receipt, 'sign_in', 'unknown')
    if not account['prohibit_login']:
        api(f'/admin/users/{user}', 'PATCH', {'prohibit_login': True})
    require(gitea_account(api, target)['prohibit_login'], 'Gitea login prohibition could not be verified')
    set_result(checkpoint, receipt, 'sign_in', 'verified')

    for step, listing, deletion in (
        ('api_tokens', f'/users/{user}/tokens', f'/users/{user}/tokens'),
        ('ssh_keys', f'/users/{user}/keys', f'/admin/users/{user}/keys'),
    ):
        require(gitea_account(api, target)['prohibit_login'], 'Gitea mapping or login prohibition changed')
        ids = [row['id'] for row in list_gitea(api, listing)]
        set_result(checkpoint, receipt, step, 'unknown')
        for key in ids:
            api(f'{deletion}/{key}', 'DELETE', expected=(204, 404))
        require(not list(list_gitea(api, listing)), 'Gitea still lists target credentials')
        require(gitea_account(api, target)['prohibit_login'], 'Gitea mapping or login prohibition changed')
        set_result(checkpoint, receipt, step, 'verified')
    return receipt


def smb_command(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE, timeout=10, text=True).strip()


def require_member_server():
    # The configured role may be "auto". testparm's full output reports the effective role.
    config = subprocess.run(
        ['testparm', '-s'], capture_output=True, text=True, timeout=10, check=True,
        env={**os.environ, 'LC_ALL': 'C'},
    )
    require('Server role: ROLE_DOMAIN_MEMBER' in (config.stderr + '\n' + config.stdout).splitlines(),
            'SMB target must be a domain member')


def smb_sessions():
    status = json.loads(smb_command('smbstatus', '--json'))
    require(status.get('version', '').startswith('4.22.11-'), 'Unsupported Samba session schema')
    return list(status['sessions'].values())


def smb_process(session):
    return int(session['server_id']['pid']), session['server_id']['unique_id']


def disconnect_smb(domain_login, sid, checkpoint):
    require(re.fullmatch(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+', sid), 'Invalid mapped directory SID')
    receipt = {
        'version': 1, 'service': 'smb', 'sid': sid, 'closed_workers': 0,
        'steps': dict(mapping='pending', sessions='pending'),
    }
    checkpoint(receipt)
    try:
        require_member_server()
        current_sid = smb_command('wbinfo', '--name-to-sid', domain_login).split()[0]
        require(current_sid == sid, 'SMB login no longer maps to the supplied directory SID')
        uid = int(smb_command('wbinfo', '--sid-to-uid', sid))
        require(uid > 0 and smb_command('wbinfo', '--uid-to-sid', str(uid)) == sid,
                'SMB UID does not map back to the supplied directory SID')
    except (ValueError, IndexError, subprocess.SubprocessError):
        set_result(checkpoint, receipt, 'mapping', 'refused')
        raise
    set_result(checkpoint, receipt, 'mapping', 'verified')

    pid_file = Path('/run/samba/smbd.pid')
    master = int(pid_file.read_text())
    before = smb_sessions()
    targets = {smb_process(session) for session in before if session['uid'] == uid}
    require(len(targets) <= 64, 'SMB target worker count exceeds capacity')
    if targets:
        set_result(checkpoint, receipt, 'sessions', 'unknown')
    for pid, unique_id in sorted(targets):
        require(pid > 1 and pid != master, 'Refusing to signal the SMB master')
        descriptor = os.pidfd_open(pid)
        try:
            # The kernel verifies the parent and pins this process despite PID reuse.
            process_stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            require(int(process_stat[1]) == master
                    and Path(f'/proc/{pid}/comm').read_text().strip().startswith('smbd'),
                    'SMB process is not a member-server worker')
            current = [row for row in smb_sessions() if smb_process(row)[0] == pid]
            require(current and all(row['uid'] == uid and smb_process(row)[1] == unique_id for row in current),
                    'SMB worker sessions changed or include another user')
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            receipt['closed_workers'] += 1
            checkpoint(receipt)
        finally:
            os.close(descriptor)
    for _ in range(50):
        if not any(row['uid'] == uid for row in smb_sessions()):
            break
        time.sleep(0.1)
    else:
        raise ValueError('SMB still reports target sessions')
    require(int(pid_file.read_text()) == master, 'SMB master changed during revocation')
    set_result(checkpoint, receipt, 'sessions', 'verified')
    return receipt
