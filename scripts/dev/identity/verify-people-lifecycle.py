"""Installed-image fixture for People writes and A/B journal compatibility."""
from contextlib import ExitStack
import fcntl
import http.client
import http.cookies
import http.server
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

import ldb
from samba.auth import system_session
from samba.dcerpc import security
from samba.ndr import ndr_unpack
from samba.param import LoadParm
from samba.samdb import SamDB

WORK = Path('/var/lib/smolofis/ci-people')
JOURNAL = WORK / 'operations'
PANEL = '/usr/local/bin/smolofis-panel'
CONFIG = Path('/etc/smolofis')
DOMAIN = Path('/var/lib/smolofis/directory/domain')
CONSOLE = 'console.iso-people.ts.net'
ORIGIN = 'https://' + CONSOLE
DIRECTORY_HOST = 'smolofis-dc.office.smolofis.test'
TARGET = 'iso-people-office'
OWNER = 'iso-people-owner'
READER = 'iso-people-reader'
ADMIN_GROUP = 'ISO People Administrators'
OFFICE_GROUP = 'ISO People Office'
EDITORS = 'ISO People Editors'
UNAPPROVED_GROUP = 'ISO People Unapproved'
UNITS = ('smolofis-admin-worker.service', 'smolofis-console-preview.service')


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, timeout=45, **kwargs).stdout


def systemctl(*args):
    return run('systemctl', *args)


def change_pause(action, container):
    result = subprocess.run(
        ['docker', action, container], capture_output=True, timeout=45,
    )
    if result.returncode and f'No such container: {container}'.encode() in result.stderr:
        return False
    if result.returncode:
        sys.stderr.buffer.write(result.stderr)
    result.check_returncode()
    return True


def write_json(path, data, mode=0o600):
    with path.open('x') as stream:
        json.dump(data, stream)
    path.chmod(mode)


def samdb():
    params = LoadParm()
    params.load(str(DOMAIN / 'etc/smb.conf'))
    return SamDB(url=str(DOMAIN / 'private/sam.ldb'), session_info=system_session(), lp=params)


def entry(db, name):
    results = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE,
                        expression=f'(sAMAccountName={ldb.binary_encode(name)})',
                        attrs=['objectGUID', 'objectSid', 'member', 'userAccountControl'])
    assert len(results) == 1, name
    return results[0]


def guid(record):
    return bytes(record['objectGUID'][0]).hex()


def member(db):
    target = entry(db, TARGET).dn
    return target in [ldb.Dn(db, dn.decode()) for dn in entry(db, OFFICE_GROUP).get('member', [])]


class Proxy(http.server.BaseHTTPRequestHandler):
    def forward(self):
        backend = http.client.HTTPConnection('127.0.0.1', 8091, timeout=20)
        try:
            body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
            headers = dict(self.headers)
            headers.pop('Connection', None)
            backend.request(self.command, self.path, body, headers)
            response = backend.getresponse()
            body = response.read()
        except OSError:
            self.send_error(502)
            return
        finally:
            backend.close()
        self.send_response(response.status)
        for name, value in response.getheaders():
            if name.lower() not in ('connection', 'content-length', 'transfer-encoding'):
                self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = forward

    def log_message(self, *_):
        pass


class LocalHttps(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection(('127.0.0.1', 18443), timeout=self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def read_cookie(headers, name):
    cookies = http.cookies.SimpleCookie()
    for header in headers.get_all('Set-Cookie', []):
        cookies.load(header)
    return cookies[name]


def exercise(db, tls, passwords, uid):
    context = ssl.create_default_context(cafile=str(tls / 'ca.pem'))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(tls / 'cert.pem', tls / 'key.pem')
    session = ''

    def request(path, *, fields=None, account=None, origin=ORIGIN):
        headers = {'Origin': origin}
        if session:
            headers['Cookie'] = session
        data = None
        if fields is not None:
            headers['Cookie'] = 'smolofis_login=' + fields['csrf']
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            data = urllib.parse.urlencode(fields)
        if account is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(account)
        client = LocalHttps(CONSOLE, timeout=25, context=context)
        try:
            client.request('POST' if data is not None else 'GET', path, data, headers)
            response = client.getresponse()
            return response.status, response.read(), response.headers
        finally:
            client.close()

    with http.server.ThreadingHTTPServer(('127.0.0.1', 18443), Proxy) as proxy:
        proxy.socket = server_context.wrap_socket(proxy.socket, server_side=True)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            for _ in range(40):
                if request('/healthz')[0] == 200:
                    break
                time.sleep(0.25)
            else:
                raise AssertionError('Packaged preview did not become ready')
            assert request('/api/operations')[0] == 401
            assert request('/api/console/service-health')[0] == 401
            status, _, headers = request('/auth/login')
            assert status == 200
            csrf = read_cookie(headers, 'smolofis_login').value
            status, _, headers = request('/auth/login', fields={
                'username': OWNER, 'password': passwords[OWNER], 'csrf': csrf,
            })
            assert status == 303
            cookie = read_cookie(headers, 'smolofis_session')
            assert cookie['secure'] and cookie['httponly']
            session = 'smolofis_session=' + cookie.value
            status, html, _ = request('/console/services')
            assert status == 200 and b'data-office-service="runner"' in html
            assert b'data-service-restart="smb-restart"' in html
            assert b'data-service-restart="gitea-restart"' in html
            assert b'data-service-restart="coolify-restart"' in html
            service_health = '/api/console/service-health'
            # The fixture pauses app containers to leave resources for Samba.
            # Sample the paused runner while the authenticated console is up.
            systemctl('start', 'smolofis-runner-health.service')
            deadline = time.monotonic() + 30
            while True:
                status, body, headers = request(service_health)
                assert status == 200 and headers['Cache-Control'] == 'no-store'
                result = json.loads(body)
                checks = {check['id']: check for check in result['checks']}
                if checks['runner']['health'] != 'pending':
                    break
                assert time.monotonic() < deadline, 'Docker state missing from the console'
                time.sleep(1)
            assert checks['runner']['label'] == 'Inactive'
            assert checks['directory']['label'] == 'Active'
            assert checks['smb']['label'] == 'Listening'
            assert {service['id'] for service in result['state']['services']} == {
                'docker', 'gitea', 'coolify',
            }
            print('PASS: authenticated Service Health reports directory, SMB, and paused runner')

            status, html, _ = request('/console/people')
            assert status == 200
            csrf = re.search(rb'data-csrf="([a-f0-9]+)"', html).group(1).decode()
            actor = guid(entry(db, OWNER))

            restart = '/api/operations/runner-restart'
            status, _, _ = request(restart, account={'csrf': csrf, 'confirm': False})
            assert status == 400
            assert request(restart, account={'csrf': 'invalid', 'confirm': True})[0] == 403
            runner = 'smolofis-gitea-runner'
            assert change_pause('unpause', runner)
            try:
                started = run('docker', 'inspect', '--format', '{{.State.StartedAt}}', runner)
                status, body, _ = request(restart, account={'csrf': csrf, 'confirm': True})
                assert status == 201
                restarted = json.loads(body)
                assert restarted['target'] == 'runner' and restarted['actor_guid'] == actor
                assert restarted['kind'] == 'runner_restart'
                assert restarted['outcome'] == 'runner_restarted', restarted['outcome']
                assert restarted['transitions'][-1]['phase'] == 'succeeded'
                assert run('docker', 'inspect', '--format', '{{.State.StartedAt}}', runner) != started
            finally:
                change_pause('pause', runner)
            print('PASS: confirmed runner restart records the operator and verifies the restarted container')

            smb_restart = '/api/operations/smb-restart'
            assert request(smb_restart, account={'csrf': csrf, 'confirm': False})[0] == 400
            assert request(smb_restart, account={'csrf': 'invalid', 'confirm': True})[0] == 403
            assert request(smb_restart, account={'csrf': csrf, 'confirm': True, 'target': runner})[0] == 422
            smb = 'smolofis-standalone-smb'
            assert not run('docker', 'ps', '-a', '-q', '--filter', 'name=^/' + smb + '$').strip()
            run('docker', 'run', '--detach', '--network', 'none', '--name', smb, 'busybox:musl', 'sleep', '86400')
            try:
                started = run('docker', 'inspect', '--format', '{{.State.StartedAt}}', smb)
                with Path('/run/smolofis-gitea-maintenance.lock').open('rb') as maintenance:
                    fcntl.flock(maintenance, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    status, body, _ = request(smb_restart, account={'csrf': csrf, 'confirm': True})
                    assert status == 201
                    smb_blocked = json.loads(body)
                    assert smb_blocked['outcome'] == 'smb_maintenance_busy'
                    assert run('docker', 'inspect', '--format', '{{.State.StartedAt}}', smb) == started
                status, body, _ = request(smb_restart, account={'csrf': csrf, 'confirm': True})
                assert status == 201
                smb_restarted = json.loads(body)
                assert smb_restarted['actor_guid'] == actor and smb_restarted['target'] == 'smb'
                assert smb_restarted['kind'] == 'smb_restart' and smb_restarted['outcome'] == 'smb_restarted'
                assert smb_restarted['transitions'][-1]['phase'] == 'succeeded'
                assert run('docker', 'inspect', '--format', '{{.State.StartedAt}}', smb) != started
            finally:
                run('docker', 'rm', '-f', smb)
            print('PASS: confirmed standalone SMB restart reaches only the allowlisted container')

            application_restarts = []
            applications = ('gitea', 'gitea-runner', 'coolify', 'coolify-db', 'coolify-redis')

            def start_times():
                return {name: run('docker', 'inspect', '--format', '{{.State.StartedAt}}', f'smolofis-{name}')
                        for name in applications}

            for app, dependencies in [('gitea', ()), ('coolify', ('coolify-db', 'coolify-redis'))]:
                route = f'/api/operations/{app}-restart'
                assert request(route, account={'csrf': csrf, 'confirm': False})[0] == 400
                assert request(route, account={'csrf': 'invalid', 'confirm': True})[0] == 403
                assert request(route, account={'csrf': csrf, 'confirm': True, 'target': runner})[0] == 422
                with ExitStack() as pause_again:
                    for name in (*dependencies, app):
                        container = 'smolofis-' + name
                        assert change_pause('unpause', container)
                        pause_again.callback(change_pause, 'pause', container)
                    before = start_times()
                    status, body, _ = request(route, account={'csrf': csrf, 'confirm': True})
                    assert status == 201
                    result = json.loads(body)
                    assert result['kind'] == f'{app}_restart' and result['actor_guid'] == actor
                    assert result['target'] == app and result['outcome'] == 'application_restarted'
                    assert result['transitions'][-1]['phase'] == 'succeeded'
                    after = start_times()
                    assert {name for name in applications if before[name] != after[name]} == {app}
                    application_restarts.append(result)
            print('PASS: confirmed application restarts reach only the Gitea and Coolify containers')

            def change(action, payload, outcome):
                status, body, _ = request('/api/operations/' + action,
                                          account={'csrf': csrf, 'account': payload})
                assert status == 201, (action, status)
                result = json.loads(body)
                duration_ms = (result['transitions'][-1]['timestamp_ms']
                               - result['transitions'][1]['timestamp_ms'])
                group_name = payload.get('group', {}).get('name')
                assert result['outcome'] == outcome, (
                    action, group_name, outcome, result['outcome'], duration_ms,
                )
                assert result['actor_guid'] == actor and result['requester_uid'] == uid
                assert result['target'] == TARGET
                assert result['transitions'][-1]['phase'] == (
                    'failed' if outcome == 'account_protected' else 'succeeded')
                return result

            create = {'username': TARGET, 'password': passwords[TARGET]}
            assert request('/api/operations/account-create', account={'csrf': csrf, 'account': create},
                           origin='https://other.invalid')[0] == 403
            completed = [restarted, smb_blocked, smb_restarted, *application_restarts,
                         change('account-create', create, 'account_created')]
            target = {'username': TARGET, 'guid': guid(entry(db, TARGET))}
            group = {'guid': guid(entry(db, OFFICE_GROUP)), 'name': OFFICE_GROUP}
            status, html, _ = request('/console/people')
            assert status == 200
            assert b'Edit group membership' in html and group['guid'].encode() in html
            assert target['guid'].encode() in html
            choices = re.search(rb'id="membership-group".*?</select>', html, re.DOTALL).group()
            for name in (ADMIN_GROUP, UNAPPROVED_GROUP):
                protected = {'guid': guid(entry(db, name)), 'name': name}
                assert protected['guid'].encode() not in choices
                completed.append(change('group-add', {**target, 'group': protected}, 'account_protected'))
            membership = {**target, 'group': group}
            def office_form(expected, expected_group, direction):
                status, body, _ = request('/console/people')
                assert status == 200
                forms = re.findall(rb'<form [^>]*data-file-sharing.*?</form>', body, re.DOTALL)
                form, = [f.decode() for f in forms if target['guid'].encode() in f]
                assert expected in form
                group_guid, group_name = re.search(r'name="group" value="([^"]+)" data-name="([^"]+)"', form).groups()
                assert group_name == expected_group and f'name="membership" value="{direction}"' in form
                return {**target, 'group': {'guid': group_guid, 'name': group_name}}

            added = change('group-add', office_form('Enable viewing', OFFICE_GROUP, 'add'), 'group_member_added')
            assert added['group'] == group and member(db)
            completed.append(added)
            completed.append(change('group-add', office_form('Allow editing', EDITORS, 'add'), 'group_member_added'))
            completed.append(change('group-remove', office_form('Change to can view', EDITORS, 'remove'), 'group_member_removed'))
            office_form('Allow editing', EDITORS, 'add')
            assert member(db)
            completed.append(change('account-reset', {**target, 'password': passwords['reset']}, 'password_reset'))
            completed.append(change('group-remove', membership, 'group_member_removed'))
            assert not member(db)
            # Keep the target enabled so a replay of the unfinished add would
            # change Samba. Disablement still runs against a second account.
            disabled = TARGET + '-disabled'
            db.newuser(disabled, passwords['reset'], description='SmolOfis-managed office account')
            disabled_account = {'username': disabled, 'guid': guid(entry(db, disabled))}
            probe = ('/usr/bin/python3', '-I', '/usr/local/lib/smolofis/directory-bootstrap.py',
                     'offboarding-check')
            probe_body = json.dumps(disabled_account).encode()
            assert subprocess.run(probe, input=probe_body, capture_output=True, timeout=45).returncode == 1
            status, body, _ = request('/api/operations/account-disable', account={
                'csrf': csrf, 'account': disabled_account,
            })
            assert status == 201
            result = json.loads(body)
            assert result['outcome'] == 'account_disabled'
            assert entry(db, disabled)['userAccountControl'][0] == b'514'
            identity = json.loads(run(*probe, input=probe_body))
            sid = str(ndr_unpack(security.dom_sid, entry(db, disabled)['objectSid'][0]))
            short_domain = json.loads((CONFIG / 'directory-plan.json').read_text())['short_domain']
            assert identity == {'sid': sid, 'domain': short_domain}
            offboarding = json.loads(run(PANEL, '--operation-offboarding-status', str(JOURNAL), result['id']))
            assert offboarding == {'version': 1, 'directory_operation': result['id'], 'state': 'not_started'}
            print('PASS: installed offboarding guard rejects an enabled account and verifies the disabled GUID and SID')
            completed.append(result)
            status, body, _ = request('/api/operations')
            assert status == 200 and json.loads(body)['operations'] == completed
            assert all(password.encode() not in body for password in passwords.values())
            return completed, added
        finally:
            proxy.shutdown()
            thread.join()


def prepare(tls):
    account = pwd.getpwnam('smolofis-panel')
    config = CONFIG / 'panel-auth.json'
    enrollment = CONFIG / 'panel-enrollment.json'
    reader = CONFIG / 'ci-people-reader-password'
    ca = CONFIG / 'ci-people-ca.pem'
    policy = CONFIG / 'managed-groups.json'
    worker_env = CONFIG / 'ci-people-worker.env'
    runtime = Path('/run/systemd/system')
    for path in (config, enrollment, reader, ca, policy, worker_env, JOURNAL):
        assert not os.path.lexists(path), path
    for unit in UNITS:
        assert not os.path.lexists(runtime / unit)
        assert not os.path.lexists(runtime / (unit + '.d'))
        assert not os.path.lexists(Path('/etc/systemd/system') / unit)
    db = samdb()
    passwords = {name: 'Aa1!' + secrets.token_urlsafe(27) for name in (OWNER, READER, TARGET, 'reset')}
    db.newuser(OWNER, passwords[OWNER])
    db.newuser(READER, passwords[READER])
    for group in (OFFICE_GROUP, EDITORS, ADMIN_GROUP, UNAPPROVED_GROUP):
        db.newgroup(group)
    db.add_remove_group_members(ADMIN_GROUP, [OWNER], True)
    base = str(db.domain_dn())
    start_attempted = False

    try:
        shutil.copyfile(tls / 'ca.pem', ca)
        ca.chmod(0o644)
        reader.write_text(passwords[READER] + '\n')
        os.chown(reader, 0, account.pw_gid)
        reader.chmod(0o640)
        write_json(policy, [guid(entry(db, name)) for name in (OFFICE_GROUP, EDITORS, ADMIN_GROUP)], 0o644)
        write_json(config, {'origin': ORIGIN, 'directory': {
            'url': 'ldaps://' + DIRECTORY_HOST, 'realm': 'OFFICE.SMOLOFIS.TEST', 'base_dn': base,
            'admin_group_dn': str(entry(db, ADMIN_GROUP).dn), 'reader_dn': str(entry(db, READER).dn),
            'ca_file': str(ca), 'reader_password_file': str(reader),
        }}, 0o644)
        run('smolofis-admin', 'console-enroll', OWNER, input=passwords[OWNER].encode())
        run(PANEL, '--operation-init', str(JOURNAL))
        worker_env.write_text(f'PANEL_UID={account.pw_uid}\n')
        for unit in UNITS:
            source = (WORK / 'units' / unit).read_text()
            (runtime / unit).write_text(source.replace('/etc/smolofis/admin-worker.env', str(worker_env)))
            overrides = runtime / (unit + '.d')
            overrides.mkdir()
            if unit == 'smolofis-console-preview.service':
                (overrides / 'office-groups.conf').write_text(
                    '[Service]\n'
                    f'Environment=SMOLOFIS_OFFICE_READER_GUID={guid(entry(db, OFFICE_GROUP))}\n'
                    f'Environment=SMOLOFIS_OFFICE_WRITER_GUID={guid(entry(db, EDITORS))}\n'
                )
                # This fixture does not provision the production audit log.
                (overrides / 'audit.conf').symlink_to('/dev/null')
            for name in ('journal', 'management', 'directory-writes'):
                source = WORK / 'units' / (unit + '.d') / (name + '.conf')
                if source.is_file():
                    (overrides / source.name).write_text(
                        source.read_text().replace('/var/lib/smolofis/operations', str(JOURNAL)))
            (overrides / 'service-restart-lab.conf').write_text(
                '[Service]\nEnvironment=SMOLOFIS_RUNNER_RESTART=true\nEnvironment=SMOLOFIS_SMB_RESTART=true\n'
                'Environment=SMOLOFIS_APP_RESTARTS=true\n'
            )
        systemctl('daemon-reload')
        start_attempted = True
        systemctl('start', *UNITS)
        completed, added = exercise(db, tls, passwords, account.pw_uid)
    finally:
        if start_attempted:
            systemctl('stop', *UNITS)
        for unit in UNITS:
            (runtime / unit).unlink(missing_ok=True)
            overrides = runtime / (unit + '.d')
            if overrides.exists():
                shutil.rmtree(overrides)
        systemctl('daemon-reload')
        for path in (config, enrollment, reader, ca, policy, worker_env):
            path.unlink(missing_ok=True)

    journal_file = JOURNAL / 'journal.json'
    journal = json.loads(journal_file.read_text())
    restart_kinds = ('runner_restart', 'smb_restart', 'gitea_restart', 'coolify_restart')
    assert journal['operations'] == [operation for operation in completed if operation['kind'] not in restart_kinds]
    runner_journal = json.loads((JOURNAL / 'runner-restarts.json').read_text())
    assert runner_journal['operations'] == [operation for operation in completed if operation['kind'] == 'runner_restart']
    smb_journal = json.loads((JOURNAL / 'smb-restarts.json').read_text())
    assert smb_journal['operations'] == [operation for operation in completed if operation['kind'] == 'smb_restart']
    apps = json.loads((JOURNAL / 'application-restarts.json').read_text())
    assert apps['operations'] == [op for op in completed if op['kind'] in ('gitea_restart', 'coolify_restart')]
    interrupted = dict(added, id=secrets.token_hex(32), outcome=None, transitions=added['transitions'][:2])
    journal['operations'].append(interrupted)
    with journal_file.open('w') as stream:
        json.dump(journal, stream)
        stream.flush()
        os.fsync(stream.fileno())
    write_json(WORK / 'expected.json', {'completed': completed, 'interrupted': interrupted})
    print('PASS: installed People page and authenticated HTTPS operations reached the real worker and Samba')


def verify(recover):
    expected = json.loads((WORK / 'expected.json').read_text())
    interrupted = expected['interrupted']
    before = json.loads(run(PANEL, '--operation-list', str(JOURNAL)))['operations']
    assert before[:-1] == expected['completed']
    if recover:
        assert before[-1] == interrupted
        assert json.loads(run(PANEL, '--operation-recover', str(JOURNAL)))['recovered'] == 1
    after = json.loads(run(PANEL, '--operation-list', str(JOURNAL)))['operations']
    assert after[:-1] == expected['completed']
    job = after[-1]
    assert job['outcome'] == 'interrupted' and job['transitions'][-1]['phase'] == 'unknown'
    assert dict(job, outcome=None, transitions=job['transitions'][:-1]) == interrupted
    assert not member(samdb()), 'Recovery replayed a directory write'
    assert json.loads(run(PANEL, '--operation-recover', str(JOURNAL)))['recovered'] == 0
    older_panel = WORK / 'panel-before-upgrade'
    if older_panel.is_file():
        previous = json.loads(run(str(older_panel), '--operation-list', str(JOURNAL)))['operations']
        restart_kinds = ('runner_restart', 'smb_restart', 'gitea_restart', 'coolify_restart')
        assert [item for item in previous if item['kind'] not in restart_kinds] == [
            item for item in after if item['kind'] not in restart_kinds
        ]
        print('PASS: the pre-upgrade panel still reads the shared operation journal')
    print('PASS: People results preserved and interrupted membership recovered without replay')


if __name__ == '__main__':
    os.umask(0o077)
    assert os.geteuid() == 0 and run('systemd-detect-virt', '--vm').strip() in (b'qemu', b'kvm')
    assert WORK.is_dir() and not WORK.is_symlink() and WORK.stat().st_uid == 0
    if len(sys.argv) == 3 and sys.argv[1] == 'prepare':
        # Leave the directory and panel running under their packaged timeouts.
        # The installer exercises the application containers in separate stages.
        containers = run('docker', 'ps', '--quiet', '--filter', 'status=running').decode().split()
        with ExitStack() as resume:
            for container in containers:
                if change_pause('pause', container):
                    resume.callback(change_pause, 'unpause', container)
            prepare(Path(sys.argv[2]))
    elif sys.argv[1:] in (['recover'], ['verify']):
        verify(recover=sys.argv[1] == 'recover')
    else:
        raise SystemExit('usage: verify-people-lifecycle.py prepare TLS-DIR | recover | verify')
