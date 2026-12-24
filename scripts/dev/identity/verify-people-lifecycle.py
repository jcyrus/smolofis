"""Installed-image fixture for People writes and A/B journal compatibility."""
from contextlib import ExitStack, contextmanager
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
# The console on the office network (plan step 3): Traefik on 443 with the
# device web CA, next to the tailnet origin.
LAN_CONSOLE = 'smolofis.local'
LAN_ORIGIN = 'https://' + LAN_CONSOLE
WEB_CA = Path('/var/lib/smolofis/web-ca')
DIRECTORY_HOST = 'smolofis-dc.office.smolofis.test'
TARGET = 'iso-people-office'
OWNER = 'iso-people-owner'
READER = 'iso-people-reader'
STAFF = 'iso-people-staff'
ADMIN_GROUP = 'ISO People Administrators'
STAFF_GROUP = 'ISO People Staff'
OFFICE_GROUP = 'ISO People Office'
EDITORS = 'ISO People Editors'
UNAPPROVED_GROUP = 'ISO People Unapproved'
SMB = 'smolofis-standalone-smb'
OFFICE_KINDS = ('office_grant_write', 'office_revoke_write')
SEPARATE_KINDS = OFFICE_KINDS + ('runner_restart', 'smb_restart', 'gitea_restart', 'coolify_restart')
UNITS = ('smolofis-admin-worker.service', 'smolofis-console-preview.service')
OFFICE_MARKER = Path('/etc/smolofis/office-permissions')
DIRECTORY_WRITES_MARKER = Path('/etc/smolofis/directory-writes')
OFFICE_GROUPS = Path('/etc/smolofis/office-groups.json')
# `office-files render` writes how people connect next to the member's config.
CONNECTION = Path('/etc/smolofis/office-files/connection.json')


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


class TraefikHttps(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection(('127.0.0.1', 443), timeout=self.timeout)
        # Python sends no server name for an IP address and checks it against
        # the certificate's IP names, as browsers do.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def lan_sign_in(db, passwords):
    """Sign in to the enrolled console over the office network, as staff will.

    The request goes through Coolify's Traefik on port 443 and trusts only the
    device web CA, so this proves the route, the certificate, the 0.0.0.0
    backend behind the port 8091 firewall, and the Host and Origin checks
    against `origins` together.
    """
    with ExitStack() as cleanup:
        # The fixture pauses every container; Traefik must answer for this check.
        if change_pause('unpause', 'coolify-proxy'):
            cleanup.callback(change_pause, 'pause', 'coolify-proxy')
        # An administrator's shell, not this script's umask 077.
        cleanup.callback(os.umask, os.umask(0o022))
        # Each step is its own callback, so a failing one neither skips the
        # rest nor hides the check's own failure (ExitStack chains it).
        proxy = Path('/var/lib/smolofis/coolify/proxy')
        cleanup.callback(lambda: [path.unlink(missing_ok=True) for path in [
            *(proxy / 'certs').glob('smolofis-console.*'), proxy / 'dynamic' / 'smolofis-console-tls.yaml']])
        cleanup.callback(Path('/etc/issue.d/50-smolofis-web-ca.issue').unlink, missing_ok=True)
        for path in (WEB_CA, Path('/var/lib/smolofis/web-ca-public')):
            cleanup.callback(shutil.rmtree, path, ignore_errors=True)
        cleanup.callback(run, 'smolofis-admin', 'console-lan', 'disable')
        lan_steps(db, passwords)


def lan_steps(db, passwords):
    password = passwords[OWNER]
    run('smolofis-admin', 'console-lan', 'enable')
    run('smolofis-admin', 'web-ca', 'init')
    context = ssl.create_default_context(cafile=str(WEB_CA / 'ca.crt'))
    addresses = json.loads(run('python3', '-I', '/usr/local/lib/smolofis/web_ca.py', 'status')).get(
        'lan_addresses') or []
    assert addresses, 'the fixture VM needs a private LAN address for the web CA certificate'
    lan_address = addresses[0]

    def lan(path, *, host=LAN_CONSOLE, origin=LAN_ORIGIN, fields=None, form=None, session=None):
        headers = {'Origin': origin}
        data = None
        if session:
            headers['Cookie'] = session
        if fields is not None:
            headers['Cookie'] = 'smolofis_login=' + fields['csrf']
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            data = urllib.parse.urlencode(fields)
        if form is not None:
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
            data = urllib.parse.urlencode(form)
        client = TraefikHttps(host, timeout=25, context=context)
        try:
            client.request('POST' if data is not None else 'GET', path, data, headers)
            response = client.getresponse()
            return response.status, response.read(), response.headers
        finally:
            client.close()

    # Traefik reloads its files, and the backend restarts on 0.0.0.0.
    deadline = time.monotonic() + 60
    while True:
        try:
            if lan('/auth/login')[0] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        assert time.monotonic() < deadline, 'the console did not answer over LAN HTTPS'
        time.sleep(1)
    status, _, headers = lan('/auth/login')
    csrf = read_cookie(headers, 'smolofis_login').value
    # A form from the tailnet origin cannot be sent to the office-network host.
    assert lan('/auth/login', origin=ORIGIN,
               fields={'username': OWNER, 'password': password, 'csrf': csrf})[0] == 403
    status, _, headers = lan('/auth/login', fields={'username': OWNER, 'password': password, 'csrf': csrf})
    assert status == 303, status
    cookie = read_cookie(headers, 'smolofis_session')
    assert cookie['secure'] and cookie['httponly']
    status, html, _ = lan('/console/services', session='smolofis_session=' + cookie.value)
    assert status == 200 and b'data-office-service="runner"' in html
    # The certificate names the LAN address, but `origins` does not: refused.
    assert lan('/auth/login', host=lan_address, origin='https://' + lan_address)[0] == 421
    print('PASS: an administrator signs in over LAN HTTPS through Traefik with the device web CA;'
          ' other origins and unlisted hosts are refused')

    def sign_in(secret):
        csrf = read_cookie(lan('/auth/login')[2], 'smolofis_login').value
        status, _, headers = lan('/auth/login', fields={'username': STAFF, 'password': secret, 'csrf': csrf})
        if status != 303:
            return status, None
        assert headers['Location'] == '/me'
        return status, 'smolofis_session=' + read_cookie(headers, 'smolofis_session').value

    status, staff = sign_in(passwords[STAFF])
    assert status == 303, status
    assert lan('/console', session=staff)[0] == lan('/api/operations', session=staff)[0] == 403
    status, html, _ = lan('/me', session=staff)
    # In no folder group: only the guest-readable folder is listed.
    assert status == 200 and b'smb://192.0.2.17/Public' in html and b'smb://192.0.2.17/Office' not in html
    csrf = re.search(rb'name="csrf" value="([a-f0-9]+)"', html)[1].decode()
    replacement = 'Bb2!' + secrets.token_urlsafe(27)
    age = db.get_minPwdAge()
    # The account is minutes old, and the default minimum age is a day.
    db.set_minPwdAge('0')
    try:
        status, html, _ = lan('/me/password', session=staff, form={
            'csrf': csrf, 'current': passwords[STAFF], 'new': replacement, 'confirm': replacement})
    finally:
        db.set_minPwdAge(str(age))
    assert status == 200 and b'Reconnect your shared folders' in html, status
    assert sign_in(passwords[STAFF])[0] == 401 and sign_in(replacement)[0] == 303
    print('PASS: staff open only /me over LAN HTTPS, change their own password, and the old one is refused')


def read_cookie(headers, name):
    cookies = http.cookies.SimpleCookie()
    for header in headers.get_all('Set-Cookie', []):
        cookies.load(header)
    return cookies[name]


def standalone_access(access, user='subject'):
    run('docker', 'exec', SMB, 'bash', '/check-access', access,
        f'/root/{user}.auth', '/root/reader.auth', '/root/writer.auth')


def check_office(request, actor, uid):
    operations = []

    def form(expected):
        status, html, _ = request('/console/shares')
        assert status == 200 and b'data-share-panel' in html
        rows = re.findall(rb'<form [^>]*data-share-change=.*?</form>', html, re.DOTALL)
        row, = [row for row in rows if b'name="user" value="subject"' in row]
        assert f'value="{expected}" selected'.encode() in row
        action = re.search(rb'data-share-change="([^"]+)"', row)[1].decode()
        csrf = re.search(rb'data-share-panel data-csrf="([a-f0-9]+)"', html)[1].decode()
        revision = re.search(rb'data-revision="([a-f0-9]{64})"', html)[1].decode()
        change = dict(action=action, name='office', user='subject', revision=revision, read=[], write=[])
        return dict(csrf=csrf, change=change)

    path = '/api/operations/share-change'

    def submit(data, outcome='share_applied'):
        status, body, _ = request(path, account=data)
        assert status == 201, status
        result = json.loads(body)
        assert result['actor_guid'] == actor and result['requester_uid'] == uid
        assert result['target'] == 'subject' and result['outcome'] == outcome, result
        assert result['kind'] == 'office_' + data['change']['action'].replace('-', '_')
        assert result['transitions'][-1]['phase'] == ('succeeded' if outcome == 'share_applied' else 'failed')
        operations.append(result)

    grant = form('view')
    assert request(path, account=dict(grant, csrf='invalid'))[0] == 403
    with Path('/run/smolofis-gitea-maintenance.lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        submit(grant, 'share_busy')
    standalone_access('read')
    submit(grant)
    revoke = form('edit')
    submit(dict(revoke, change=dict(revoke['change'], revision=grant['change']['revision'])), 'share_stale')
    standalone_access('write')
    submit(revoke)
    standalone_access('read')
    standalone_access('write', 'inherited')

    # Switch the disposable server to the other supported policy. Leave an
    # individual read exception in place for the update and rollback checks.
    config = CONFIG / 'standalone-smb/smb.conf'
    original = config.read_text()
    policy = original.replace('read only = yes\n    write list = writer @designers',
                              'read only = no\n    valid users = subject reader writer inherited\n'
                              '    read list = reader\n    smb encrypt = required')
    assert policy != original
    config.write_text(policy)
    run('docker', 'exec', SMB, 'smbcontrol', '-s', '/config/smb.conf', 'smbd', 'reload-config')
    standalone_access('write')
    submit(form('edit'))
    standalone_access('read')
    submit(form('view'))
    standalone_access('write')
    submit(form('edit'))
    standalone_access('read')
    assert config.read_text() == policy.replace('read list = reader', 'read list = reader subject')
    return operations


@contextmanager
def office_member(password, hostname='office-files', username=TARGET):
    # Join a temporary domain member. Only loopback inside the container serves files.
    member_id = run('docker', 'run', '-d', '--hostname', hostname, '--dns', '192.168.254.10',
                    '-v', f'{WORK}/member.conf:/etc/samba/smb.conf:ro',
                    '-v', '/usr/local/bin/smolofis-admin:/usr/local/bin/smolofis-admin:ro',
                    '-v', '/usr/local/lib/smolofis:/usr/local/lib/smolofis:ro',
                    'smolofis-office:ci', 'sleep', '1200').decode().strip()
    try:
        execute = ('docker', 'exec', '-i', member_id)
        run(*execute, 'net', 'ads', 'join', '--no-dns-updates', '-S', DIRECTORY_HOST, '-U', 'Administrator',
            input=(DOMAIN.parent / 'bootstrap-admin.secret').read_bytes())
        run(*execute, 'bash', '-ec', """
            sed -i '/^passwd:/s/$/ winbind/; /^group:/s/$/ winbind/' /etc/nsswitch.conf
            mkdir -p /shares/office
            chmod 1777 /shares/office
            echo fixture > /shares/office/probe
            umask 077
            cat > /root/target.auth
            winbindd
            for attempt in {1..30}; do
                if wbinfo -t >/dev/null 2>&1; then break; fi
                sleep 1
            done
            wbinfo -t
            smbd
            for attempt in {1..30}; do
                if (: >/dev/tcp/127.0.0.1/445) 2>/dev/null; then exit 0; fi
                sleep 0.2
            done
            exit 1
        """, input=f'username = {username}\ndomain = SMOLOFIS\npassword = {password}\n'.encode())
        yield member_id
    finally:
        run('docker', 'rm', '-f', member_id)


def backup_sample(*, refresh=True):
    if refresh:
        systemctl('start', 'smolofis-backup-health.service')
    path = Path('/run/smolofis-backup-health/state')
    stat = path.stat()
    assert stat.st_mode & 0o777 == 0o640 and stat.st_uid == 0
    assert stat.st_gid == pwd.getpwnam('smolofis-panel').pw_gid
    return json.loads(path.read_text())


def check_backup_alerts(report, request):
    # Only the disposable installed guest runs this loopback receiver.
    timer = 'smolofis-backup-alert.timer'
    unit = 'smolofis-backup-alert.service'
    dropin = Path('/run/systemd/system') / (timer + '.d')
    settings = CONFIG / 'office-vault-alert.json'
    ca = CONFIG / 'office-vault-alert-ca.pem'
    key = WORK / 'receiver.key'
    receipt = DOMAIN.parents[1] / 'office-vault-alerts/delivered.json'
    history = receipt.with_name('status.json')
    sample = Path('/run/smolofis-backup-health/alerts')
    assert all(not os.path.lexists(path) for path in (dropin, settings, ca, key, receipt, history))
    assert json.loads(sample.read_text()) == {'state': 'disabled'}
    assert systemctl('is-enabled', timer).strip() == b'enabled'
    assert systemctl('show', '--property=ActiveState', '--value', timer).strip() == b'inactive'
    token = secrets.token_hex(24)
    endpoint = '/' + secrets.token_hex(16)
    received = []

    def check_display(label):
        status, body, headers = request('/api/console/service-health')
        assert status == 200 and headers['Cache-Control'] == 'no-store'
        checks = {item['id']: item for item in json.loads(body)['checks']}
        assert checks['alerts']['label'] == label, checks['alerts']
        assert checks['backup']['label'] == 'Overdue'
        status, html, _ = request('/console')
        assert status == 200 and b'data-office-service="alerts"' in html and label.encode() in html
        stat = sample.stat()
        assert stat.st_mode & 0o777 == 0o640 and stat.st_uid == 0
        assert stat.st_gid == pwd.getpwnam('smolofis-panel').pw_gid
        assert history.stat().st_mode & 0o777 == 0o600
        private = [token, endpoint, 'test-office', 'private-fixture', json.loads(history.read_text())['receiver']]
        assert all(value.encode() not in body + html + sample.read_bytes() for value in private)

    class Receiver(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            ok = (self.path == endpoint and self.headers.get('Authorization') == 'Bearer ' + token
                  and self.headers.get('Content-Type') == 'application/json')
            received.append((ok, payload))
            self.send_response(503 if len(received) == 2 else 204)
            self.end_headers()

    try:
        run('openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=local-alert', '-addext', 'subjectAltName=IP:127.0.0.1',
            '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
            '-addext', 'keyUsage=critical,digitalSignature,keyEncipherment',
            '-keyout', key, '-out', ca, stderr=subprocess.DEVNULL)
        ca.chmod(0o600)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(ca, key)
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Receiver) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                config = dict(version=1, url=f'https://127.0.0.1:{server.server_port}{endpoint}',
                              source='test-office', bearer=token)
                write_json(settings, config)
                command = ['smolofis-backup', 'office-vault', 'test-alert']
                denied = subprocess.run(command, capture_output=True, timeout=20)
                assert denied.returncode and not received
                settings.write_text(json.dumps(dict(config, private_ca=True)))
                settings.chmod(0o400)
                assert subprocess.run(command, capture_output=True, timeout=20).returncode and not received
                settings.chmod(0o600)
                run(*command)
                assert len(received) == 1 and not receipt.exists() and not history.exists()
                dropin.mkdir()
                (dropin / 'fixture.conf').write_text('[Timer]\nOnActiveSec=\nOnActiveSec=1s\nOnUnitInactiveSec=5min\nAccuracySec=1s\n')
                systemctl('daemon-reload')
                systemctl('start', timer)
                deadline = time.monotonic() + 45
                while systemctl('show', '--property=ActiveState', '--value', unit).strip() != b'failed':
                    assert time.monotonic() < deadline, 'Expected a rejected alert'
                    time.sleep(1)
                assert len(received) == 2 and not receipt.exists()
                # Observe a real sampler tick. Repeated manual starts can trip
                # systemd's rate limit during the earlier synthetic age checks.
                deadline = time.monotonic() + 60
                while json.loads(sample.read_text())['state'] != 'failed':
                    assert time.monotonic() < deadline, 'Delivery failure did not reach the console sampler'
                    time.sleep(1)
                check_display('Delivery failed')
                original = report.read_bytes()
                systemctl('start', unit)  # Retry after HTTP 503.
                backup_sample()
                check_display('Accepted')
                print('PASS: authenticated alert status showed rejection and retry acceptance without private fields')
                systemctl('start', unit)  # Already accepted.
                systemctl('stop', timer)
                assert len(received) == 3 and report.read_bytes() == original
                report.write_text(json.dumps(dict(json.loads(original), state='failed', phase='upload',
                                                  started_at=int(time.time()), verified=False)))
                systemctl('start', unit)
                assert [item['events'] for _, item in received] == [['test'], ['overdue'], ['overdue'], ['failed']]
                for ok, item in received:
                    assert ok and item['source'] == 'test-office' and item['version'] == 1
                    assert set(item) == {'version', 'source', 'events', 'message'}
                assert receipt.stat().st_mode & 0o777 == 0o600
                evidence = (run('journalctl', '-b', '--no-pager', '-u', unit) + receipt.read_bytes()
                            + denied.stdout + denied.stderr + json.dumps(received).encode())
                assert all(secret.encode() not in evidence for secret in (token, endpoint, 'private-fixture'))
                write_json(WORK / 'alert-receipt.json', json.loads(receipt.read_text()))
                write_json(WORK / 'alert-status.json', json.loads(history.read_text()))
                print('PASS: opted-in HTTPS backup alerts verify TLS, retry rejection, suppress duplicates and redact secrets')
            finally:
                server.shutdown()
    finally:
        systemctl('stop', timer)
        for path in (settings, ca, key):
            path.unlink(missing_ok=True)
        if dropin.exists():
            (dropin / 'fixture.conf').unlink(missing_ok=True)
            dropin.rmdir()
            systemctl('daemon-reload')


def check_backup_health(request):
    policy = CONFIG / 'office-vault-schedule.json'
    report = DOMAIN.parents[1] / 'office-vault-status.json'
    assert not os.path.lexists(policy) and not os.path.lexists(report)
    systemctl('is-active', 'smolofis-backup-health.timer')

    def check(label, *, refresh=True):
        sample = backup_sample(refresh=refresh)
        status, body, headers = request('/api/console/service-health')
        assert status == 200 and headers['Cache-Control'] == 'no-store'
        backup, = [item for item in json.loads(body)['checks'] if item['id'] == 'backup']
        assert backup['label'] == label, backup
        status, html, _ = request('/console')
        assert status == 200 and b'data-office-service="backup"' in html and label.encode() in html
        assert b'private-fixture' not in body + html + json.dumps(sample).encode()
        return backup

    # The timer has been running since boot. Verify its own sample and only
    # start the sampler manually for the three changes below, so the fixture
    # stays within systemd's start limit even just after a timer tick.
    assert check('Not scheduled', refresh=False)['health'] == 'unknown'
    try:
        # No timer activation or repository access during the synthetic age check.
        write_json(policy, dict(version=1, mode='upload', max_age_hours=1, keep=2, prune=False))
        assert check('Timer stopped')['health'] == 'offline'
        now = int(time.time())
        stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now - 7200))
        write_json(report, dict(version=1, state='success', phase='complete', verified=True,
                                snapshot=stamp, last_success=dict(at=now, snapshot=stamp), hint='private-fixture'))
        check_result = check('Overdue')
        assert check_result['health'] == 'offline' and '2h' in check_result['detail']
        core_status, core_body, _ = request('/api/state')
        assert core_status == 200 and 'checks' not in json.loads(core_body)
        assert b'private-fixture' not in core_body
        check_backup_alerts(report, request)
        report.write_text('invalid private-fixture')
        assert check('Unavailable')['health'] == 'unknown'
    finally:
        policy.unlink(missing_ok=True)
        report.unlink(missing_ok=True)
    print('PASS: authenticated backup health flags stale data despite recent upload and excludes private fields')


def verify_offsite(files, stamp, command, refused):
    # Third host, no bind mounts, only the encrypted repository survives the
    # drill's removal of both snapshots from their original backup trees.
    vault = run('docker', 'run', '-d', '--hostname', 'office-vault',
                'smolofis-office:ci', 'sleep', '1200').decode().strip()
    key, hosts, secret, peer_secret, address = [
        CONFIG / ('office-vault-' + suffix)
        for suffix in ('key', 'known-hosts', 'password', 'member-password', 'address')]
    schedule = CONFIG / 'office-vault-schedule.json'
    unit = 'smolofis-office-vault.service'
    timer = 'smolofis-office-vault.timer'
    dropin = Path('/run/systemd/system') / (timer + '.d')
    paths = [key, key.with_suffix('.pub'), hosts, secret, peer_secret, address, schedule]
    assert all(not os.path.lexists(path) for path in paths)
    assert not dropin.exists() and systemctl('is-enabled', timer).strip() == b'enabled'
    assert systemctl('show', '--property=ActiveState', '--value', timer).strip() == b'inactive'

    def script(container, text, data=b''):
        return run('docker', 'exec', '-i', container, 'bash', '-ec', text, input=data)

    def status():
        result = subprocess.run(['smolofis-backup', 'office-vault', 'status'], capture_output=True, timeout=10)
        data = json.loads(result.stdout)
        assert result.returncode == int(data['state'] in ('failed', 'interrupted')), data
        return data

    try:
        ip = run('docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
                 vault).strip()
        address.write_bytes(ip)
        secret.write_text(secrets.token_hex(32))
        peer_secret.write_text(secrets.token_hex(32))
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
        member_key = script(files, """
            cd /etc/smolofis
            ssh-keygen -q -t ed25519 -N '' -f office-vault-key
            cat office-vault-key.pub
        """)
        public_key = script(vault, """
            install -d -m 0755 /run/sshd
            for account in smolofis-vault smolofis-member-vault; do
                useradd -M -d /data -p '*' -s /bin/sh "$account"
                install -d -m 0755 "/srv/$account"
                install -d -o "$account" -m 0700 "/srv/$account/data"
            done
            ssh-keygen -A >/dev/null
            cat > /etc/ssh/smolofis-member-vault.keys
            head -1 /etc/ssh/smolofis-member-vault.keys > /etc/ssh/smolofis-vault.keys
            chmod 0644 /etc/ssh/*.keys
            /usr/sbin/sshd -f /dev/null -o AuthorizedKeysFile=/etc/ssh/%u.keys -o ChrootDirectory=/srv/%u \\
                -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o 'AllowUsers=smolofis-vault smolofis-member-vault' \\
                -o 'Subsystem=sftp internal-sftp' -o 'ForceCommand=internal-sftp' -o DisableForwarding=yes
            cat /etc/ssh/ssh_host_ed25519_key.pub
        """, key.with_suffix('.pub').read_bytes() + member_key)
        hosts.write_bytes(ip + b' ' + public_key)
        for path in (hosts, peer_secret, address):
            script(files, 'umask 077; cat > /etc/smolofis/' + path.name, path.read_bytes())
        command('office-vault', 'init', 'member')
        command('office-vault', 'init', 'appliance')
        assert json.loads(command('office-vault', 'status'))['state'] == 'never'
        # Run the real timer once without waiting for the daily calendar event.
        policy = dict(version=1, mode='upload', keep=1, max_age_hours=24, prune=False)
        write_json(schedule, policy)
        dropin.mkdir()
        (dropin / 'fixture.conf').write_text('[Timer]\nOnCalendar=\nOnActiveSec=2s\nAccuracySec=1s\n')
        script(files, 'smbd; sleep 2; smbcontrol smbd ping')
        systemctl('daemon-reload')
        systemctl('start', timer)
        for _ in range(150):
            report = status()
            if report['state'] not in ('running', 'never'):
                break
            time.sleep(2)
        assert report['state'] == 'success' and report['verified'] and report['snapshot'] == stamp, report
        sample = backup_sample()
        assert sample['state'] == 'success' and sample['timer'] and sample['max_age_hours'] == 24
        assert set(sample) == {'state', 'timer', 'snapshot', 'max_age_hours'}
        systemctl('stop', timer)
        script(files, 'smbcontrol smbd ping; smbcontrol smbd shutdown; sleep 2')
        print('PASS: opted-in vault timer verified a recent backup with SMB online')
        assert command('office-vault', 'list') == stamp
        assert not command('office-vault', 'prune', '--keep', '1')
        refused('office-vault', 'prune', '--keep', '0', '--yes')
        source = DOMAIN.parents[1] / 'office-backups' / stamp
        source.rename(WORK / 'original-office-copy')
        script(files, 'mv /var/backups/smolofis-shares/* /root/original-member-copy')
        assert stamp not in command('office-list').splitlines()
        refused('office-restore', stamp, '--yes')
        saved = secret.read_bytes()
        secret.write_text(secrets.token_hex(32))
        result = subprocess.run(['systemctl', 'start', unit], capture_output=True, timeout=120)
        assert result.returncode != 0
        receipt = status()
        assert receipt['state'] == 'failed' and receipt['phase'] == 'repository', receipt
        assert receipt['last_success'] == report['last_success'] and not receipt['verified']
        assert backup_sample() == dict(sample, state='failed', timer=False)
        print('PASS: private backup health sample preserved the verified point after a failed transfer')
        journal = run('journalctl', '-b', '--no-pager', '-u', unit)
        assert b'Office vault failed during repository' in journal
        assert all(value not in journal + json.dumps(receipt).encode()
                   for value in (secret.read_bytes(), saved, peer_secret.read_bytes()))
        print('PASS: failed scheduled transfer reported a safe phase and preserved the last verified success')
        refused('office-vault', 'fetch', stamp)
        assert not source.exists()
        secret.write_bytes(saved)
        assert command('office-vault', 'fetch', stamp) == stamp
        assert stamp in command('office-list').splitlines()
        print('PASS: encrypted SFTP recovery rejected a wrong password and repopulated both missing backup trees')
        command('office-restore', stamp, '--yes')
        schedule.write_text(json.dumps(dict(policy, mode='capture', prune=True)))
        result = subprocess.run(['systemctl', 'start', unit], timeout=360)
        captured = status()
        assert result.returncode == 0 and captured['state'] == 'success' and captured['snapshot'] > stamp, captured
        assert captured['retention_candidates'] == 1 and captured['prune']
        assert command('office-vault', 'list') == captured['snapshot']
        assert stamp in command('office-list').splitlines()
        write_json(WORK / 'vault-report.json', captured)
        print('PASS: scheduled capture verified a fresh pair, expired only the previous remote pair and kept local data')
    finally:
        systemctl('stop', timer)
        if dropin.exists():
            (dropin / 'fixture.conf').unlink(missing_ok=True)
            dropin.rmdir()
            systemctl('daemon-reload')
        for path in paths:
            path.unlink(missing_ok=True)
        run('docker', 'rm', '-f', vault)


def check_office_recovery():
    user = 'iso-office-recovery'
    password = 'Aa1!' + secrets.token_urlsafe(27)
    db = samdb()
    db.newuser(user, password)
    db.add_remove_group_members(OFFICE_GROUP, [user], True)
    readers = str(ndr_unpack(security.dom_sid, entry(db, OFFICE_GROUP)['objectSid'][0]))
    del db
    key = CONFIG / 'office-member-key'
    hosts = CONFIG / 'office-member-known-hosts'
    endpoint = CONFIG / 'office-member.json'
    probe = DOMAIN.parents[1] / 'gitea/office-probe'
    containers = ('smolofis-gitea-runner', 'smolofis-gitea')
    for path in (key, key.with_suffix('.pub'), hosts, endpoint, probe):
        assert not os.path.lexists(path)
    run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
    with office_member(password, 'recovery-files', user) as files:
        def script(text, content=b''):
            return run('docker', 'exec', '-i', files, 'bash', '-ec', text, input=content)

        address = run('docker', 'inspect', '-f',
                          '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', files).decode().strip()
        write_json(endpoint, {'address': address})
        script("""
            install -d -m 0755 /etc/smolofis /srv/smolofis-shares /run/sshd
            useradd --system --no-create-home --shell /usr/sbin/nologin smolofis-share-data
            useradd --system -p '*' -M -s /bin/sh smolofis-recovery
            ssh-keygen -A >/dev/null
            cat > /etc/ssh/recovery-keys
            chmod 0644 /etc/ssh/recovery-keys
            echo 'smolofis-recovery ALL=(root) NOPASSWD: /usr/local/bin/smolofis-admin shared-folders-member office' > /etc/sudoers.d/recovery
            chmod 0440 /etc/sudoers.d/recovery
            /usr/sbin/sshd -f /dev/null -o AuthorizedKeysFile=/etc/ssh/recovery-keys \\
                -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o AllowUsers=smolofis-recovery
        """, b'restrict,command="sudo -n /usr/local/bin/smolofis-admin shared-folders-member office" ' +
               key.with_suffix('.pub').read_bytes())
        pin = address.encode() + b' ' + script('cat /etc/ssh/ssh_host_ed25519_key.pub')
        hosts.write_bytes(pin)
        script('umask 077; cat > /etc/smolofis/shared-folders-member.json',
               json.dumps(dict(version=1, server='recovery-files', domain='SMOLOFIS', group_sids=[readers])).encode())
        run('docker', 'exec', files, 'smolofis-admin', 'shared-folders-member', 'create',
            'reports', '--read', readers)
        script("""
            smolofis-admin shared-folders-member create privatefiles
            smbd_path=/srv/smolofis-shares/reports
            echo original > "$smbd_path/probe"
            chown --reference="$smbd_path" "$smbd_path/probe"
            setfacl -m g:12345:r "$smbd_path/probe"
            smbcontrol smbd shutdown
            sleep 2
        """)

        def refused(*args):
            result = subprocess.run(['smolofis-backup', *args], capture_output=True, timeout=150)
            assert result.returncode != 0, args

        def command(*args):
            return subprocess.run(['smolofis-backup', *args], check=True, stdout=subprocess.PIPE,
                                  timeout=240).stdout.decode().strip()

        previous = command('office-list')
        refused('office-backup')
        run('docker', 'stop', *containers)
        try:
            hosts.write_bytes(b'')
            refused('office-backup')
            assert command('office-list') == previous
            hosts.write_bytes(pin)
            probe.write_text('original')
            stamp = command('office-backup')
            assert stamp in command('office-list').splitlines()
            probe.write_text('changed')
            samdb().add_remove_group_members(OFFICE_GROUP, [user], False)
            script("""
                cd /srv/smolofis-shares
                echo changed > reports/probe
                setfacl -b reports/probe
                touch privatefiles/later
                chown --reference=privatefiles privatefiles/later
                mv /var/backups/smolofis-shares/*/index.json /root/saved-index
            """)
            refused('office-restore', stamp)
            refused('office-restore', stamp, '--yes')
            assert probe.read_text() == 'changed'
            assert not (DOMAIN.parents[1] / '.directory-recovery').exists()
            script('mv /root/saved-index "$(echo /var/backups/smolofis-shares/*)/index.json"')
            verify_offsite(files, stamp, command, refused)
            assert probe.read_text() == 'original'
            assert not (DOMAIN.parents[1] / '.directory-recovery').exists()
            script("""
                cd /srv/smolofis-shares
                grep -Fx original reports/probe
                getfacl -cn reports/probe | grep -Fx 'group:12345:r--'
                test ! -e privatefiles/later
                test ! -e .member-restore
                smbd
                sleep 2
            """)
            member_access(files, 'read', 'reports')
            print('PASS: coordinated office restore verified SSH pinning, refused incomplete sets and recovered Gitea, membership, member files and ACLs')
        finally:
            probe.unlink(missing_ok=True)
            for path in (key, key.with_suffix('.pub'), hosts, endpoint):
                path.unlink(missing_ok=True)
            run('docker', 'start', *reversed(containers))


def member_access(member_id, expected, share='Office'):
    for operation, permitted in [('get probe /tmp/download', expected != 'none'),
                                 ('put /etc/hostname upload', expected == 'write')]:
        result = subprocess.run(['docker', 'exec', member_id, 'smbclient', '//127.0.0.1/' + share,
                                 '-A', '/root/target.auth', '-c', operation],
                                capture_output=True, timeout=20)
        if permitted:
            assert result.returncode == 0, result.stdout + result.stderr
        else:
            assert result.returncode and b'NT_STATUS_ACCESS_DENIED' in result.stdout + result.stderr, result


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
            def login():
                nonlocal session
                session = ''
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

            login()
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
            check_backup_health(request)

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
            run('docker', 'start', SMB)
            try:
                started = run('docker', 'inspect', '--format', '{{.State.StartedAt}}', SMB)
                with Path('/run/smolofis-gitea-maintenance.lock').open('rb') as maintenance:
                    fcntl.flock(maintenance, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    status, body, _ = request(smb_restart, account={'csrf': csrf, 'confirm': True})
                    assert status == 201
                    smb_blocked = json.loads(body)
                    assert smb_blocked['outcome'] == 'smb_maintenance_busy'
                    assert run('docker', 'inspect', '--format', '{{.State.StartedAt}}', SMB) == started
                status, body, _ = request(smb_restart, account={'csrf': csrf, 'confirm': True})
                assert status == 201
                smb_restarted = json.loads(body)
                assert smb_restarted['actor_guid'] == actor and smb_restarted['target'] == 'smb'
                assert smb_restarted['kind'] == 'smb_restart' and smb_restarted['outcome'] == 'smb_restarted'
                assert smb_restarted['transitions'][-1]['phase'] == 'succeeded'
                assert run('docker', 'inspect', '--format', '{{.State.StartedAt}}', SMB) != started
            finally:
                run('docker', 'stop', SMB)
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
            assert b'data-add-person-panel' in html and group['guid'].encode() in html
            assert target['guid'].encode() in html
            # People tells the administrator the user name and folder addresses
            # to hand over: a bare name is refused by the file service.
            assert b'data-signin-domain="SMOLOFIS"' in html
            assert b'<code>SMOLOFIS\\' + TARGET.encode() + b'</code>' in html
            assert b'<code>\\\\192.0.2.17\\Office</code>' in html and b'<code>smb://192.0.2.17/Public</code>' in html
            print('PASS: People shows the SMOLOFIS\\ user name and both folder addresses')
            for name in (ADMIN_GROUP, UNAPPROVED_GROUP):
                protected = {'guid': guid(entry(db, name)), 'name': name}
                # People offers only approved groups; protected GUIDs never reach the page.
                assert protected['guid'].encode() not in html
                completed.append(change('group-add', {**target, 'group': protected}, 'account_protected'))
            membership = {**target, 'group': group}

            def office_access(level):
                # The person's Office control as People renders it: the level it
                # shows and the viewer and editor groups its choices change.
                status, body, _ = request('/console/people')
                assert status == 200
                person = re.search(rb'<li class="person[^"]*"[^>]*data-guid="' + target['guid'].encode()
                                   + rb'".*?</li>', body, re.DOTALL).group().decode()
                control = re.search(r'<fieldset [^>]*data-folder-access[^>]*>', person).group()
                data = dict(re.findall(r'data-([a-z-]+)="([^"]*)"', control))
                assert data['level'] == level, (data['level'], level)
                assert (data['viewer-name'], data['editor-name']) == (OFFICE_GROUP, EDITORS)
                return {role: {**target, 'group': {'guid': data[role + '-guid'], 'name': data[role + '-name']}}
                        for role in ('viewer', 'editor')}

            with office_member(passwords[TARGET]) as files:
                member_access(files, 'none')
                added = change('group-add', office_access('none')['viewer'], 'group_member_added')
                assert added['group'] == group and member(db)
                completed.append(added)
                member_access(files, 'read')
                completed.append(change('group-add', office_access('view')['editor'], 'group_member_added'))
                member_access(files, 'write')
                sids = [str(ndr_unpack(security.dom_sid, entry(db, name)['objectSid'][0]))
                        for name in (OFFICE_GROUP, EDITORS)]
                run('docker', 'exec', files, 'bash', '/check-member-backup', 'SMOLOFIS', *sids)
                member_access(files, 'write', 'reports')
                completed.append(change('group-remove', office_access('edit')['editor'], 'group_member_removed'))
                member_access(files, 'read')
                member_access(files, 'read', 'reports')
                office_access('view')
                assert member(db)
                completed.append(change('group-remove', membership, 'group_member_removed'))
                assert not member(db)
                member_access(files, 'none')
                member_access(files, 'none', 'reports')
                print('PASS: member recovery preserved files, ACLs, xattrs and fresh SMB write, read and denied access')
            print('PASS: fresh domain member sessions enforce Office viewing, editing and downgrade')
            completed.append(change('account-reset', {**target, 'password': passwords['reset']}, 'password_reset'))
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

            # Switch both services to standalone mode through the shipped opt-in:
            # the persistent marker and the image's systemd generator.
            fd = os.open(OFFICE_MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            systemctl('daemon-reload')
            for unit in UNITS:
                generated = Path('/run/systemd/generator') / (unit + '.d') / 'office-permissions.conf'
                assert generated.read_text() == (WORK / 'units' / (unit + '.d') / 'office-permissions.conf').read_text()
                environment = run('systemctl', 'show', '--property=Environment', '--value', unit).decode()
                assert 'SMOLOFIS_OFFICE_PERMISSIONS=true' in environment.split(), (unit, environment)
            print('PASS: the office-permissions marker applies the shipped drop-ins through the generator')
            systemctl('restart', *UNITS)
            login()
            status, html, _ = request('/console/people')
            assert status == 200 and b'data-folder-access' not in html and b'data-create-account' in html
            run('docker', 'start', SMB)
            try:
                completed.extend(check_office(request, actor, uid))
            finally:
                run('docker', 'stop', SMB)
            print('PASS: authenticated Office changes, busy and stale requests, inherited and guest access')
            status, body, _ = request('/api/operations')
            assert status == 200 and json.loads(body)['operations'] == completed
            assert all(password.encode() not in body for password in passwords.values())
            # Last: turning the office-network console on and off restarts the
            # backend twice, so the session above is gone. Nothing may follow.
            lan_sign_in(db, passwords)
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
    for path in (config, enrollment, reader, ca, policy, worker_env, JOURNAL, OFFICE_MARKER, DIRECTORY_WRITES_MARKER, OFFICE_GROUPS,
                 CONNECTION):
        assert not os.path.lexists(path), path
    for unit in UNITS:
        assert not os.path.lexists(runtime / unit)
        assert not os.path.lexists(runtime / (unit + '.d'))
        assert not os.path.lexists(Path('/etc/systemd/system') / unit)
    db = samdb()
    passwords = {name: 'Aa1!' + secrets.token_urlsafe(27) for name in (OWNER, READER, STAFF, TARGET, 'reset')}
    db.newuser(OWNER, passwords[OWNER])
    db.newuser(READER, passwords[READER])
    db.newuser(STAFF, passwords[STAFF])
    for group in (OFFICE_GROUP, EDITORS, ADMIN_GROUP, STAFF_GROUP, UNAPPROVED_GROUP):
        db.newgroup(group)
    db.add_remove_group_members(ADMIN_GROUP, [OWNER], True)
    db.add_remove_group_members(STAFF_GROUP, [STAFF], True)
    base = str(db.domain_dn())
    start_attempted = False
    connection_folder_created = False

    try:
        shutil.copyfile(tls / 'ca.pem', ca)
        ca.chmod(0o644)
        reader.write_text(passwords[READER] + '\n')
        os.chown(reader, 0, account.pw_gid)
        reader.chmod(0o640)
        write_json(policy, [guid(entry(db, name)) for name in (OFFICE_GROUP, EDITORS, ADMIN_GROUP)], 0o644)
        write_json(config, {'origins': [ORIGIN, LAN_ORIGIN], 'directory': {
            'url': 'ldaps://' + DIRECTORY_HOST, 'realm': 'OFFICE.SMOLOFIS.TEST', 'base_dn': base,
            'admin_group_dn': str(entry(db, ADMIN_GROUP).dn),
            'member_group_dn': str(entry(db, STAFF_GROUP).dn), 'reader_dn': str(entry(db, READER).dn),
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
                # This fixture does not provision the production audit log.
                (overrides / 'audit.conf').symlink_to('/dev/null')
            for name in ('journal', 'management'):
                source = WORK / 'units' / (unit + '.d') / (name + '.conf')
                if source.is_file():
                    (overrides / source.name).write_text(
                        source.read_text().replace('/var/lib/smolofis/operations', str(JOURNAL)))
            (overrides / 'service-restart-lab.conf').write_text(
                '[Service]\nEnvironment=SMOLOFIS_RUNNER_RESTART=true\nEnvironment=SMOLOFIS_SMB_RESTART=true\n'
                'Environment=SMOLOFIS_APP_RESTARTS=true\n'
            )
        # People's Office access groups come from the file that
        # `office-migrate cutover` writes.
        OFFICE_GROUPS.write_text(json.dumps({'version': 1, 'reader': guid(entry(db, OFFICE_GROUP)),
                                             'writer': guid(entry(db, EDITORS))}))
        OFFICE_GROUPS.chmod(0o644)
        connection_folder_created = not CONNECTION.parent.exists()
        CONNECTION.parent.mkdir(exist_ok=True)
        if connection_folder_created:
            # This script runs under umask 077; the console's own user must enter the folder.
            CONNECTION.parent.chmod(0o755)
        CONNECTION.write_text(json.dumps({'version': 1, 'domain': 'SMOLOFIS', 'address': '192.0.2.17', 'shares': [
            {'name': 'Office', 'read_group': OFFICE_GROUP, 'write_group': EDITORS, 'guest_read': False},
            {'name': 'Public', 'read_group': None, 'write_group': 'Public Editors', 'guest_read': True}]}))
        CONNECTION.chmod(0o644)
        # Account changes come from the shipped opt-in: the persistent marker
        # and the image's systemd generator.
        fd = os.open(DIRECTORY_WRITES_MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        systemctl('daemon-reload')
        for unit in UNITS:
            generated = Path('/run/systemd/generator') / (unit + '.d') / 'directory-writes.conf'
            assert generated.read_text() == (WORK / 'units' / (unit + '.d') / 'directory-writes.conf').read_text()
            environment = run('systemctl', 'show', '--property=Environment', '--value', unit).decode()
            assert 'SMOLOFIS_DIRECTORY_WRITES=true' in environment.split(), (unit, environment)
        print('PASS: the directory-writes marker applies the shipped drop-ins through the generator')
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
        OFFICE_MARKER.unlink(missing_ok=True)
        DIRECTORY_WRITES_MARKER.unlink(missing_ok=True)
        OFFICE_GROUPS.unlink(missing_ok=True)
        CONNECTION.unlink(missing_ok=True)
        if connection_folder_created and CONNECTION.parent.exists():
            CONNECTION.parent.rmdir()
        systemctl('daemon-reload')
        # Keep the real reader and enrollment for the installed restore check.
        worker_env.unlink(missing_ok=True)

    journal_file = JOURNAL / 'journal.json'
    journal = json.loads(journal_file.read_text())
    assert journal['operations'] == [operation for operation in completed if operation['kind'] not in SEPARATE_KINDS]
    office = json.loads((JOURNAL / 'office-permissions.json').read_text())
    assert office['operations'] == [op for op in completed if op['kind'] in OFFICE_KINDS]
    runner_journal = json.loads((JOURNAL / 'runner-restarts.json').read_text())
    assert runner_journal['operations'] == [operation for operation in completed if operation['kind'] == 'runner_restart']
    smb_journal = json.loads((JOURNAL / 'smb-restarts.json').read_text())
    assert smb_journal['operations'] == [operation for operation in completed if operation['kind'] == 'smb_restart']
    apps = json.loads((JOURNAL / 'application-restarts.json').read_text())
    assert apps['operations'] == [op for op in completed if op['kind'] in ('gitea_restart', 'coolify_restart')]
    # Use current timestamps so this unfinished request sorts after the Office journal.
    interrupted = dict(added, id=secrets.token_hex(32), outcome=None, transitions=[
        dict(step, timestamp_ms=time.time_ns() // 1_000_000) for step in added['transitions'][:2]
    ])
    journal['operations'].append(interrupted)
    with journal_file.open('w') as stream:
        json.dump(journal, stream)
        stream.flush()
        os.fsync(stream.fileno())
    write_json(WORK / 'expected.json', {'completed': completed, 'interrupted': interrupted})
    print('PASS: installed People page and authenticated HTTPS operations reached the real worker and Samba')


def verify(recover):
    receipt = DOMAIN.parents[1] / 'office-vault-alerts/delivered.json'
    history = receipt.with_name('status.json')
    assert history.stat().st_mode & 0o777 == 0o600
    assert json.loads(history.read_text()) == json.loads((WORK / 'alert-status.json').read_text())
    print('PASS: private alert delivery history survived boot')
    assert receipt.stat().st_mode & 0o777 == 0o600
    assert json.loads(receipt.read_text()) == json.loads((WORK / 'alert-receipt.json').read_text())
    assert not (CONFIG / 'office-vault-alert.json').exists()
    print('PASS: private alert receipt survived boot without restoring notification credentials')
    report = DOMAIN.parents[1] / 'office-vault-status.json'
    assert report.stat().st_mode & 0o777 == 0o600
    assert json.loads(report.read_text()) == json.loads((WORK / 'vault-report.json').read_text())
    print('PASS: private scheduled backup report survived boot')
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
        assert [item for item in previous if item['kind'] not in SEPARATE_KINDS] == [
            item for item in after if item['kind'] not in SEPARATE_KINDS
        ]
        print('PASS: the pre-upgrade panel still reads the shared operation journal')
    run('docker', 'start', SMB)
    try:
        standalone_access('read')
        standalone_access('write', 'inherited')
    finally:
        run('docker', 'stop', SMB)
    print('PASS: Office read exception, control users and guest permissions survived boot')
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
    elif sys.argv[1:] == ['office']:
        check_office_recovery()
    elif sys.argv[1:] in (['recover'], ['verify']):
        verify(recover=sys.argv[1] == 'recover')
    else:
        raise SystemExit('usage: verify-people-lifecycle.py prepare TLS-DIR | office | recover | verify')
