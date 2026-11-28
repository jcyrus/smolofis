"""Exercise the packaged Gitea restore with synthetic browser sessions in a CI VM."""

import base64
import hashlib
import http.cookiejar
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG = Path('/etc/smolofis')
BACKUP = '/usr/local/bin/smolofis-backup'
STATE = Path('/var/lib/smolofis')
OVERRIDE = CONFIG / 'docker-compose.override.yml'
BASE = 'http://127.0.0.1:3000'




def api(path, method='GET', data=None, credentials=None, token=None, expected=(200,)):
    headers = {}
    if token:
        headers['Authorization'] = 'token ' + token
    elif credentials:
        encoded = base64.b64encode(':'.join(credentials).encode()).decode()
        headers['Authorization'] = 'Basic ' + encoded
    payload = None
    if data is not None:
        payload = json.dumps(data).encode()
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(BASE + '/api/v1' + path, data=payload,
                                     headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    if status not in expected:
        raise SystemExit(f'FAIL: Gitea {method} {path} returned HTTP {status}')
    return json.loads(body) if body else None


def require(condition, message):
    if not condition:
        raise SystemExit('FAIL: ' + message)
    print('PASS: ' + message, flush=True)


class LoginForm(HTMLParser):
    csrf = None
    has_login = False

    def __init__(self):
        super().__init__()
        self.inputs = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'input':
            self.inputs.add(attrs.get('name'))
        if tag == 'input' and attrs.get('name') == '_csrf':
            self.csrf = attrs.get('value')
        if tag == 'form' and attrs.get('action') == '/user/login':
            self.has_login = True


def browser_login(credentials, remember=False):
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.lab_cookies = jar
    with browser.open(BASE + '/user/login', timeout=20) as response:
        form = LoginForm()
        form.feed(response.read().decode())
    require(form.has_login, 'browser login form found')
    fields = {'user_name': credentials[0], 'password': credentials[1]}
    if remember:
        fields['remember'] = 'on'
    if form.csrf:
        fields['_csrf'] = form.csrf
    data = urllib.parse.urlencode(fields).encode()
    # Current Gitea uses cross-origin protection rather than a hidden token.
    request = urllib.request.Request(BASE + '/user/login', data=data, headers={
        'Origin': BASE, 'Sec-Fetch-Site': 'same-origin',
    })
    with browser.open(request, timeout=20) as response:
        response.read()
    require(browser_allowed(browser), 'authenticated browser session established')
    return browser


def browser_allowed(browser):
    try:
        with browser.open(BASE + '/user/settings', timeout=20) as response:
            page = LoginForm()
            page.feed(response.read().decode())
            # Gitea may render an account-prohibited page with HTTP 200.
            return (urllib.parse.urlparse(response.url).path == '/user/settings'
                    and 'full_name' in page.inputs)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            return False
        raise


def freeze_cookies(browser):
    records = []
    for cookie in browser.lab_cookies:
        record = vars(cookie).copy()
        record['rest'] = record.pop('_rest')
        records.append(record)
    return records


def replay_cookies(records):
    jar = http.cookiejar.CookieJar()
    for record in records:
        jar.set_cookie(http.cookiejar.Cookie(**record))
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    browser.lab_cookies = jar
    return browser


def command(*args, cwd=None, timeout=540):
    result = subprocess.run(args, text=True, capture_output=True, cwd=cwd, timeout=timeout)
    assert result.returncode == 0, (args, result.stdout[-4000:], result.stderr[-4000:])
    return result


def configure_file_sessions():
    OVERRIDE.write_text(json.dumps({'services': {'gitea': {'environment': {
        'GITEA__session__PROVIDER': 'file',
        'GITEA__session__PROVIDER_CONFIG': '/data/gitea/sessions',
        'GITEA__security__LOGIN_REMEMBER_DAYS': '31',
        'GITEA__server__ROOT_URL': BASE + '/',
    }}}}))
    OVERRIDE.chmod(0o600)


def wait_gitea():
    until = time.monotonic() + 230
    while time.monotonic() < until:
        try:
            with urllib.request.urlopen(BASE + '/api/healthz', timeout=5) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(3)
    raise AssertionError('Gitea did not become ready')


def snapshot():
    output = command(BACKUP, 'run').stdout
    name = re.search(r'backup complete: (\d{8}T\d{6}Z)', output)[1]
    wait_gitea()
    return name


def archive_for(name):
    return STATE / 'backups' / name / 'gitea.tar.gz'


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()



def main():
    assert os.geteuid() == 0 and command('systemd-detect-virt', '--vm').stdout.strip() in ('qemu', 'kvm')
    assert not OVERRIDE.exists() and not OVERRIDE.is_symlink()
    app_ini = STATE / 'gitea/gitea/conf/app.ini'
    original = app_ini.read_bytes()
    values = dict(line.split('=', 1) for line in (CONFIG / 'admin.env').read_text().splitlines() if '=' in line)
    admin = (values['SMOLOFIS_ADMIN_USER'], values['GITEA_ADMIN_PASSWORD'])
    start = ('docker', 'compose', '--project-name', 'smolofis', 'up', '--detach', '--wait', 'gitea')
    route = f'/repos/{admin[0]}/restore-cookie-fixture'
    existing_staging = set(STATE.glob('.gitea-restore.*'))

    try:
        configure_file_sessions()
        command(*start, cwd=CONFIG)
        ordinary = freeze_cookies(browser_login(admin))
        remembered = freeze_cookies(browser_login(admin, remember=True))
        remembered = [cookie for cookie in remembered if cookie['name'] != 'i_like_gitea']
        replay = replay_cookies(remembered)
        assert browser_allowed(replay), 'Remembered login alone must work before restoring'
        remembered = [cookie for cookie in freeze_cookies(replay) if cookie['name'] != 'i_like_gitea']
        assert any(cookie['name'] == 'gitea_incredible' and cookie['expires'] > time.time()
                   for cookie in remembered)

        repo = api('/user/repos', 'POST', {'name': 'restore-cookie-fixture'}, credentials=admin, expected=(201,))
        token = api(f'/users/{admin[0]}/tokens', 'POST', {
            'name': 'restore-cookie-fixture', 'scopes': ['read:user'],
        }, credentials=admin, expected=(201,))
        backup = snapshot()
        archive = archive_for(backup)
        archive_hash = digest(archive)
        with tarfile.open(archive) as reader:
            assert any(member.isfile() and member.name.startswith('gitea/gitea/sessions/') for member in reader)
        assert browser_allowed(replay_cookies(ordinary)), 'Backup must contain a working file session'
        api(route, 'DELETE', credentials=admin, expected=(204,))

        result = command(BACKUP, 'restore', backup, '--yes')
        assert re.search(r'Cleared Gitea file sessions and [1-9]\d* remembered login records', result.stdout)
        wait_gitea()
        assert not browser_allowed(replay_cookies(ordinary)), 'File session survived restore'
        assert not browser_allowed(replay_cookies(remembered)), 'Remembered login survived restore'
        assert api(route, credentials=admin)['id'] == repo['id']
        assert api('/user', token=token['sha1'])['login'] == admin[0]
        assert browser_allowed(browser_login(admin))
        assert digest(archive) == archive_hash
        assert set(STATE.glob('.gitea-restore.*')) == existing_staging
        print('PASS: restore invalidated both old cookies and preserved the repository and API token', flush=True)
    finally:
        command('docker', 'stop', 'smolofis-gitea')
        app_ini.write_bytes(original)
        OVERRIDE.unlink(missing_ok=True)
        command(*start, cwd=CONFIG)


if __name__ == '__main__':
    main()
