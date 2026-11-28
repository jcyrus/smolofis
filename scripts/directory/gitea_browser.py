"""Version-pinned offline Gitea browser session maintenance."""

import configparser
from contextlib import closing
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sqlite3
import stat
import sys

if __name__ == '__main__':
    sys.path.insert(0, '/usr/local/lib/smolofis')
from offboarding import require

VERSION = '28.2.0'
APP_ROOT = '/data/gitea'
SESSION_PATH = APP_ROOT + '/sessions'
DATABASE_PATH = APP_ROOT + '/gitea.db'


def state_path(path, directory=False):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            'Unexpected Gitea state path')
    return path


def read_config(root):
    state_path(root, directory=True)
    state_path(root / 'conf', directory=True)
    # Gitea's top-level keys belong to the unnamed INI section. Python's
    # default-section inheritance would also apply them to unrelated settings.
    config = configparser.ConfigParser(interpolation=None, default_section='')
    with state_path(root / 'conf/app.ini').open() as stream:
        raw = stream.read(1048577)
        require(len(raw) <= 1048576, 'Unexpected Gitea configuration size')
    config.read_string('[DEFAULT]\n' + raw)
    return config


def validate_storage(root, setting):
    require(setting('database', 'DB_TYPE') == 'sqlite3',
            'Unsupported database engine')
    require(setting('database', 'PATH') == DATABASE_PATH,
            'Unexpected SQLite database path')
    for suffix in ('-journal', '-wal', '-shm'):
        try:
            state_path(root / ('gitea.db' + suffix))
        except FileNotFoundError:
            pass
    return state_path(root / 'gitea.db')


def validate_database(db, target):
    tables = dict(db.execute("SELECT name, type FROM sqlite_master WHERE name IN ('user', 'auth_token')"))
    require(tables == {'user': 'table', 'auth_token': 'table'}, 'Unsupported Gitea login tables')
    required = {'id', 'user_id', 'token_hash', 'expires_unix'}
    columns = {column[1] for column in db.execute('PRAGMA table_info(auth_token)')}
    require(required <= columns, 'Unsupported remembered-login schema')
    require(not db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name='auth_token'").fetchone(),
            'Unexpected trigger on remembered logins')
    if target is not None:
        current = db.execute('SELECT id, name, prohibit_login, login_source, login_name, is_admin '
                             'FROM user WHERE id = ?', (target['id'],)).fetchone()
        require(current == (target['id'], target['username'], 1, target['source_id'],
                            target['directory_username'], 0),
                'Target account is not the expected prohibited directory user')
    require(db.execute('PRAGMA quick_check(1)').fetchone() == ('ok',), 'Gitea SQLite integrity check failed')


def file_session_tree(root):
    sessions = root / 'sessions'
    try:
        info = state_path(sessions, directory=True).stat()
    except FileNotFoundError:
        return None
    require(shutil.rmtree.avoids_symlink_attacks, 'Safe filesystem traversal is unavailable')
    if sys.platform == 'linux':
        # Bind mounts can share a device number, so lstat alone cannot detect them.
        with open('/proc/self/mountinfo', 'rb') as mounts:
            for mount in mounts:
                field = mount.split(b' ', 5)[4]
                mountpoint = Path(os.fsdecode(re.sub(
                    rb'\\([0-7]{3})', lambda match: bytes([int(match[1], 8)]), field)))
                require(not mountpoint.is_relative_to(sessions), 'Unexpected mount in old Gitea sessions')
    for base, directories, _ in os.walk(sessions, followlinks=False):
        for name in directories:
            entry = Path(base) / name
            if not entry.is_symlink():
                require(entry.stat().st_dev == info.st_dev and not entry.is_mount(),
                        'Unexpected mount in old Gitea sessions')
    require(not sessions.is_mount(), 'Unexpected mount at old Gitea sessions')
    return info


def clean_sessions(root, database, target, *, apply):
    sessions = file_session_tree(root)
    with closing(sqlite3.connect(database.as_uri() + ('?mode=rw' if apply else '?mode=ro'),
                                 uri=True, timeout=5)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN EXCLUSIVE' if apply else 'BEGIN')
        validate_database(db, target)
        if not apply:
            return 0
        removed = db.execute('DELETE FROM auth_token').rowcount
        require(db.execute('SELECT count(*) FROM auth_token').fetchone() == (0,),
                'Remembered login records remain')
        if sessions is not None:
            path = root / 'sessions'
            shutil.rmtree(path)
            path.mkdir(mode=stat.S_IMODE(sessions.st_mode))
            os.chown(path, sessions.st_uid, sessions.st_gid)
        db.commit()
        return removed


def maintain(root, target, *, apply=False, require_zero_days=True):
    config = read_config(root)
    require(config.get('session', 'PROVIDER', fallback='') == 'memory',
            'Gitea must use memory sessions')
    if require_zero_days:
        require(config.get('security', 'LOGIN_REMEMBER_DAYS', fallback='') == '0',
                'Gitea must be configured for zero-day remembered logins')
    database = validate_storage(root, lambda section, key: config.get(section, key, fallback=''))
    return clean_sessions(root, database, target, apply=apply)


def sanitize_restore(root, compose):
    """Clean the staged archive against the settings Gitea will start with."""
    service = compose['services']['gitea']
    require(service['image'] == 'gitea/gitea:' + VERSION
            and service['container_name'] == 'smolofis-gitea'
            and service.get('entrypoint') is None and service.get('command') is None
            and not service.get('build') and not service.get('volumes_from'),
            'Unsupported Gitea image or startup')
    data = PurePosixPath('/data')

    def covers_data(path):
        target = PurePosixPath('/' + path.lstrip('/'))
        require('..' not in target.parts, 'Unexpected relative Gitea mount path')
        return target.is_relative_to(data) or data.is_relative_to(target)

    mounts = [mount for mount in service['volumes'] if covers_data(mount['target'])]
    require(len(mounts) == 1 and mounts[0]['target'] == '/data' and mounts[0]['type'] == 'bind'
            and mounts[0]['source'] == '/var/lib/smolofis/gitea' and not mounts[0].get('read_only'),
            'Unsupported Gitea data mount')
    for kind in ('configs', 'secrets'):
        for item in service.get(kind, []):
            default = ('/run/secrets/' if kind == 'secrets' else '/') + item['source']
            require(not covers_data(item.get('target') or default), 'Unexpected mount over Gitea data')
    require(not any(covers_data(item.split(':', 1)[0]) for item in service.get('tmpfs', [])),
            'Unexpected temporary mount over Gitea data')

    environment = {}
    for key, value in service.get('environment', {}).items():
        name = key.casefold()
        if name.startswith('gitea_'):
            require(name not in environment, 'Conflicting Gitea environment settings')
            environment[name] = value
    require(environment.get('gitea_custom', APP_ROOT) == APP_ROOT
            and environment.get('gitea_work_dir', APP_ROOT) == APP_ROOT,
            'Unsupported Gitea configuration or working path')
    config = read_config(root)

    def setting(section, key, default=''):
        variable = f'gitea__{section}__{key}'.casefold()
        require(variable + '__file' not in environment, 'Unsupported file-based Gitea setting')
        value = environment.get(variable, config.get(section, key, fallback=default))
        require(isinstance(value, str), 'Unresolved Gitea setting')
        return value

    require(setting('DEFAULT', 'WORK_PATH', APP_ROOT) in ('', APP_ROOT),
            'Unsupported Gitea working path')
    provider = setting('session', 'PROVIDER', 'memory')
    require(provider in ('memory', 'file'), 'Unsupported Gitea session provider')
    if provider == 'file':
        require(setting('session', 'PROVIDER_CONFIG', SESSION_PATH) in (SESSION_PATH, 'sessions'),
                'Unsupported Gitea file session path')
    database = validate_storage(root, setting)
    return clean_sessions(root, database, None, apply=True)


def revoke_browser_sessions(target, service, *, require_zero_days=True):
    """Give restart and verification their own outcomes, even after cleanup fails."""
    steps = dict.fromkeys(('preflight', 'stopped', 'remembered_logins', 'restarted', 'healthy'),
                         'pending')
    receipt = {
        'version': 1, 'service': 'gitea_browser', 'account_id': target['id'],
        'source_id': target['source_id'], 'remembered_tokens_removed': None, 'steps': steps,
    }

    def interrupted(signum, frame):
        raise InterruptedError('Browser sign-out interrupted')

    signals = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
    handlers = {sig: signal.signal(sig, interrupted) for sig in signals}
    try:
        try:
            root = service.preflight()
            maintain(root, target, require_zero_days=require_zero_days)
        except Exception:
            steps['preflight'] = 'refused'
            return receipt
        steps['preflight'] = 'verified'
        try:
            steps['stopped'] = 'unknown'
            service.stop()
            steps['stopped'] = 'verified'
            steps['remembered_logins'] = 'unknown'
            receipt['remembered_tokens_removed'] = maintain(
                root, target, apply=True, require_zero_days=require_zero_days)
            steps['remembered_logins'] = 'verified'
        except Exception:
            # The current step retains its uncertain outcome while service recovery proceeds.
            pass
        finally:
            for sig in signals:
                signal.signal(sig, signal.SIG_IGN)
            if steps['stopped'] != 'pending':
                steps['restarted'] = 'unknown'
                try:
                    service.start()
                    steps['restarted'] = 'verified'
                    steps['healthy'] = 'unknown'
                    service.wait_healthy()
                    steps['healthy'] = 'verified'
                except Exception:
                    pass
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)
    return receipt


if __name__ == '__main__':
    if len(sys.argv) != 2 or os.geteuid() != 0:
        sys.exit('Usage as root: gitea_browser.py <staged-gitea-data>')
    try:
        # The parent is the staged /data bind mount, never the live mount.
        data_root = state_path(Path(sys.argv[1]), directory=True)
        removed = sanitize_restore(data_root / 'gitea', json.load(sys.stdin))
    except ValueError as error:
        # Only diagnostics raised by the storage checks may contain operator-facing text.
        if isinstance(error, (json.JSONDecodeError, UnicodeError)):
            sys.exit('Invalid Gitea restore configuration')
        sys.exit(str(error))
    except (OSError, configparser.Error, KeyError, TypeError, sqlite3.Error):
        sys.exit('Could not validate or clear the staged Gitea browser sessions')
    print(f'Cleared Gitea file sessions and {removed} remembered login records before restore')
