from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from gitea_browser import maintain, revoke_browser_sessions, sanitize_restore

TARGET = {'id': 17, 'username': 'legacy', 'source_id': 2, 'directory_username': 'office'}


class BrowserMaintenanceTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        (self.root / 'conf').mkdir()
        (self.root / 'conf/app.ini').write_text(
            '[database]\nDB_TYPE=sqlite3\nPATH=/data/gitea/gitea.db\n'
            '[session]\nPROVIDER=memory\n[security]\nLOGIN_REMEMBER_DAYS=0\n'
        )
        with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
            db.executescript('''
                CREATE TABLE user (id INTEGER, name TEXT, prohibit_login INTEGER,
                                    login_source INTEGER, login_name TEXT, is_admin INTEGER);
                CREATE TABLE auth_token (id INTEGER, user_id INTEGER, token_hash TEXT, expires_unix INTEGER);
                CREATE TABLE access_token (id INTEGER);
                INSERT INTO user VALUES (17, 'legacy', 1, 2, 'office', 0);
                INSERT INTO auth_token VALUES (1, 17, 'fixture', 1000), (2, 19, 'other', 1000);
                INSERT INTO access_token VALUES (1);
            ''')
        self.service = Mock()
        self.service.preflight.return_value = self.root

    def test_clears_remembered_logins_and_verifies_restart(self):
        sessions = self.root / 'sessions'
        sessions.mkdir()
        (sessions / 'old-cookie').touch()
        result = revoke_browser_sessions(TARGET, self.service)
        self.assertEqual(set(result['steps'].values()), {'verified'})
        self.assertEqual(result['remembered_tokens_removed'], 2)
        self.assertEqual(list(sessions.iterdir()), [])
        with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM access_token').fetchone(), (1,))
        self.service.start.assert_called_once_with()
        self.service.wait_healthy.assert_called_once_with()
        self.assertEqual(maintain(self.root, TARGET, apply=True), 0)

    def test_schema_and_target_refusals_never_stop_the_service(self):
        cases = [
            {**TARGET, 'directory_username': 'stale'},
            TARGET,
        ]
        for index, target in enumerate(cases):
            if index:
                with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
                    db.execute('CREATE TRIGGER deny_delete BEFORE DELETE ON auth_token BEGIN SELECT 1; END')
            result = revoke_browser_sessions(target, self.service)
            self.assertEqual(result['steps']['preflight'], 'refused')
            self.service.stop.assert_not_called()
            with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM auth_token').fetchone(), (2,))

    def test_cleanup_failure_still_restarts_and_records_health(self):
        with patch('gitea_browser.maintain', side_effect=[0, OSError('interrupted')]):
            result = revoke_browser_sessions(TARGET, self.service)
        self.assertEqual(result['steps'], {
            'preflight': 'verified', 'stopped': 'verified', 'remembered_logins': 'unknown',
            'restarted': 'verified', 'healthy': 'verified',
        })
        self.assertIsNone(result['remembered_tokens_removed'])

    def test_start_failure_remains_distinct_from_completed_cleanup(self):
        self.service.start.side_effect = OSError('restart failed')
        result = revoke_browser_sessions(TARGET, self.service)
        self.assertEqual(result['remembered_tokens_removed'], 2)
        self.assertEqual(result['steps']['restarted'], 'unknown')
        self.assertEqual(result['steps']['healthy'], 'pending')
        self.service.wait_healthy.assert_not_called()

    def restore_compose(self):
        return {'services': {'gitea': {
            'image': 'gitea/gitea:28.2.0', 'container_name': 'smolofis-gitea',
            'volumes': [{'type': 'bind', 'source': '/var/lib/smolofis/gitea', 'target': '/data'}],
            'environment': {},
        }}}

    def test_restore_clears_legacy_browser_state_without_a_disabled_account(self):
        with closing(sqlite3.connect(self.root / 'gitea.db')) as db, db:
            db.execute('UPDATE user SET prohibit_login = 0')
        config = self.root / 'conf/app.ini'
        original = config.read_text().replace('PROVIDER=memory', 'PROVIDER=file').replace('DAYS=0', 'DAYS=31')
        config.write_text(original)
        sessions = self.root / 'sessions'
        sessions.mkdir(mode=0o750)
        (sessions / 'legacy-cookie').write_text('old session')

        compose = self.restore_compose()
        self.assertEqual(sanitize_restore(self.root, compose), 2)
        self.assertEqual(sanitize_restore(self.root, compose), 0)
        self.assertEqual(config.read_text(), original)
        self.assertEqual(list(sessions.iterdir()), [])
        self.assertEqual(sessions.stat().st_mode & 0o777, 0o750)
        with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
            self.assertEqual(db.execute('SELECT prohibit_login FROM user').fetchone(), (0,))
            self.assertEqual(db.execute('SELECT count(*) FROM access_token').fetchone(), (1,))

    def test_restore_refuses_existing_or_overridden_storage_outside_the_archive(self):
        cases = [
            {'GITEA__session__PROVIDER': 'redis'},
            {'GITEA__session__PROVIDER': 'file', 'GITEA__session__PROVIDER_CONFIG': '/somewhere-else'},
            {'GITEA__database__PATH__FILE': '/run/secrets/database_path'},
            {'GITEA__database__PATH': '/data/gitea/other.db'},
        ]
        for environment in cases:
            with self.subTest(environment=environment):
                compose = self.restore_compose()
                compose['services']['gitea']['environment'] = environment
                with self.assertRaises(ValueError):
                    sanitize_restore(self.root, compose)
        (self.root / 'gitea.db-wal').symlink_to(self.root / 'conf/app.ini')
        with self.assertRaisesRegex(ValueError, 'Unexpected Gitea state path'):
            sanitize_restore(self.root, self.restore_compose())
        (self.root / 'gitea.db-wal').unlink()
        with closing(sqlite3.connect(self.root / 'gitea.db')) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM auth_token').fetchone(), (2,))
