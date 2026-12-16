"""Same-device recovery tests using temporary files, without systemd or live data."""
from contextlib import nullcontext, redirect_stderr
from io import StringIO
from pathlib import Path
import signal
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bootstrap
import directory_recovery as recovery


class LayoutTests(unittest.TestCase):
    def members(self):
        names = [recovery.DATA, recovery.PLAN, recovery.DATA + '/domain/etc/smb.conf',
                 recovery.DATA + '/domain/private/sam.ldb', recovery.DATA + '/bootstrap-admin.secret',
                 recovery.DATA + '/bootstrap-state.json']
        items = [tarfile.TarInfo(name) for name in names]
        items[0].type = tarfile.DIRTYPE
        return items

    def test_complete_offline_tree_without_tls(self):
        self.assertEqual(len(recovery.validate_members(self.members())), 6)

    def test_bad_layout_refused(self):
        for path in ('/etc/passwd', recovery.DATA + '/../outside', recovery.DATA + '//file',
                     recovery.PLAN, recovery.TLS + '/key.pem', 'etc/smolofis/panel-auth.json'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                recovery.validate_members(self.members() + [tarfile.TarInfo(path)])
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            item = tarfile.TarInfo(recovery.DATA + '/extra')
            item.type = kind
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                recovery.validate_members(self.members() + [item])
        with self.assertRaises(ValueError):
            recovery.validate_members(self.members()[:-1])

    def test_only_timestamp_backup_names(self):
        for name in ('..', '/tmp/backup', '20261210T131212Z/../secret', '.partial-x', ''):
            with self.subTest(name=name), self.assertRaises(ValueError):
                recovery.restore(None, {}, name)

    def test_locked_enrollment_remains_locked(self):
        ad = SimpleNamespace(PLAN=Path('/tmp/plan'))
        with patch('os.path.lexists', return_value=True), patch.object(recovery, 'run', return_value=b'{"locked":true}') as run:
            recovery.check_enrollment(ad, True)
        run.assert_called_once_with(recovery.ADMIN, 'console-status')

    def test_malformed_console_report_identifies_command_without_leaking_output(self):
        for command in ('console-status', 'console-setup-check'):
            for payload in (b'', b'private diagnostic\n{"locked":true}', b'\xff'):
                error = StringIO()
                with self.subTest(command=command, payload=payload), redirect_stderr(error), self.assertRaises(ValueError):
                    recovery.console_report(command, payload)
                self.assertEqual(error.getvalue(), f'{command} returned invalid JSON ({len(payload)} bytes).\n')


class TransactionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.data = root / 'stage-data'
        self.config = root / 'stage-config'
        self.live = root / 'directory'
        self.tls = root / 'tls'
        self.policy = root / 'groups.json'
        for path, value in [(self.live, 'old'), (self.tls, 'old'), (self.data / recovery.DATA, 'new'),
                            (self.config / recovery.TLS, 'new')]:
            path.mkdir(parents=True)
            (path / 'value').write_text(value)
        self.policy.write_text('old')
        (self.config / recovery.POLICY).write_text('new')
        self.active = True
        self.actions = []
        self.fault = None
        self.ad = SimpleNamespace(BASE=self.live, TLS=self.tls, MANAGED_GROUPS=self.policy,
                                  DIRECTORY_UNIT='fixture', directory_running=lambda: self.active,
                                  exclusive=bootstrap.exclusive, sync_directory=bootstrap.sync_directory,
                                  lock=lambda **kwargs: nullcontext())
        for stub in (patch.object(recovery, 'run', self.run_command), patch('sys.stderr')):
            stub.start()
            self.addCleanup(stub.stop)

    def run_command(self, program, *args, **kwargs):
        if program == '/usr/bin/sync':
            return
        self.assertEqual(program, '/usr/bin/systemctl')
        action = args[0]
        if action == 'show':
            return b'ActiveState=inactive\nMainPID=0\nControlPID=0\n'
        self.actions.append(action)
        if action == 'start' and self.fault == 'start' and (self.live / 'value').read_text() == 'new':
            raise subprocess.CalledProcessError(1, args)
        if action == 'stop' and self.fault == 'interrupt':
            self.fault = None
            signal.raise_signal(signal.SIGTERM)
        self.active = action == 'start'

    def install(self, error=None):
        with patch.object(recovery, 'check_enrollment', side_effect=error):
            recovery.install(self.ad, self.data, self.config, self.active)

    def check_tree(self, value):
        self.assertEqual((self.live / 'value').read_text(), value)
        self.assertEqual((self.tls / 'value').read_text(), value)
        self.assertEqual(self.policy.read_text(), value)
        self.assertFalse((self.data / 'incomplete').exists())
        self.assertFalse((self.data / 'pending').exists())

    def test_offline_restore_never_starts(self):
        self.active = False
        self.install()
        self.check_tree('new')
        self.assertFalse(self.actions)

    def test_active_restore_preserves_service(self):
        self.install()
        self.check_tree('new')
        self.assertEqual(self.actions, ['stop', 'start'])

    def test_startup_failure_returns_each_original(self):
        self.fault = 'start'
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.check_tree('old')
        self.assertTrue(self.active)

    def test_member_failure_rolls_back_directory_and_gitea(self):
        self.ad.ROOT = self.live.parent
        gitea = self.ad.ROOT / 'gitea'
        gitea.write_text('previous')
        (self.data / 'gitea').write_text('replacement')

        def finish(_):
            self.assertEqual(gitea.read_text(), 'replacement')
            self.assertEqual((self.live / 'value').read_text(), 'new')
            raise TimeoutError

        with patch.object(recovery, 'check_enrollment'), self.assertRaises(TimeoutError):
            recovery.install(self.ad, self.data, self.config, True, SimpleNamespace(finish=finish))
        self.check_tree('old')
        self.assertTrue(self.active)
        self.assertEqual(gitea.read_text(), 'previous')

    def test_enrollment_failure_rolls_back_after_start(self):
        with self.assertRaises(ValueError):
            self.install(ValueError('reader unavailable'))
        self.check_tree('old')
        self.assertEqual(self.actions, ['stop', 'start', 'stop', 'start'])

    def test_partial_swap_restores_prior_data_and_tls(self):
        self.policy.unlink()
        self.policy.symlink_to(self.tls / 'value')
        with self.assertRaises(ValueError):
            self.install()
        self.check_tree('old')
        self.assertTrue(self.active)

    def test_interruption_during_stop(self):
        self.fault = 'interrupt'
        with self.assertRaises(InterruptedError):
            self.install()
        self.check_tree('old')
        self.assertTrue(self.active)
