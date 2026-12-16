"""Exercise backup ordering and failure cleanup without a host directory or systemd."""
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import bootstrap as directory


class DirectoryBackupTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.state = 'active'
        self.fault = None
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.tls = root / 'directory-tls'
        self.groups = root / 'managed-groups.json'
        for name, value in [('TLS', self.tls), ('MANAGED_GROUPS', self.groups)]:
            self.replace(directory, name, value)
        self.replace(directory, 'status_unlocked').return_value = {'phase': 'prepared'}
        self.replace(directory, 'trusted')
        self.replace(directory, 'lock', self.lock)
        target = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.replace(os, 'fstat').return_value = target
        self.replace(subprocess, 'run', self.command)

    def replace(self, obj, key, *args):
        replacement = patch.object(obj, key, *args)
        self.addCleanup(replacement.stop)
        return replacement.start()

    @contextmanager
    def lock(self, create):
        self.assertFalse(create)
        self.events.append('lock')
        try:
            yield
        finally:
            self.events.append('unlock')

    def command(self, args, **options):
        self.assertTrue(options['check'])
        if args[0] == '/usr/bin/tar':
            self.assertIn(self.state, ('inactive', 'failed'))
            self.events.append('tar')
            self.archive = args
            if self.fault == 'tar':
                raise subprocess.CalledProcessError(2, args)
            if self.fault == 'signal':
                signal.raise_signal(signal.SIGTERM)
            return
        self.assertEqual(args[0], '/usr/bin/systemctl')
        self.assertEqual(args[-1], directory.DIRECTORY_UNIT)
        if args[1] == 'show' and 'ExecMainStatus' in args[2]:
            return subprocess.CompletedProcess(args, 0, getattr(self, 'stop_properties', ''))
        if args[1] == 'show':
            return subprocess.CompletedProcess(args, 0, self.state)
        self.events.append(args[1])
        if self.fault == args[1]:
            raise subprocess.CalledProcessError(1, args)
        self.state = {'start': 'active', 'stop': 'inactive'}[args[1]]
        if args[1] == 'stop' and hasattr(self, 'stop_properties'):
            self.state = 'failed'

    def test_running_restores_after_unlock_and_includes_policy(self):
        self.tls.mkdir()
        self.groups.touch()
        directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'stop', 'tar', 'unlock', 'start'])
        for arg in ('--acls', '--xattrs', '--numeric-owner', 'var/lib/smolofis/directory',
                    'etc/smolofis/directory-plan.json', str(self.tls)[1:], str(self.groups)[1:]):
            self.assertIn(arg, self.archive)

    def test_offline_before_tls_setup_never_starts(self):
        self.state = 'inactive'
        directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'tar', 'unlock'])
        self.assertNotIn(str(self.tls)[1:], self.archive)

    def test_prior_samba_shutdown_permits_update_backup_without_start_or_reset(self):
        self.state = 'failed'
        self.stop_properties = ('ActiveState=failed\nResult=exit-code\nExecMainCode=1\n'
                                'ExecMainStatus=127\nMainPID=0\nControlPID=0\n')
        with patch('sys.stderr'):
            directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'tar', 'unlock'])
        self.assertEqual(self.state, 'failed')

    def test_only_expected_samba_exit_after_our_stop_is_accepted(self):
        expected = ('ActiveState=failed\nResult=exit-code\nExecMainCode=1\n'
                    'ExecMainStatus=127\nMainPID=0\nControlPID=0\n')
        self.stop_properties = expected
        with patch('sys.stderr'):
            directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'stop', 'tar', 'unlock', 'start'])
        for old, new in [('127', '1'), ('MainPID=0', 'MainPID=51'), ('exit-code', 'timeout')]:
            with self.subTest(old=old):
                self.events.clear()
                self.stop_properties = expected.replace(old, new)
                with patch('sys.stderr'), self.assertRaises(ValueError):
                    directory.archive_directory({})
                self.assertEqual(self.events, ['lock', 'stop', 'unlock', 'start'])

    def test_incomplete_directory_refused_before_stop(self):
        directory.status_unlocked.return_value = {'phase': 'failed'}
        with patch('sys.stderr'), self.assertRaises(ValueError):
            directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'unlock'])

    def test_uncertain_state_does_not_change_service(self):
        for state in ('failed', 'activating', 'deactivating', ''):
            with self.subTest(state=state), patch('sys.stderr'), self.assertRaises(ValueError):
                self.state = state
                directory.archive_directory({})
        self.assertEqual(self.events, ['lock', 'unlock'] * 4)

    def test_failure_or_interruption_releases_lock_and_attempts_restart(self):
        previous = signal.getsignal(signal.SIGTERM)
        for fault in ('stop', 'tar', 'signal', 'start'):
            with self.subTest(fault=fault):
                self.events.clear()
                self.fault = fault
                with patch('sys.stderr'), self.assertRaises((subprocess.CalledProcessError, InterruptedError)):
                    directory.archive_directory({})
                self.assertEqual(self.events[-2:], ['unlock', 'start'])
                self.assertEqual(self.state, 'inactive' if fault == 'start' else 'active')
                self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_refuses_non_private_archive_destination(self):
        os.fstat.return_value = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with self.assertRaises(ValueError):
            directory.archive_directory({})
        self.assertFalse(self.events)
