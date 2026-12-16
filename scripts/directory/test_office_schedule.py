"""Scheduled backup controls without systemd, live data or a real repository."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import bootstrap
import office_schedule as schedule

POINT = '20261216T001500Z'
NOW = datetime(2026, 12, 16, 1, tzinfo=timezone.utc).timestamp()
POLICY = dict(version=1, mode='upload', max_age_hours=24, keep=7, prune=False)


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.status = root / schedule.REPORT
        self.policy = dict(POLICY)
        self.root = root
        self.ad = SimpleNamespace(ROOT=root, RECOVERY=root / '.directory-recovery',
                                  PLAN=root / 'plan', trusted=Mock(), machine_digest=lambda: 'd' * 64,
                                  validate_plan=lambda obj: obj, sync_directory=bootstrap.sync_directory,
                                  read_json=self.read)
        self.points = root / 'office-backups'
        self.points.mkdir()
        (self.points / POINT).mkdir()
        (self.points / '20261215T000000Z').mkdir()
        (self.points / '.partial-20261216T003000Z').mkdir()
        for name in ('MAINTENANCE', 'LOCK', 'POLICY'):
            self.enterContext(patch.object(schedule, name, root / name))
        self.enterContext(patch.object(schedule.time, 'time', return_value=NOW))
        self.capture = self.enterContext(patch.object(schedule.office_recovery, 'execute', return_value=POINT))
        self.transfer = self.enterContext(patch.object(schedule.vault, 'transfer', return_value='a' * 64))
        self.client = self.enterContext(patch.object(schedule.vault, 'Vault')).return_value
        self.client.prune.return_value = 3
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.error = self.enterContext(redirect_stderr(StringIO()))

    def read(self, path, **kwargs):
        if path == schedule.POLICY:
            return self.policy
        if path == self.ad.PLAN:
            return {}
        return json.loads(path.read_text())

    def job(self, expected=0):
        self.assertEqual(schedule.execute(self.ad, 'run'), expected)
        self.assertEqual(self.status.stat().st_mode & 0o777, 0o600)
        return self.read(self.status)

    def test_policy_rejects_implicit_deletion_and_invalid_types(self):
        for change in (dict(prune='false'), dict(keep=0), dict(keep=True), dict(max_age_hours=False),
                       dict(mode='restore'), dict(version=True), dict(extra='x')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                schedule.validate_policy(dict(POLICY, **change))
        del self.policy['prune']
        self.assertEqual(self.job(1)['phase'], 'policy')
        self.client.inventory.assert_not_called()

    def test_upload_selects_latest_and_previews_retention(self):
        report = self.job()
        self.assertEqual(report['state'], 'success')
        self.assertEqual(report['last_success']['snapshot'], POINT)
        self.assertEqual(report['retention_candidates'], 3)
        self.capture.assert_not_called()
        self.assertEqual(self.transfer.call_args.args[1].name, POINT)
        self.client.prune.assert_called_once_with('d' * 64, 7, False, expected=(POINT, 'a' * 64))

    def test_explicit_capture_uses_its_own_point(self):
        self.policy.update(mode='capture', keep=2, prune=True)
        self.capture.return_value = '20261216T005959Z'
        report = self.job()
        self.assertEqual(report['snapshot'], self.capture.return_value)
        self.client.prune.assert_called_once_with('d' * 64, 2, True, expected=(report['snapshot'], 'a' * 64))

    def test_stale_future_missing_or_invalid_points_fail_closed(self):
        (self.points / POINT).rmdir()
        self.assertEqual(self.job(1)['phase'], 'selection')
        (self.points / '20261215T000000Z').rmdir()
        self.assertEqual(self.job(1)['phase'], 'selection')
        for name in ('20261216T010001Z', '20261301T000000Z'):
            (self.points / name).mkdir()
            self.assertEqual(self.job(1)['phase'], 'selection')
        self.transfer.assert_not_called()
        self.client.prune.assert_not_called()

    def test_failed_upload_retains_success_and_suppresses_private_details(self):
        success = self.job()['last_success']
        self.client.prune.reset_mock()
        self.transfer.side_effect = RuntimeError('sensitive-fixture')
        report = self.job(1)
        self.assertEqual(report['phase'], 'upload')
        self.assertEqual(report['last_success'], success)
        self.assertFalse(report['verified'])
        self.assertNotIn('sensitive-fixture', self.error.getvalue() + self.status.read_text())
        self.assertEqual(schedule.execute(self.ad, 'status'), 1)
        self.client.prune.assert_not_called()

    def test_repository_failure_prevents_capture(self):
        self.policy.update(mode='capture')
        self.client.inventory.side_effect = OSError
        self.assertEqual(self.job(1)['phase'], 'repository')
        self.capture.assert_not_called()
        self.client.prune.assert_not_called()

    def test_retention_failure_distinguishes_verified_upload(self):
        self.client.prune.side_effect = ValueError
        report = self.job(1)
        self.assertEqual(report['phase'], 'retention')
        self.assertTrue(report['verified'])
        self.assertIsNone(report['last_success'])

    def test_maintenance_lock_or_incomplete_recovery_blocks_run(self):
        with schedule.locked(schedule.MAINTENANCE):
            self.assertEqual(self.job(1)['phase'], 'maintenance')
        self.ad.RECOVERY.mkdir()
        self.assertEqual(self.job(1)['phase'], 'maintenance')
        self.client.inventory.assert_not_called()

    def test_status_distinguishes_interruption_and_overlap(self):
        self.assertEqual(schedule.execute(self.ad, 'status'), 0)
        self.assertEqual(json.loads(self.output.getvalue())['state'], 'never')
        schedule.save(self.ad, {'state': 'running', 'phase': 'upload'})
        with schedule.locked(schedule.LOCK):
            self.assertEqual(schedule.execute(self.ad, 'status'), 0)
            with self.assertRaises(BlockingIOError):
                schedule.execute(self.ad, 'run')
        self.assertEqual(schedule.execute(self.ad, 'status'), 1)
        self.assertIn('"interrupted"', self.output.getvalue())

    def sample(self, active=True):
        path = self.root / 'sample'
        timer = SimpleNamespace(stdout=b'active\n' if active else b'inactive\n')
        with patch.object(schedule, 'SAMPLE', path), patch.object(schedule.subprocess, 'run', return_value=timer):
            schedule.publish_health(self.ad)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        return self.read(path)

    def test_health_uses_recovery_point_time_and_excludes_private_fields(self):
        self.assertEqual(self.sample()['state'], 'never')
        report = self.job()
        report['hint'] = 'private diagnostic'
        schedule.save(self.ad, report)
        expected = dict(state='success', timer=True, snapshot=int(NOW - 45 * 60), max_age_hours=24)
        self.assertEqual(self.sample(), expected)
        self.policy['max_age_hours'] = 12
        self.transfer.side_effect = OSError
        self.job(1)
        self.assertEqual(self.sample(False), dict(expected, state='failed', timer=False, max_age_hours=12))

    def test_health_after_reboot_and_during_backup(self):
        schedule.save(self.ad, dict(version=1, state='running'))
        self.assertEqual(self.sample()['state'], 'interrupted')
        self.assertFalse(schedule.LOCK.exists())
        with schedule.locked(schedule.LOCK):
            self.assertEqual(self.sample()['state'], 'running')

    def test_health_replaces_success_on_missing_policy_or_invalid_report(self):
        report = self.job()
        self.assertEqual(self.sample()['state'], 'success')
        with patch.object(self.ad, 'read_json', side_effect=FileNotFoundError):
            self.assertEqual(self.sample(), {'state': 'disabled'})
        for change in ({'verified': False}, {'state': 'private text'}, {'last_success': None}, {'version': 2}):
            schedule.save(self.ad, dict(report, **change))
            self.assertEqual(self.sample(), {'state': 'unavailable'})
        self.status.write_text('invalid')
        self.assertEqual(self.sample(), {'state': 'unavailable'})
