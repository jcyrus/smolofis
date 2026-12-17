"""Exercise the notifier with private temporary state and no external receiver."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import bootstrap
import office_alerts as alerts
import office_schedule as schedule
import office_vault

NOW = 1797386400
POINT = '20261215T000000Z'
POLICY = dict(version=1, mode='upload', max_age_hours=24, keep=7, prune=False)
CONFIG = dict(version=1, source='office-1', url='https://example.invalid:8443/private?sig=secret',
              bearer='private-token')


class AlertTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = root / 'office-vault-alerts'
        self.directory.mkdir(mode=0o700)
        self.receipt = self.directory / 'delivered.json'
        self.report = root / schedule.REPORT
        self.ad = SimpleNamespace(ROOT=root, trusted=Mock(), exclusive=bootstrap.exclusive,
                                  sync_directory=bootstrap.sync_directory, read_json=self.read)
        for module, name in ((alerts, 'SETTINGS'), (schedule, 'POLICY'), (schedule, 'LOCK')):
            self.enterContext(patch.object(module, name, root / name))
        alerts.SETTINGS.write_text(json.dumps(CONFIG))
        schedule.POLICY.write_text(json.dumps(POLICY))
        os.utime(schedule.POLICY, (NOW, NOW))
        self.clock = self.enterContext(patch.object(alerts.time, 'time', return_value=NOW))
        self.connection = self.enterContext(patch.object(alerts.http.client, 'HTTPSConnection'))
        self.client = self.connection.return_value
        self.response = self.client.getresponse.return_value.__enter__.return_value
        self.response.status = 204
        self.tls = self.enterContext(patch.object(alerts.ssl, 'create_default_context'))
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.error = self.enterContext(redirect_stderr(StringIO()))

    def read(self, path, *, limit, private):
        self.assertTrue(private)
        self.assertLessEqual(path.stat().st_size, limit)
        return json.loads(path.read_text(), object_pairs_hook=bootstrap.unique_object)

    def saved(self, state='success', stamp=POINT, started=NOW - 60, phase='complete'):
        data = dict(version=1, state=state, phase=phase, started_at=started, verified=state == 'success',
                    snapshot=stamp, hint='private-hint', last_success=dict(snapshot=stamp, at=NOW))
        self.report.write_text(json.dumps(data))

    def sent(self):
        return json.loads(self.client.request.call_args.kwargs['body'])

    def test_no_delivery_until_first_deadline_then_only_once(self):
        self.clock.return_value = NOW + 86400
        self.assertEqual(alerts.execute(self.ad), 0)
        self.connection.assert_not_called()
        self.clock.return_value += 1
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.sent()['events'], ['overdue'])
        self.assertEqual(alerts.execute(self.ad), 0)
        self.client.request.assert_called_once()
        self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)

    def test_fresh_upload_of_old_data_and_new_failures_are_independent(self):
        self.saved('failed')
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.sent()['events'], ['failed', 'overdue'])
        self.saved('failed', started=NOW)
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.sent()['events'], ['failed'])
        self.saved()
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.client.request.call_count, 2)
        self.saved(stamp='20261216T010000Z')
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(json.loads(self.receipt.read_text()), {})
        self.assertEqual(self.client.request.call_count, 2)

    def test_running_and_interrupted_are_distinct(self):
        self.saved('running', stamp='20261216T010000Z')
        with schedule.locked(schedule.LOCK):
            self.assertEqual(alerts.execute(self.ad), 0)
            self.connection.assert_not_called()
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.sent()['events'], ['interrupted'])

    def test_failed_policy_can_still_alert(self):
        schedule.POLICY.write_text('invalid')
        self.saved('failed', phase='policy')
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.sent()['events'], ['failed'])

    def test_redirect_or_network_failure_does_not_acknowledge_or_log_secrets(self):
        self.saved()
        self.response.status = 307
        self.assertEqual(alerts.execute(self.ad), 1)
        self.connection.assert_called_once()
        self.assertFalse(self.receipt.exists())
        self.client.request.side_effect = OSError('private-token')
        self.assertEqual(alerts.execute(self.ad), 1)
        self.assertFalse(self.receipt.exists())
        self.client.request.side_effect = None
        self.response.status = 200
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(alerts.execute(self.ad), 0)
        self.assertEqual(self.client.request.call_count, 3)
        self.assertEqual(self.client.close.call_count, 3)
        public = self.output.getvalue() + self.error.getvalue() + self.receipt.read_text() + json.dumps(self.sent())
        for secret in ('private', 'example.invalid', 'secret', POINT):
            self.assertNotIn(secret, public)

    def test_reconfigure_receiver_and_test_without_touching_delivery_state(self):
        self.saved()
        self.assertEqual(alerts.execute(self.ad), 0)
        original = self.receipt.read_bytes()
        self.assertEqual(office_vault.execute(self.ad, ['test-alert']), 0)
        self.assertEqual(self.sent()['events'], ['test'])
        self.assertEqual(self.receipt.read_bytes(), original)
        self.connection.assert_called_with('example.invalid', 8443, timeout=10, context=self.tls.return_value)
        self.assertEqual(self.client.request.call_args.args, ('POST', '/private?sig=secret'))
        self.assertEqual(self.client.request.call_args.kwargs['headers']['Authorization'], 'Bearer private-token')
        alerts.SETTINGS.write_text(json.dumps(dict(CONFIG, private_ca=True, url='https://other.invalid')))
        self.assertEqual(alerts.execute(self.ad), 0)
        self.tls.assert_called_with(cafile=alerts.CA)
        self.ad.trusted.assert_any_call(alerts.CA, private=True)
        self.assertEqual(self.sent()['events'], ['overdue'])
        self.assertEqual(self.client.request.call_count, 3)

    def test_invalid_settings_and_invalid_data_do_not_send(self):
        self.saved()
        invalid = ('http://example.invalid', 'https://user:pass@example.invalid', 'https://host/#fragment',
                   'https://host/\nnext', 'https://host:0', 'https://host:65536', 'https:///example.invalid')
        for change in [dict(url=url) for url in invalid] + [
                dict(version=True), dict(extra='yes'), dict(source='a b'), dict(private_ca=1), dict(bearer='a\nb')]:
            with self.subTest(change=change):
                alerts.SETTINGS.write_text(json.dumps(dict(CONFIG, **change)))
                self.assertEqual(alerts.execute(self.ad), 1)
        alerts.SETTINGS.write_text(json.dumps(CONFIG))
        self.saved(stamp='20991216T010000Z')
        self.assertEqual(alerts.execute(self.ad), 1)
        self.report.write_text('not JSON')
        self.assertEqual(alerts.execute(self.ad), 1)
        alerts.SETTINGS.unlink()
        self.assertEqual(alerts.execute(self.ad), 1)
        self.connection.assert_not_called()
