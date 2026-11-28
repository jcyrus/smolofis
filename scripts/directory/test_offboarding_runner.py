import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'offboarding_runner', Path(__file__).with_name('offboarding-runner.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class OffboardingRunnerTests(unittest.TestCase):
    def test_worker_uses_last_complete_receipt_after_timeout_or_invalid_output(self):
        for suffix in ("time.sleep(30)", "print('{broken', flush=True)"):
            with self.subTest(suffix=suffix):
                program = (
                    'import json, sys, time; request=json.load(sys.stdin); '
                    "print(json.dumps({'seen': request}), flush=True); " + suffix
                )
                result = runner.run_worker([sys.executable, '-c', program], {'target': 7}, timeout=1)
                self.assertEqual(result, {'seen': {'target': 7}})

    def test_member_requires_matching_local_policy_before_touching_samba(self):
        request = {'username': 'office', 'sid': 'S-1-5-21-1-2-3-1000', 'domain': 'LAB'}
        approved = {'domain': 'LAB', 'accounts': {'office': 'S-1-5-21-1-2-3-1001'}}
        with patch.object(runner, 'read_json', return_value=request), \
                patch.object(runner, 'policy', return_value=approved), \
                patch.object(runner, 'disconnect_smb') as disconnect:
            with self.assertRaisesRegex(ValueError, 'outside the approved member policy'):
                runner.smb_member()
            disconnect.assert_not_called()

    def test_dispatch_records_partial_receipt_after_reserving_and_rechecking_identity(self):
        operation = 'ab' * 32
        attempt_id = 'cd' * 32
        sid = 'S-1-5-21-1-2-3-1000'
        plan = {'smb': {'state': 'mapped', 'sid': sid}, 'directory_username': 'office'}
        identity = {'sid': sid, 'domain': 'LAB'}
        partial = {'service': 'smb', 'steps': {'mapping': 'verified', 'sessions': 'unknown'}}
        events = []

        def panel(command, *args, data=None):
            events.append(command)
            self.assertEqual(args[0], operation)
            if command == 'status':
                return {}
            if command == 'plan':
                return plan
            if command == 'begin':
                return {'attempt_id': attempt_id, 'history': {'plan': plan}}
            self.assertEqual(json.loads(data), {'attempt_id': attempt_id, 'result': partial})
            return {'smb': {'state': 'unknown'}}

        def directory_identity(target):
            self.assertEqual(target, plan)
            events.append('read directory')
            return identity

        def run_worker(command, request):
            self.assertEqual(command, ['fixed-ssh'])
            self.assertEqual(request, {'username': 'office', **identity})
            events.append('run worker')
            return partial

        with patch.object(runner, 'smb_command', return_value=['fixed-ssh']), \
                patch.object(runner, 'exclusive_runner', return_value=contextlib.nullcontext()), \
                patch.object(runner, 'directory_identity', side_effect=directory_identity), \
                patch.object(runner, 'panel', side_effect=panel), \
                patch.object(runner, 'run_worker', side_effect=run_worker), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.dispatch(operation, 'smb', []), 1)
        self.assertEqual(events, ['status', 'plan', 'read directory', 'begin',
                                  'read directory', 'run worker', 'record'])

    def test_directory_change_after_reservation_prevents_dispatch(self):
        operation = 'ab' * 32
        sid = 'S-1-5-21-1-2-3-1000'
        plan = {'smb': {'state': 'mapped', 'sid': sid}, 'directory_username': 'office'}
        with patch.object(runner, 'smb_command', return_value=['fixed-ssh']), \
                patch.object(runner, 'exclusive_runner', return_value=contextlib.nullcontext()), \
                patch.object(runner, 'panel', side_effect=[{'plan': plan}, {'history': {'plan': plan}}]), \
                patch.object(runner, 'directory_identity', side_effect=[
                    {'sid': sid}, subprocess.CalledProcessError(1, 'directory-check')]), \
                patch.object(runner, 'run_worker') as worker:
            with self.assertRaises(subprocess.CalledProcessError):
                runner.dispatch(operation, 'smb', [])
            worker.assert_not_called()
