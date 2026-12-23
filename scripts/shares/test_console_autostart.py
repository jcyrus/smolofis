"""scripts/console-autostart.py: when an already-running console counts as started."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    'console_autostart', Path(__file__).resolve().parent.parent / 'console-autostart.py')
autostart = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(autostart)

WORKER, HTTPS = autostart.CONSOLE_UNITS


class Systemd:
    """A stand-in for systemctl and smolofis-admin with a set of active units."""

    def __init__(self, active, start_error=None):
        self.active = set(active)
        self.start_error = start_error
        self.calls = []

    def run(self, args, **kwargs):
        self.calls.append(args)
        if args[1:3] == ['is-active', '--quiet']:
            return subprocess.CompletedProcess(args, 0 if args[3] in self.active else 3)
        if args[1] == 'start' and args[2:] == list(autostart.CONSOLE_UNITS) and self.start_error:
            raise self.start_error
        if args[1] == 'start':
            self.active.update(args[2:])
        return subprocess.CompletedProcess(args, 0)

    def started(self, unit):
        return any(call[1] == 'start' and unit in call[2:] for call in self.calls)

    def checked_setup(self):
        return any(call[-1] == 'console-setup-check' for call in self.calls)


class ConsoleAutostartTests(unittest.TestCase):
    def run_main(self, systemd):
        with mock.patch.object(autostart, 'CONFIG', mock.MagicMock()), \
                mock.patch.object(autostart.stat, 'S_ISREG', return_value=True), \
                mock.patch.object(autostart.stat, 'S_IMODE', return_value=0o600), \
                mock.patch.object(autostart.json, 'loads', return_value={'locked': False}), \
                mock.patch.object(autostart.json, 'load', return_value={'bind_loopback': False}), \
                mock.patch.object(autostart.subprocess, 'check_output', return_value=b'{}'), \
                mock.patch.object(autostart.subprocess, 'run', side_effect=systemd.run):
            marker = autostart.CONFIG.__truediv__.return_value.lstat.return_value
            marker.st_uid = marker.st_gid = marker.st_size = 0
            marker.st_nlink = 1
            autostart.main()

    def test_a_running_console_still_gets_its_directory(self):
        systemd = Systemd({WORKER, HTTPS})
        self.run_main(systemd)
        self.assertTrue(systemd.started('smolofis-directory.service'))
        self.assertFalse(systemd.checked_setup())

    def test_a_half_started_console_is_started_not_skipped(self):
        for active in ({WORKER}, {HTTPS}, {'smolofis-console-preview.service'}):
            systemd = Systemd(active)
            self.run_main(systemd)
            self.assertTrue(systemd.checked_setup(), active)
            self.assertTrue(systemd.started(HTTPS), active)

    def test_a_failed_start_with_one_unit_up_is_a_failure(self):
        failure = subprocess.CalledProcessError(1, 'systemctl')
        systemd = Systemd(set(), start_error=failure)
        systemd.active.add(WORKER)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_main(systemd)

    def test_a_lost_dbus_connection_after_both_units_started_is_success(self):
        systemd = Systemd(set(), start_error=subprocess.CalledProcessError(1, 'systemctl'))
        original = systemd.run

        def run(args, **kwargs):
            if args[1] == 'start' and args[2:] == list(autostart.CONSOLE_UNITS):
                systemd.active.update(autostart.CONSOLE_UNITS)
            return original(args, **kwargs)
        systemd.run = run
        self.run_main(systemd)

    def test_a_start_timeout_is_a_failure(self):
        systemd = Systemd(set(), start_error=subprocess.TimeoutExpired('systemctl', 30))
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_main(systemd)

    def test_an_unanswered_status_check_reports_the_start_failure(self):
        failure = subprocess.CalledProcessError(1, 'systemctl')
        systemd = Systemd(set(), start_error=failure)
        original = systemd.run
        state = {'started': False}

        def run(args, **kwargs):
            if args[1] == 'start' and args[2:] == list(autostart.CONSOLE_UNITS):
                state['started'] = True
            elif state['started'] and args[1] == 'is-active':
                raise subprocess.TimeoutExpired('systemctl', 10)
            return original(args, **kwargs)
        systemd.run = run
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            self.run_main(systemd)
        self.assertIs(raised.exception, failure)


if __name__ == '__main__':
    unittest.main()
