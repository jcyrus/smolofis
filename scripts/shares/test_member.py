from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import member


class ManagedFolderTests(unittest.TestCase):
    def test_access_is_enforced_by_sid_and_empty_shares_are_unavailable(self):
        grants = [
            {'sid': 'S-1-5-21-1-2-3-1000', 'name': 'Office Readers', 'access': 'read'},
            {'sid': 'S-1-5-21-1-2-3-1001', 'name': 'Office Writers', 'access': 'write'},
        ]
        text = member.render([{'name': 'reports', 'groups': grants},
                              {'name': 'private', 'groups': []}], 'OFFICE')
        body = text.splitlines()[1:]
        self.assertIn('    valid users = S-1-5-21-1-2-3-1000 S-1-5-21-1-2-3-1001', body)
        self.assertIn('    write list = S-1-5-21-1-2-3-1001', body)
        self.assertIn('    available = no', body)
        self.assertNotIn('Office Writers', '\n'.join(body))
        for name in ('../reports', '/absolute', 'global', 'Homes', 'report.cfg', '*'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                member.validate_name(name)

    def test_remote_frame_rejects_duplicate_or_unexpected_fields(self):
        def decode(frame):
            with patch.object(member.sys, 'stdin', SimpleNamespace(buffer=BytesIO(frame))):
                return member.remote_input()

        self.assertEqual(decode(b'{"version":1,"action":"inventory"}')['action'], 'inventory')
        for frame in (
            b'{"version":true,"action":"inventory"}',
            b'{"version":1,"action":"inventory","action":"inventory"}',
            b'{"version":1,"action":"inventory","path":"/tmp"}',
            b'{"version":1,"action":"backup"}',
            b'{"version":1,"action":"backups"}',
            b'{"version":1,"action":"office"}',
            b'{"version":1,"action":"restore","name":"reports","timestamp":"20261216T030000Z","yes":true}',
            b' ' * 2049,
        ):
            with self.subTest(frame=frame[:60]), self.assertRaises(ValueError):
                decode(frame)

    def test_failed_share_reconnect_restores_previous_include(self):
        with TemporaryDirectory() as work:
            include = Path(work) / 'shares.conf'
            include.write_text('previous')

            def control(*args):
                if args[2] == 'close-share':
                    raise ValueError('failed close')

            with patch.object(member, 'INCLUDE', include), patch.object(member, 'command', side_effect=control) as run:
                with self.assertRaisesRegex(ValueError, 'previous configuration was restored'):
                    member.apply('next', 'previous', 'reports', True)
                self.assertEqual(include.read_text(), 'previous')
                self.assertEqual([call.args[2] for call in run.call_args_list],
                                 ['reload-config', 'close-share', 'reload-config'])


if __name__ == '__main__':
    unittest.main()
