from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bootstrap
import office_recovery as office


class RecoverySetTests(unittest.TestCase):
    def setUp(self):
        self.ticket = {'set': 'a' * 64, 'domain_sid': 'S-1-5-21-1-2-3'}
        self.receipt = dict(self.ticket, timestamp='20261216T000000Z', sha256='b' * 64)

    def test_reply_bound_to_action_domain_and_set(self):
        request = dict(self.ticket, action='backup')
        reply = dict(self.receipt, action='backup')
        self.assertEqual(office.validate_receipt(request, reply), self.receipt)
        for change in (dict(action='verify'), dict(domain_sid='S-1-5-21-1-2-4'),
                       dict(set='c' * 64), dict(timestamp='../wrong'), dict(sha256='bad'), dict(extra=1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                office.validate_receipt(request, dict(reply, **change))
        with self.assertRaises(ValueError):
            office.validate_receipt(dict(self.receipt, action='restore'), dict(reply, action='restore', sha256='c' * 64))

    def test_reject_wrong_machine_settings_or_damaged_archive(self):
        with TemporaryDirectory() as tmp:
            stamp = self.receipt['timestamp']
            source = Path(tmp) / stamp
            source.mkdir()
            for name in ('directory', 'gitea'):
                (source / (name + '.tar.gz')).write_bytes(name.encode())
            manifest = {'name': stamp, 'version': 1, 'member': self.receipt,
                        'settings': office.settings_hash({}),
                        'directory': office.digest(source / 'directory.tar.gz'),
                        'gitea': office.digest(source / 'gitea.tar.gz')}
            ad = SimpleNamespace(trusted=lambda *a, **kw: None, read_json=lambda *a, **kw: manifest)

            def load(server, sid=self.ticket['domain_sid']):
                return office.OfficeRestore(ad, Path(tmp), stamp, server, sid)

            self.assertEqual(load({}).reference, self.receipt)
            with self.assertRaises(ValueError):
                load({'changed': True})
            with self.assertRaises(ValueError):
                load({}, 'S-1-5-21-4-5-6')
            (source / 'gitea.tar.gz').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                load({})

    def test_lost_member_reply_retains_durable_marker(self):
        transaction = office.OfficeRestore.__new__(office.OfficeRestore)
        transaction.ad = bootstrap
        transaction.server = {}
        transaction.reference = self.receipt
        with TemporaryDirectory() as tmp, patch.object(office, 'stopped_gitea', return_value={}), \
                patch.object(office, 'contact', side_effect=TimeoutError), redirect_stderr(StringIO()):
            with self.assertRaises(TimeoutError):
                transaction.finish(Path(tmp))
            self.assertIn(self.ticket['set'], (Path(tmp) / 'member-uncertain').read_text())
