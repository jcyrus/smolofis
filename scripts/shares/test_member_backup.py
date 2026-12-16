"""Recovery guards independent of Samba, Linux ACL utilities and root access."""
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

import member
import member_backup as backup


class MemberBackupTests(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, 'listxattr'):  # Linux exercises the real xattr API.
            self.enterContext(patch.object(os, 'listxattr', create=True, return_value=[]))
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = self.root / 'reports'
        self.live.mkdir(mode=0o700)
        self.file = self.live / 'data'
        self.file.write_bytes(b'old')
        self.file.chmod(0o600)
        info = self.live.stat()
        self.owner = info.st_uid, info.st_gid
        self.stage = self.root / '.member-restore'
        self.candidate = self.stage / 'reports'
        self.adapter = SimpleNamespace(ROOT=self.root, storage=Mock(), validate_name=member.validate_name)
        self.request = SimpleNamespace(name='reports', timestamp='20261216T030405Z')

    def digest(self):
        return backup.fingerprint(self.live, self.owner)

    def test_digest_includes_path_contents_mode_and_attributes(self):
        with patch.object(os, 'listxattr', return_value=['user.test']), \
                patch.object(os, 'getxattr', create=True, return_value=b'first') as attr:
            original = self.digest()
            attr.return_value = b'other'
            self.assertNotEqual(original, self.digest())
            attr.return_value = b'first'
            self.file.chmod(0o400)
            self.assertNotEqual(original, self.digest())
            self.file.chmod(0o600)
            before = self.file.stat()
            previous = self.digest()
            self.file.write_bytes(b'new')
            os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertNotEqual(previous, self.digest())
            previous = self.digest()
            self.file.rename(self.live / 'renamed')
            self.assertNotEqual(previous, self.digest())

    def test_unsafe_live_files(self):
        for make in (lambda path: path.symlink_to(self.file),
                     lambda path: os.link(self.file, path), os.mkfifo):
            other = self.live / 'other'
            make(other)
            with self.assertRaises(ValueError):
                self.digest()
            other.unlink()
        with self.assertRaises(ValueError):
            backup.fingerprint(self.live, (self.owner[0] + 1, self.owner[1]))
        self.live.chmod(0o755)
        with self.assertRaises(ValueError):
            self.digest()

    def test_reject_nested_mounts(self):
        with patch('builtins.open', mock_open(read_data='1 2 8:1 / /srv/shares/reports/other rw\n')):
            with self.assertRaisesRegex(ValueError, 'Nested mounts'):
                backup.check_mounts(Path('/srv/shares'))

    def restore(self):
        backup.restore(self.adapter, self.request, {'member': 'one'}, {}, {'reports': []},
                       self.owner, self.stage)

    def test_bad_name_or_timestamp_never_reaches_backup(self):
        with patch.object(backup, 'read_index') as read:
            for name, stamp in (('../reports', '20261216T030405Z'), ('reports', '../outside'),
                                ('reports', '.partial-20261216T030405Z')):
                self.request.name, self.request.timestamp = name, stamp
                with self.assertRaises(ValueError):
                    self.restore()
            read.assert_not_called()

    def test_different_member_changed_grants_or_unshared(self):
        for server, groups in [('two', []), ('one', [{'access': 'write'}]), ('one', None)]:
            index = {'member': {'member': server}, 'folders': {'reports': {'groups': groups}}}
            with patch.object(backup, 'read_index', return_value=index), self.assertRaises(ValueError):
                self.restore()
            self.assertFalse(self.stage.exists())

    def test_corruption_refused_before_staging(self):
        index = {'member': {'member': 'one'}, 'folders': {'reports': {'groups': [], 'sha256': self.digest()}}}
        self.file.write_bytes(b'changed')
        source = self.root / self.request.timestamp
        source.mkdir()
        self.live.rename(source / 'reports')
        with patch.object(backup, 'read_index', return_value=index), patch.object(backup, 'BACKUPS', self.root), \
                self.assertRaisesRegex(ValueError, 'metadata changed'):
            self.restore()
        self.assertFalse(self.stage.exists())

    def install(self, *, fail=False, interrupt=False):
        self.candidate.mkdir(mode=0o700, parents=True)
        (self.candidate / 'data').write_bytes(b'new')
        expected = backup.fingerprint(self.candidate, self.owner)
        original = self.root / 'swap'

        def swap(a, b):
            nonlocal interrupt
            a.rename(original)
            b.rename(a)
            original.rename(b)
            if interrupt:
                interrupt = False
                raise KeyboardInterrupt

        with patch.object(backup, 'offline'), patch.object(backup, 'sync'), \
                patch.object(backup, 'exchange', side_effect=swap):
            backup.install(self.adapter, 'reports', self.stage, 'bad' if fail else expected, self.owner)

    def test_install_and_rollback(self):
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            self.install(fail=True)
        self.assertEqual(self.file.read_bytes(), b'old')
        self.assertEqual((self.candidate / 'data').read_bytes(), b'new')

    def test_interruption_during_exchange(self):
        with self.assertRaises(KeyboardInterrupt):
            self.install(interrupt=True)
        self.assertEqual(self.file.read_bytes(), b'old')

    def test_missing_folder_can_be_restored(self):
        self.file.unlink()
        self.live.rmdir()
        self.install()
        self.assertEqual(self.file.read_bytes(), b'new')

    def test_install_retains_previous_until_verified(self):
        self.install()
        self.assertEqual(self.file.read_bytes(), b'new')
        self.assertEqual((self.candidate / 'data').read_bytes(), b'old')


class OfficeMemberTests(unittest.TestCase):
    def test_separate_protocol_refuses_paths_and_incomplete_restore(self):
        import io
        import json
        import sys
        request = {'set': 'b' * 64, 'action': 'backup', 'domain_sid': 'S-1-5-21-1-2-3'}

        def parse(body):
            frame = io.BytesIO(json.dumps(body).encode())
            with patch.object(sys, 'stdin', SimpleNamespace(buffer=frame)):
                return backup.office_request(member)

        self.assertEqual(parse(request), request)
        for changes in (dict(path='/tmp'), dict(action='remote'), dict(action='restore'),
                        dict(action='restore', timestamp='../bad', sha256='a' * 64)):
            with self.assertRaises((ValueError, KeyError)):
                parse(dict(request, **changes))

    def test_failure_on_second_folder_returns_first_original(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = root / 'shares'
            stage = live / '.member-restore'
            live.mkdir()
            adapter = SimpleNamespace(ROOT=live)
            request = dict(action='restore', timestamp='20261216T000000Z', set='b' * 64)
            source = root / request['timestamp']
            source.mkdir()
            (source / 'index.json').write_bytes(b'index')
            import hashlib
            request['sha256'] = hashlib.sha256(b'index').hexdigest()
            index = {'office': request['set'], 'member': {}, 'folders': {
                name: dict(groups=[], sha256='digest') for name in ('one', 'two')}}
            for name in index['folders']:
                (live / name).write_text('old')
                (source / name).mkdir()

            def swap(a, b):
                old = b.read_text()
                b.write_text(a.read_text())
                a.write_text(old)

            def install(_, name, stage, *args):
                if name == 'two':
                    raise ValueError('second folder failure')
                swap(stage / name, live / name)

            with patch.object(backup, 'BACKUPS', root), patch.object(backup, 'read_index', return_value=index), \
                    patch.object(backup, 'fingerprint', return_value='digest'), patch.object(backup, 'sync'), \
                    patch.object(backup, 'copy_verified', side_effect=lambda _, path, *args: path.write_text('new')), \
                    patch.object(backup, 'exchange', side_effect=swap), patch.object(backup, 'install', side_effect=install):
                with self.assertRaisesRegex(ValueError, 'second folder'):
                    backup.office_restore(adapter, request, {}, {}, {'one': [], 'two': []}, None, stage)
            self.assertEqual((live / 'one').read_text(), 'old')
            self.assertEqual((live / 'two').read_text(), 'old')
            self.assertTrue(stage.exists())
