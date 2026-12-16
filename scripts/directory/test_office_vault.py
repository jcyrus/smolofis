from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

import office_vault as vault


DEVICE = 'a' * 64


def pair(number):
    name = f'20261216T0000{number:02}Z'
    tags = [vault.MARK, vault.READY, f'{number:064x}']
    member = dict(hostname='smolofis-member', paths=[str(vault.MEMBER / name)], tags=tags,
                  id=f'{100 + number:064x}')
    appliance = dict(hostname='smolofis-appliance', paths=[str(vault.APPLIANCE / name)],
                     tags=tags + ['device-' + DEVICE], id=f'{200 + number:064x}')
    return member, appliance


class CatalogTests(unittest.TestCase):
    def test_only_verified_pairs_for_this_device(self):
        rows = list(pair(1))
        member, appliance = pair(2)
        rows.extend([member, dict(appliance, tags=[vault.MARK]), {'tags': None}])
        self.assertEqual(list(vault.catalog(rows, DEVICE)[1]), ['20261216T000001Z'])
        self.assertFalse(vault.catalog(rows, 'b' * 64)[1])

    def test_missing_member_and_duplicates_block_retention(self):
        member, appliance = pair(1)
        for rows in ([appliance], [member, member, appliance], [member, appliance, appliance]):
            with self.assertRaises(ValueError):
                vault.catalog(rows, DEVICE)

    def test_invalid_ids_and_unexpected_paths_refused(self):
        member, appliance = pair(1)
        for bad in (dict(paths=['/tmp/20261216T000001Z']), dict(id='latest'),
                    dict(paths=member['paths'] + ['/other']), dict(paths=['/var/backups/smolofis-shares/../one'])):
            with self.assertRaises(ValueError):
                vault.catalog([dict(member, **bad), appliance], DEVICE)

    def test_inventory_ignores_injected_controller_record_on_member_storage(self):
        client = vault.Vault.__new__(vault.Vault)
        client.run = Mock(return_value=b'[]')
        client.peer = Mock()
        client.peer.run.return_value = json.dumps(pair(1)).encode()
        self.assertFalse(client.inventory(DEVICE)[1])


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.client = vault.Vault.__new__(vault.Vault)
        self.client.run = Mock()
        self.client.peer = Mock()
        self.rows = vault.catalog([*pair(3), *pair(1), *pair(2)], DEVICE)
        self.client.inventory = Mock(return_value=self.rows)
        self.enterContext(redirect_stdout(StringIO()))

    def test_prune_preview_and_invalid_count_cannot_delete(self):
        self.client.prune(DEVICE, 1, False)
        self.client.prune(DEVICE, 3, True)
        with self.assertRaises(ValueError):
            self.client.prune(DEVICE, 0, True)
        self.client.run.assert_not_called()
        self.client.peer.run.assert_not_called()

    def test_retention_uses_only_exact_ids_of_older_complete_pairs(self):
        self.client.prune(DEVICE, 2, True)
        member, appliance = pair(1)
        for client, row in [(self.client, appliance), (self.client.peer, member)]:
            self.assertEqual([call.args for call in client.run.call_args_list],
                             [('check', '--read-data'), ('forget', '--prune', row['id'])])

    def test_changed_inventory_after_check_cancels_deletion(self):
        self.client.inventory.side_effect = [self.rows, ({}, {})]
        with self.assertRaises(ValueError):
            self.client.prune(DEVICE, 2, True)
        self.client.run.assert_called_once_with('check', '--read-data')
        self.client.peer.run.assert_called_once_with('check', '--read-data')

    def test_scheduled_retention_requires_the_newest_verified_set(self):
        for expected in [('20261216T000001Z', f'{1:064x}'), ('20261216T000003Z', 'f' * 64)]:
            with self.assertRaises(ValueError):
                self.client.prune(DEVICE, 1, True, expected=expected)
        self.client.run.assert_not_called()
        self.client.peer.run.assert_not_called()

    def test_first_repository_failure_preserves_member_copies(self):
        self.client.run.side_effect = [None, OSError]
        with self.assertRaises(OSError):
            self.client.prune(DEVICE, 1, True)
        self.client.peer.run.assert_called_once_with('check', '--read-data')


class FetchTests(unittest.TestCase):
    def test_conflict_and_failed_peer_fetch_leave_original_tree_unchanged(self):
        client = vault.Vault.__new__(vault.Vault)
        with TemporaryDirectory() as tmp:
            destination = Path(tmp) / '20261216T000000Z'

            def restore(*args):
                stage = Path(args[-1]) / destination.relative_to('/')
                stage.mkdir(parents=True)
                (stage / 'data').write_text('remote')

            def validate(path):
                return (path / 'data').read_text()

            client.run = restore
            failure = Mock(side_effect=OSError)
            with self.assertRaises(OSError):
                client.retrieve('c' * 64, destination, validate, publish=True, before_publish=failure)
            self.assertFalse(destination.exists())
            destination.mkdir()
            (destination / 'data').write_text('existing')
            with self.assertRaises(ValueError):
                client.retrieve('c' * 64, destination, validate, publish=True, before_publish=failure)
            failure.assert_called_once()
            self.assertEqual(validate(destination), 'existing')
            self.assertEqual(list(Path(tmp).iterdir()), [destination])
