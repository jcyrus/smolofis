import unittest

from office_files import directory_plan, migrate_plan, office_config, render_files

PLAN = directory_plan({'version': 1, 'dns_domain': 'office.smolofis.internal', 'short_domain': 'SMOLOFIS',
                       'hostname': 'smolofis-dc', 'address': '192.168.1.254'})

# The standalone configuration on the founder's appliance (2026-12-21). It holds
# no secrets: the password database is a separate file.
STANDALONE = """[global]
    workgroup = WORKGROUP
    netbios name = SMOLOFIS
    server role = standalone server
    security = user
    map to guest = Bad User
    guest account = public-reader
    interfaces = 127.0.0.1 192.168.1.17
    bind interfaces only = yes
    hosts deny = ALL EXCEPT 127.0.0.1 192.168.1.0/255.255.255.0 192.168.2.0/255.255.255.0
    passdb backend = tdbsam:/state/private/passdb.tdb

[Office]
    read list =
    path = /shares/office
    guest ok = no
    read only = no
    valid users = office
    smb encrypt = required
    hosts allow = 127.0.0.1 192.168.2.59 192.168.1.7
    hosts deny = ALL

[Public]
    path = /shares/public
    guest ok = yes
    read only = yes
    valid users = office public-reader
    write list = office
"""


def config(**overrides):
    share = {'name': 'Office', 'path': '/var/lib/smolofis/standalone-smb/office',
             'read_group': 'Office Viewers', 'write_group': 'Office Editors',
             'hosts': ['192.168.2.59']}
    share.update(overrides)
    return {'version': 1, 'address': '192.168.1.17', 'netbios_name': 'SMOLOFIS-FILES',
            'allowed_networks': ['192.168.1.0/24'], 'shares': [share]}


class RenderTests(unittest.TestCase):
    def test_member_joins_the_directory_and_serves_only_its_address(self):
        files = render_files(office_config(config()), PLAN)
        smb = files['smb.conf']
        for line in ('workgroup = SMOLOFIS', 'realm = OFFICE.SMOLOFIS.INTERNAL', 'security = ADS',
                     'netbios name = SMOLOFIS-FILES', 'interfaces = 127.0.0.1 192.168.1.17',
                     'bind interfaces only = yes', 'idmap config SMOLOFIS : backend = rid'):
            self.assertIn(line, smb)
        self.assertIn('nameserver 192.168.1.254', files['resolv.conf'])
        self.assertIn('kdc = smolofis-dc.office.smolofis.internal', files['krb5.conf'])
        self.assertIn('192.168.1.254 smolofis-dc.office.smolofis.internal', files['hosts'])

    def test_share_access_comes_from_directory_groups(self):
        smb = render_files(office_config(config()), PLAN)['smb.conf']
        self.assertIn('valid users = "@SMOLOFIS\\Office Viewers" "@SMOLOFIS\\Office Editors"', smb)
        self.assertIn('write list = "@SMOLOFIS\\Office Editors"', smb)
        self.assertIn('smb encrypt = required', smb)
        self.assertIn('hosts allow = 127.0.0.1 192.168.2.59', smb)
        self.assertNotIn('map to guest', smb)
        acl = render_files(office_config(config()), PLAN)['office-files-acl.tsv']
        self.assertIn('/shares/office\tOffice Editors\trwx', acl)
        self.assertIn('/shares/office\tOffice Viewers\tr-x', acl)

    def test_guest_share_needs_no_valid_users(self):
        smb = render_files(office_config(config(name='Public', read_group=None, guest_read=True,
                                                path='/var/lib/smolofis/standalone-smb/public')), PLAN)['smb.conf']
        self.assertIn('map to guest = Bad User', smb)
        self.assertIn('guest ok = yes', smb)
        self.assertNotIn('valid users', smb.split('[Public]')[1])

    def test_invalid_values_never_reach_smb_conf(self):
        for bad in ({'name': 'Off"ice'}, {'name': 'global'}, {'write_group': 'Editors\n[evil]'},
                    {'path': '/etc'}, {'path': '/var/lib/smolofis/../../etc'}, {'hosts': ['all']},
                    {'read_group': None, 'write_group': None}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                office_config(config(**bad))
        for bad in ({'address': '127.0.0.1'}, {'netbios_name': 'way-too-long-name-x'},
                    {'allowed_networks': ['192.168.1.1/24']}, {'version': 2}):
            raw = config()
            raw.update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                office_config(raw)


class MigrationPlanTests(unittest.TestCase):
    def test_live_standalone_layout_becomes_a_group_based_proposal(self):
        plan = migrate_plan(STANDALONE, ['office', 'public-reader'])
        self.assertEqual(plan['standalone']['accounts'], ['office'])
        proposed = plan['proposed_config']
        self.assertEqual(proposed['address'], '192.168.1.17')
        self.assertEqual(proposed['allowed_networks'], ['192.168.1.0/24', '192.168.2.0/24'])
        office, public = proposed['shares']
        self.assertEqual((office['read_group'], office['write_group']), ('Office Viewers', 'Office Editors'))
        self.assertTrue(office['encrypt'])
        self.assertEqual(office['hosts'], ['192.168.2.59', '192.168.1.7'])
        self.assertTrue(public['guest_read'])
        self.assertEqual((public['read_group'], public['write_group']), (None, 'Public Editors'))
        self.assertEqual(plan['groups_to_create'], ['Office Editors', 'Office Viewers', 'Public Editors'])
        self.assertTrue(any('office' in warning for warning in plan['warnings']))

    def test_the_proposal_is_a_valid_member_configuration(self):
        plan = migrate_plan(STANDALONE, ['office', 'public-reader'])
        render_files(office_config(plan['proposed_config']), PLAN)


if __name__ == '__main__':
    unittest.main()


class MigrationApplyTests(unittest.TestCase):
    """migrate-prepare, migrate-cutover and the ACL snapshot, without Docker or a directory."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        import office_files
        self.of = office_files
        self.root = Path(tempfile.mkdtemp())
        etc, data = self.root / 'etc', self.root / 'data'
        (etc / 'standalone-smb').mkdir(parents=True)
        for share in ('office', 'public'):
            (data / 'standalone-smb' / share).mkdir(parents=True)
        (etc / 'directory-plan.json').write_text(
            '{"version":1,"dns_domain":"office.smolofis.internal","short_domain":"SMOLOFIS",'
            '"hostname":"smolofis-dc","address":"192.168.1.254"}')
        patches = {
            'ETC': etc, 'DATA': data, 'CONFIG': etc / 'office-files.json',
            'PENDING': etc / 'office-files.pending.json', 'PLAN': etc / 'directory-plan.json',
            'MANAGED_GROUPS': etc / 'managed-groups.json', 'RENDERED': etc / 'office-files',
            'STATE': data / 'office-files', 'MIGRATION': data / 'office-files' / 'migration',
            'CUTOVER': data / 'office-files' / 'migration' / 'cutover.json',
        }
        for name, value in patches.items():
            patcher = mock.patch.object(office_files, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.mock = mock
        # migrate_plan proposes paths under the real DATA, so build the proposal here.
        proposal = migrate_plan(STANDALONE, ['office', 'public-reader'])['proposed_config']
        for share in proposal['shares']:
            share['path'] = str(data / 'standalone-smb' / share['name'].lower())
        self.proposal = proposal

    def test_prepare_dry_run_changes_nothing(self):
        self.of.PENDING.write_text(__import__('json').dumps(self.proposal))
        with self.mock.patch.object(self.of, 'group_guid', return_value=None), \
                self.mock.patch.object(self.of, 'samba_tool') as tool:
            report = self.of.migrate_prepare(STANDALONE, ['office'], confirm=False)
        tool.assert_not_called()
        self.assertEqual(report['groups_to_create'], ['Office Editors', 'Office Viewers', 'Public Editors'])
        self.assertFalse(self.of.MANAGED_GROUPS.exists())
        self.assertFalse(self.of.CONFIG.exists())

    def test_cutover_refuses_empty_groups_and_never_stops_the_standalone_server(self):
        self.of.PENDING.write_text(__import__('json').dumps(self.proposal))
        healthy = {'joined': True, 'image_present': True}
        with self.mock.patch.object(self.of, 'status', return_value=healthy), \
                self.mock.patch.object(self.of, 'standalone_state', return_value=(True, 'unless-stopped')), \
                self.mock.patch.object(self.of, 'group_members', return_value=[]), \
                self.mock.patch.object(self.of, 'docker') as docker:
            report = self.of.migrate_cutover(confirm=False, allow_empty=False)
            self.assertEqual(len(report['problems']), 2)
            with self.assertRaisesRegex(ValueError, 'nobody'):
                self.of.migrate_cutover(confirm=True, allow_empty=False)
        docker.assert_not_called()
        self.assertFalse(self.of.CUTOVER.exists())
        self.assertTrue(self.of.PENDING.exists())

    def test_cutover_requires_prepare(self):
        with self.assertRaisesRegex(ValueError, 'migrate-prepare'):
            self.of.migrate_cutover(confirm=True, allow_empty=False)

    def test_acl_snapshot_restores_modes(self):
        import os
        office = self.of.DATA / 'standalone-smb' / 'office'
        (office / 'Projects').mkdir()
        (office / 'Projects' / 'plan.txt').write_text('x')
        os.symlink('/etc', office / 'link')
        os.chmod(office / 'Projects' / 'plan.txt', 0o640)
        os.chmod(office / 'Projects', 0o750)
        entries = self.of.acl_snapshot([str(office)])
        self.assertNotIn(str(office / 'link'), [e['path'] for e in entries])
        os.chmod(office / 'Projects' / 'plan.txt', 0o666)
        os.chmod(office / 'Projects', 0o777)
        self.of.acl_restore(entries)
        self.assertEqual((office / 'Projects' / 'plan.txt').stat().st_mode & 0o777, 0o640)
        self.assertEqual((office / 'Projects').stat().st_mode & 0o777, 0o750)
