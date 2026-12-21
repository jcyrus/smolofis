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
