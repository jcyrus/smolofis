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

    def test_guest_read_shares_grant_the_guest_account_on_disk(self):
        guest = render_files(office_config(config(name='Public', read_group=None, guest_read=True,
                                                  path='/var/lib/smolofis/standalone-smb/public')), PLAN)
        self.assertIn('/shares/public\t@guest\tr-x', guest['office-files-acl.tsv'].splitlines())
        private = render_files(office_config(config()), PLAN)
        self.assertNotIn('@guest', private['office-files-acl.tsv'])

    def test_signed_in_people_read_guest_read_shares(self):
        # A signed-in person is not the guest: without this entry, staff who
        # are not Public Editors are refused on Public once they sign in.
        guest = render_files(office_config(config(name='Public', read_group=None, guest_read=True,
                                                  path='/var/lib/smolofis/standalone-smb/public')), PLAN)
        self.assertIn('/shares/public\tDomain Users\tr-x', guest['office-files-acl.tsv'].splitlines())
        private = render_files(office_config(config()), PLAN)
        self.assertNotIn('Domain Users', private['office-files-acl.tsv'])

    def test_connection_tells_the_console_how_people_connect(self):
        import json
        files = render_files(office_config(config()), PLAN)
        self.assertEqual(json.loads(files['connection.json']), {
            'version': 1, 'domain': 'SMOLOFIS', 'address': '192.168.1.17',
            'shares': [{'name': 'Office', 'read_group': 'Office Viewers', 'write_group': 'Office Editors',
                        'guest_read': False}]})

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
            'OFFICE_PERMISSIONS': etc / 'office-permissions',
            'OFFICE_GROUPS': etc / 'office-groups.json',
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

    def replies(self, *outputs):
        replies = iter([self.mock.Mock(returncode=0, stdout=out, stderr='') for out in outputs])
        return self.mock.patch.object(self.of.subprocess, 'run', side_effect=lambda *a, **k: next(replies))

    def current_acls(self):
        office, plan = self.of.load(self.of.CONFIG)
        return render_files(office, plan)['office-files-acl.tsv']

    def test_grant_dry_run_checks_the_member_and_changes_nothing(self):
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        with self.replies('true\n', self.current_acls()) as run:
            report = self.of.grant_signed_in_read(confirm=False)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(report['shares'], ['Public'])
        self.assertFalse(report['confirmed'])

    def test_grant_requires_the_serving_member(self):
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        for confirm in (False, True):
            with self.replies('false\n') as run, self.assertRaisesRegex(ValueError, 'not running'):
                self.of.grant_signed_in_read(confirm=confirm)
            self.assertEqual(run.call_count, 1)

    def test_grant_refuses_a_member_started_with_older_acls(self):
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        older = '# path\tgroup\tpermissions\n/shares/public\t@guest\tr-x\n'
        for confirm in (False, True):
            with self.replies('true\n', older), self.assertRaisesRegex(ValueError, 'restart'):
                self.of.grant_signed_in_read(confirm=confirm)

    def test_grant_needs_a_guest_read_share(self):
        self.proposal['shares'] = [share for share in self.proposal['shares'] if not share['guest_read']]
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        with self.replies() as run, self.assertRaisesRegex(ValueError, 'nothing to grant'):
            self.of.grant_signed_in_read(confirm=True)
        run.assert_not_called()

    def test_grant_runs_inside_the_serving_member(self):
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        with self.replies('true\n', self.current_acls(), '') as run:
            report = self.of.grant_signed_in_read(confirm=True)
        self.assertEqual(report['state'], 'completed')
        self.assertEqual(run.call_args.args[0],
                         ['docker', 'exec', 'smolofis-office-files', '/usr/local/sbin/office-files-entrypoint',
                          'grant-signed-in-read'])

    def test_grant_timeout_says_it_may_still_be_running(self):
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        outputs = iter(['true\n', self.current_acls()])

        def run(args, **kwargs):
            if args[:2] == ['docker', 'exec'] and args[-1] == 'grant-signed-in-read':
                raise self.of.subprocess.TimeoutExpired(args, 1800)
            return self.mock.Mock(returncode=0, stdout=next(outputs), stderr='')
        with self.mock.patch.object(self.of.subprocess, 'run', side_effect=run), \
                self.assertRaisesRegex(ValueError, 'may still be running'):
            self.of.grant_signed_in_read(confirm=True)

    def test_render_leaves_the_folder_readable_under_a_strict_umask(self):
        import os
        self.of.CONFIG.write_text(__import__('json').dumps(self.proposal))
        previous = os.umask(0o077)
        try:
            self.of.render(self.of.CONFIG)
        finally:
            os.umask(previous)
        self.assertEqual(self.of.RENDERED.stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.of.RENDERED / 'connection.json').stat().st_mode & 0o777, 0o644)

    def test_confirm_is_refused_where_it_means_nothing(self):
        with self.mock.patch('sys.stderr'), self.assertRaises(SystemExit):
            self.of.main(['render', '--confirm'])
        with self.mock.patch('sys.stderr'), self.assertRaises(SystemExit):
            self.of.main(['grant-signed-in-read', '--allow-empty-groups'])

    def test_cutover_requires_prepare(self):
        with self.assertRaisesRegex(ValueError, 'migrate-prepare'):
            self.of.migrate_cutover(confirm=True, allow_empty=False)

    GUIDS = {'Office Viewers': 'a' * 32, 'Office Editors': 'b' * 32, 'Public Editors': 'c' * 32}

    def handover(self):
        import json
        self.of.MIGRATION.mkdir(parents=True)
        self.of.OFFICE_PERMISSIONS.touch(mode=0o600)
        record = {'version': 1, 'started': '20261222T000000Z', 'state': 'completed'}
        self.of.write_json(self.of.CUTOVER, record, 0o600)
        office = self.of.office_config(self.proposal)
        with self.mock.patch.object(self.of, 'group_guid', side_effect=self.GUIDS.get), \
                self.mock.patch.object(self.of, 'systemd_control', return_value=False):
            result = self.of.console_to_member(office, record)
        return json, office, result

    def test_cutover_leaves_standalone_mode_and_rollback_restores_it(self):
        json, _, result = self.handover()
        self.assertEqual(result, {'standalone_mode': False, 'office_groups': True})
        self.assertFalse(self.of.OFFICE_PERMISSIONS.exists())
        self.assertEqual(json.loads(self.of.OFFICE_GROUPS.read_text()),
                         {'version': 1, 'reader': 'a' * 32, 'writer': 'b' * 32})
        self.assertEqual(self.of.OFFICE_GROUPS.stat().st_mode & 0o777, 0o644)
        # The record on disk says what to undo, even if the process stops here.
        saved = json.loads(self.of.CUTOVER.read_text())
        self.assertEqual(saved['console'], {'office_permissions': True, 'office_groups_previous': None})
        with self.mock.patch.object(self.of, 'systemd_control', return_value=False):
            self.of.console_to_standalone(saved)
        self.assertTrue(self.of.OFFICE_PERMISSIONS.exists())
        self.assertEqual(self.of.OFFICE_PERMISSIONS.stat().st_size, 0)
        self.assertEqual(self.of.OFFICE_PERMISSIONS.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.of.OFFICE_GROUPS.exists())

    def test_rollback_restores_an_earlier_office_groups_file(self):
        earlier = '{"version":1,"reader":"%s","writer":"%s"}\n' % ('d' * 32, 'e' * 32)
        self.of.OFFICE_GROUPS.write_text(earlier)
        json, _, _ = self.handover()
        with self.mock.patch.object(self.of, 'systemd_control', return_value=False):
            self.of.console_to_standalone(json.loads(self.of.CUTOVER.read_text()))
        self.assertEqual(self.of.OFFICE_GROUPS.read_text(), earlier)

    def test_without_an_office_group_pair_people_gets_no_office_form(self):
        for share in self.proposal['shares']:
            share['read_group'] = None
        _, _, result = self.handover()
        self.assertEqual(result['office_groups'], False)
        self.assertFalse(self.of.OFFICE_GROUPS.exists())
        self.assertFalse(self.of.OFFICE_PERMISSIONS.exists())

    def test_console_restart_keeps_the_https_unit_running(self):
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            return self.mock.Mock(returncode=0)
        with self.mock.patch.object(self.of, 'systemd_control', return_value=True), \
                self.mock.patch.object(self.of.subprocess, 'run', side_effect=run):
            self.of.restart_console()
        self.assertEqual(calls, [
            ['systemctl', 'is-active', '--quiet', self.of.CONSOLE_HTTPS],
            ['systemctl', 'daemon-reload'],
            ['systemctl', 'try-restart', *self.of.CONSOLE_UNITS],
            ['systemctl', 'start', self.of.CONSOLE_HTTPS],
        ])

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
