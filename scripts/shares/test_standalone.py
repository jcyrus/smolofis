import unittest

from standalone import rewrite


class OfficeWriteListTests(unittest.TestCase):
    def test_change_preserves_other_accounts_groups_and_sections(self):
        public = '[Public]\r\n    read only = yes\r\n    guest ok = yes\r\n'
        office = '[Office]\r\n    write list = writer, @editors\r\n'
        writers, _ = rewrite(public + office, None)
        self.assertEqual(writers, ['writer', '@editors'])
        _, granted = rewrite(public + office, [*writers, 'subject'])
        self.assertEqual(granted[:len(public)], public)
        self.assertEqual(rewrite(granted, None)[0], ['writer', '@editors', 'subject'])
        _, revoked = rewrite(granted, writers)
        self.assertEqual(rewrite(revoked, None)[0], writers)

    def test_first_grant_stays_inside_office(self):
        other = '[Public]\n    guest ok = yes\n'
        _, result = rewrite('[Office]\n    path = /shares/office\n' + other, ['subject'])
        self.assertTrue(result.endswith(other))
        self.assertEqual(rewrite(result, None)[0], ['subject'])

    def test_read_exception_preserves_office_policy_and_public(self):
        policy = ('    valid users = first second\n    read only = no\n'
                  '    hosts deny = ALL\n    smb encrypt = required\n')
        public = '[Public]\n    read only = yes\n    guest ok = yes\n'
        source = '[Office]\n' + policy + public
        _, revoked = rewrite(source, ['first'], 'read list')
        self.assertEqual(revoked, '[Office]\n    read list = first\n' + policy + public)
        self.assertEqual(rewrite(revoked, None, 'read list')[0], ['first'])
        _, granted = rewrite(revoked, [], 'read list')
        self.assertEqual(granted, '[Office]\n    read list = \n' + policy + public)

    def test_ambiguous_layouts_are_refused(self):
        for body in ('[Office]\n[office]\n', '[Office]\nwrite list = +editors\n',
                     '[Office]\nwrite list = a\nwrite list = b\n', '[Public]\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                rewrite(body, ['subject'])
