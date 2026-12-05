"""Tests for the admin terminal quick-command catalogue."""
from django.test import SimpleTestCase

from packages.core.quick_commands import get_admin_quick_command_groups


class AdminQuickCommandTests(SimpleTestCase):
    def _commands(self, primary_domain=''):
        groups = get_admin_quick_command_groups(primary_domain)
        return groups, [item['command'] for group in groups for item in group['commands']]

    def test_groups_and_commands_are_complete(self):
        groups, commands = self._commands('example.com')
        self.assertEqual(
            [group['id'] for group in groups],
            ['system', 'network', 'web', 'database', 'mail', 'ftp', 'security', 'docker'],
        )
        self.assertGreater(len(commands), 80)
        for group in groups:
            self.assertTrue(group['label'])
            self.assertTrue(group['title'])
            self.assertTrue(group['commands'])
            for item in group['commands']:
                self.assertTrue(item['label'])
                self.assertTrue(item['command'])
                self.assertTrue(item['title'])

    def test_primary_domain_is_used_for_domain_commands(self):
        _, commands = self._commands('example.com')
        self.assertTrue(any('https://example.com' in command for command in commands))
        self.assertTrue(any('-connect example.com:443' in command for command in commands))
        self.assertTrue(any('dig MX example.com +short' in command for command in commands))

    def test_invalid_domain_falls_back_to_hostname(self):
        _, commands = self._commands('example.com; rm -rf /')
        self.assertTrue(any('$(hostname -f)' in command for command in commands))
        self.assertFalse(any('rm -rf' in command for command in commands))
