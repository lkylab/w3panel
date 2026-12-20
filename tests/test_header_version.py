"""
W3Panel v2 — Dynamic Version & WHM-style Admin Header Tests
"""
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase, Client

from packages.core.models import User, SystemSetting
from packages.core.version import get_panel_version


class DynamicVersionTests(TestCase):
    def test_env_override_takes_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'VERSION').write_text('2.0.0\n', encoding='utf-8')
            (root / '.w3panel_version').write_text('2.1.0\n', encoding='utf-8')
            with patch.dict(os.environ, {'W3PANEL_VERSION': '9.9.9-custom'}):
                self.assertEqual(get_panel_version(root), '9.9.9-custom')

    def test_provisioned_w3panel_version_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'VERSION').write_text('2.0.0\n', encoding='utf-8')
            (root / '.w3panel_version').write_text('2.0.0+abc1234\n', encoding='utf-8')
            with patch.dict(os.environ, {'W3PANEL_VERSION': ''}):
                self.assertEqual(get_panel_version(root), '2.0.0+abc1234')

    def test_commit_file_fallback_with_version_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'VERSION').write_text('2.4.0\n', encoding='utf-8')
            (root / '.w3panel_commit').write_text('deadbeef1234567890\n', encoding='utf-8')
            with patch.dict(os.environ, {'W3PANEL_VERSION': ''}):
                self.assertEqual(get_panel_version(root), '2.4.0+deadbee')

    def test_git_head_ref_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'VERSION').write_text('2.0.0\n', encoding='utf-8')
            git_dir = root / '.git'
            (git_dir / 'refs' / 'heads').mkdir(parents=True)
            (git_dir / 'HEAD').write_text('ref: refs/heads/main\n', encoding='utf-8')
            (git_dir / 'refs' / 'heads' / 'main').write_text('1ec57ed999999999\n', encoding='utf-8')
            with patch.dict(os.environ, {'W3PANEL_VERSION': ''}):
                self.assertEqual(get_panel_version(root), '2.0.0+1ec57ed')

    def test_git_tag_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'VERSION').write_text('2.0.0\n', encoding='utf-8')
            git_dir = root / '.git'
            (git_dir / 'refs' / 'tags').mkdir(parents=True)
            (git_dir / 'refs' / 'tags' / 'v2.2.0').write_text('abcdef1234567890\n', encoding='utf-8')
            with patch.dict(os.environ, {'W3PANEL_VERSION': ''}), \
                 patch('packages.core.version.subprocess.run') as mock_run:
                mock_run.return_value.returncode = 0
                mock_run.return_value.stdout = 'v2.2.0\n'
                self.assertEqual(get_panel_version(root), '2.2.0')


class AdminHeaderTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user('admin_hdr', 'admin_hdr@local.test', 'Pass123!', role='admin')
        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('server_hostname', 'whm-node.example.com')
        SystemSetting.set('server_ip', '203.0.113.42')
        self.client.post('/login/', {'username': 'admin_hdr', 'password': 'Pass123!'}, SERVER_PORT='2087')

    def _extract_tag(self, html: str, tag: str) -> str:
        match = re.search(rf'<{tag}\b[^>]*>.*?</{tag}>', html, flags=re.DOTALL)
        self.assertIsNotNone(match, f'<{tag}> element not found in HTML')
        return match.group(0)

    def test_header_shows_logo_server_details_and_dynamic_version(self):
        expected_ver = get_panel_version()
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}):
            for path in ('/dashboard/', '/users/'):
                resp = self.client.get(path, SERVER_PORT='2087')
                self.assertEqual(resp.status_code, 200)
                html = resp.content.decode('utf-8')
                aside_html = self._extract_tag(html, 'aside')
                header_html = self._extract_tag(html, 'header')

                # Logo is part of header, not duplicated in sidebar
                self.assertIn('W3Host Manager', header_html)
                self.assertNotIn('W3Host Manager', aside_html)

                self.assertIn('whm-node.example.com', header_html)
                self.assertIn('203.0.113.42', header_html)
                self.assertIn(f'v{expected_ver}', header_html)

        with patch.dict(os.environ, {'W3PANEL_VERSION': '2.5.1+cafe123'}), \
             patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
            self.assertEqual(resp.status_code, 200)
            header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
            self.assertIn('v2.5.1+cafe123', header_html)

    def test_fresh_panel_before_wizard_shows_logo_and_hides_webserver_until_setup_complete(self):
        SystemSetting.set('initial_setup_completed', 'false')
        db_tools_stub = {
            'mariadb_installed': False,
            'postgresql_installed': False,
            'phpmyadmin_installed': False,
            'phpmyadmin_available': False,
            'pgadmin4_installed': False,
            'pgadmin4_available': False,
            'pgadmin4_running': False,
        }
        with patch('services.database.get_db_admin_tools_status', return_value=db_tools_stub), \
             patch('services.webserver.is_webserver_installed', return_value=False):
            resp = self.client.get('/wizards/', SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        header_html = self._extract_tag(html, 'header')
        self.assertIn('W3Host Manager', header_html)
        self.assertNotIn('<aside', html)
        self.assertNotIn('title="Web Server Engine:', header_html)
        self.assertNotIn('>Nginx<', header_html)

        SystemSetting.set('initial_setup_completed', 'true')
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.webserver.get_active_webserver', return_value='openlitespeed'):
            resp_after = self.client.get('/dashboard/', SERVER_PORT='2087')
        self.assertEqual(resp_after.status_code, 200)
        header_after = self._extract_tag(resp_after.content.decode('utf-8'), 'header')
        self.assertIn('W3Host Manager', header_after)
        self.assertIn('title="Web Server Engine: OpenLiteSpeed"', header_after)
        self.assertIn('OpenLiteSpeed', header_after)

    def test_header_shows_compact_system_info_icons(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.webserver.get_active_webserver', return_value='apache'):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
        self.assertIn('title="Server Hostname:', header_html)
        self.assertIn('title="Operating System:', header_html)
        self.assertIn('title="Web Server Engine:', header_html)
        self.assertIn('Apache HTTP', header_html)
        self.assertNotIn('Gunicorn', header_html)
        self.assertNotIn('Ports 80', header_html)
        # Kernel chip only renders on xl+ screens
        kernel_match = re.search(r'<span[^>]*title="Kernel Version:[^"]*"[^>]*>', header_html)
        self.assertIsNotNone(kernel_match)
        self.assertIn('hidden xl:inline-flex', kernel_match.group(0))
        # Live CPU usage metric is present and wired to the polling endpoint
        self.assertIn('id="m-cpu-val"', header_html)
        self.assertIn("d.cpu + '%'", resp.content.decode('utf-8'))

    def test_version_comes_first_and_sidebar_has_no_static_version(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        html = resp.content.decode('utf-8')
        header_html = self._extract_tag(html, 'header')
        self.assertLess(header_html.index('W3Host Manager'), header_html.index('title="W3Panel Version"'))
        self.assertLess(header_html.index('title="W3Panel Version"'), header_html.index('title="Server Hostname:'))
        aside_html = self._extract_tag(html, 'aside')
        self.assertNotIn('v2.0', aside_html)
        self.assertNotIn('W3Host Manager', aside_html)

    def test_header_server_details_share_row_with_logout(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.database.is_mariadb_installed', return_value=True), \
             patch('services.database.is_postgresql_installed', return_value=False):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
        left, controls = header_html.split('<!-- Host Server Metrics & Controls -->', 1)
        self.assertIn('title="Server Hostname:', left)
        self.assertIn('title="Sign Out"', controls)
        self.assertNotIn('flex flex-wrap items-center gap-x-5', header_html)

    def test_header_shows_values_without_label_text(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.webserver.get_active_webserver', return_value='nginx'), \
             patch('services.database.is_mariadb_installed', return_value=True), \
             patch('services.database.is_postgresql_installed', return_value=True):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
        for label, value in (
            ('Server Hostname', 'whm-node.example.com'),
            ('Web Server Engine', 'Nginx'),
        ):
            self.assertNotRegex(header_html, rf'<span[^>]*>{label}</span>')
            self.assertIn(value, header_html)
        self.assertIn('MariaDB', header_html)
        self.assertIn('PostgreSQL', header_html)

    def test_header_system_icons_are_visible_without_xl_breakpoint(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.database.is_mariadb_installed', return_value=True), \
             patch('services.database.is_postgresql_installed', return_value=False):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
        # Primary engine chip stays visible from the lg header row (no hidden class)
        match = re.search(r'<span[^>]*title="Web Server Engine:[^"]*"[^>]*>', header_html)
        self.assertIsNotNone(match, 'No icon chip found for Web Server Engine')
        self.assertNotIn('hidden', match.group(0), 'Web Server Engine icon is hidden below xl')
        # Decorative DB badges are intentionally collapsed below xl to keep the row compact
        match = re.search(r'<span[^>]*title="Installed Database:[^"]*"[^>]*>', header_html)
        self.assertIsNotNone(match, 'No icon chip found for Installed Database')
        self.assertIn('hidden xl:inline-flex', match.group(0), 'DB badge should only render on xl+')

    def test_header_shows_only_installed_database_icons(self):
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.database.is_mariadb_installed', return_value=False), \
             patch('services.database.is_postgresql_installed', return_value=True):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        header_html = self._extract_tag(resp.content.decode('utf-8'), 'header')
        self.assertNotIn('Installed Database: MariaDB', header_html)
        self.assertIn('Installed Database: PostgreSQL', header_html)
