"""
Tests for self-hosted frontend assets, color schemes, command palette,
admin custom CSS sanitization, and tabbed per-site workspace.
"""
from pathlib import Path
from unittest.mock import patch

import re

from django.conf import settings
from django.test import TestCase, Client

from packages.core.context_processors import sanitize_custom_css
from packages.core.models import User, Website, SystemSetting


class SelfHostedAssetsTests(TestCase):
    def test_no_external_cdns_in_templates(self):
        tpl_root = Path(settings.BASE_DIR) / 'templates'
        forbidden = (
            'cdn.tailwindcss.com',
            'cdn.jsdelivr.net',
            'unpkg.com',
            'fonts.googleapis.com',
        )
        for path in tpl_root.rglob('*.html'):
            content = path.read_text(encoding='utf-8')
            for needle in forbidden:
                self.assertNotIn(
                    needle,
                    content,
                    f'External CDN reference {needle} found in {path.relative_to(tpl_root)}',
                )

    def test_vendored_static_assets_exist(self):
        static_root = Path(settings.BASE_DIR) / 'static'
        required = (
            static_root / 'css' / 'tailwind.css',
            static_root / 'css' / 'theme.css',
            static_root / 'js' / 'w3ui.js',
            static_root / 'vendor' / 'alpine' / 'alpine.min.js',
            static_root / 'vendor' / 'tabler-icons' / 'tabler-icons.min.css',
            static_root / 'vendor' / 'fonts' / 'fonts.css',
            static_root / 'vendor' / 'fonts' / 'inter-latin-wght-normal.woff2',
        )
        for path in required:
            self.assertTrue(path.exists() and path.stat().st_size > 0, f'Missing asset: {path}')


class UIFeaturesTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user('ui_admin', 'ui_admin@local.test', 'Pass123!', role='admin')
        self.user = User.objects.create_user('ui_user', 'ui_user@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('server_hostname', 'ui-node.example.com')
        SystemSetting.set('server_ip', '198.51.100.10')
        self.site = Website.objects.create(
            owner=self.user,
            domain='workspace.example.com',
            doc_root='/home/ui_user/public_html',
            php_version='8.3',
            framework='php',
        )

    def _login_admin(self):
        self.client.post('/login/', {'username': 'ui_admin', 'password': 'Pass123!'}, SERVER_PORT='2087')

    def _login_user(self):
        self.client.post('/login/', {'username': 'ui_user', 'password': 'Pass123!'}, SERVER_PORT='2083')

    def test_admin_shell_has_cmdk_scheme_picker_and_responsive_margin(self):
        self._login_admin()
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}):
            resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('id="w3-cmdk-trigger"', html)
        self.assertIn('id="w3-cmdk-overlay"', html)
        self.assertIn('id="w3-scheme-panel"', html)
        self.assertIn("var defaultScheme = 'slate';", html)
        self.assertIn('data-w3-scheme-choice="classic"', html)
        self.assertIn('data-w3-copy="198.51.100.10"', html)
        # Header exposes exactly one theme toggle (search + palette keep their own icons/titles)
        self.assertIn('w3-theme-toggle', html)
        header_html = re.search(r'<header\b[^>]*>.*?</header>', html, re.DOTALL).group(0)
        self.assertEqual(header_html.count('w3-theme-toggle'), 1)
        self.assertIn('title="Quick search (Ctrl+K)"', header_html)
        self.assertIn('title="Color scheme"', header_html)
        # Client Portal link removed from the admin header
        self.assertNotIn('W3Client Portal', header_html)
        self.assertIn('w3-accent-label', html)
        self.assertIn('lg:ml-64', html)
        self.assertIn('/static/css/tailwind.css', html)
        self.assertIn('/static/js/w3ui.js', html)

    def test_user_shell_and_tabbed_site_workspace(self):
        self._login_user()
        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.process_manager.get_app_status', return_value={'is_running': False, 'pid': None}), \
             patch('services.releases.list_releases', return_value=[]):
            resp = self.client.get(f'/websites/{self.site.id}/manage/', SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('lg:ml-60', html)
        self.assertIn('id="w3-cmdk-trigger"', html)
        self.assertIn('Site Configuration', html)
        self.assertIn('VHost Editor', html)
        self.assertIn('Web Logs', html)
        self.assertIn("activeTab === 'overview'", html)

        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.webserver.get_vhost_content', return_value='server {}'), \
             patch('services.webserver.get_vhost_path', return_value='/tmp/workspace.conf'):
            vhost_resp = self.client.get(f'/websites/{self.site.id}/vhost/', SERVER_PORT='2083')
        self.assertEqual(vhost_resp.status_code, 200)
        self.assertIn('Overview', vhost_resp.content.decode('utf-8'))

        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}), \
             patch('services.webserver.get_website_logs', return_value='log line'):
            logs_resp = self.client.get(f'/websites/{self.site.id}/logs/', SERVER_PORT='2083')
        self.assertEqual(logs_resp.status_code, 200)
        self.assertIn('Overview', logs_resp.content.decode('utf-8'))

    def test_custom_css_sanitization_and_admin_settings(self):
        self.assertEqual(
            sanitize_custom_css('body{color:red}</style><script>alert(1)</script>'),
            'body{color:red}script>alert(1)/script>',
        )
        self._login_admin()

        # Reject '<' payload in POST
        bad_resp = self.client.post('/settings/', {
            'panel_name': 'W3Panel',
            'server_hostname': 'ui-node.example.com',
            'default_php': '8.3',
            'api_rate_limit': '50',
            'custom_css': 'body{}</style><script>alert(1)</script>',
        }, SERVER_PORT='2087')
        self.assertEqual(bad_resp.status_code, 302)
        self.assertEqual(SystemSetting.get('custom_css', ''), '')

        # Accept valid CSS and render style block
        ok_resp = self.client.post('/settings/', {
            'panel_name': 'W3Panel',
            'server_hostname': 'ui-node.example.com',
            'default_php': '8.3',
            'api_rate_limit': '50',
            'custom_css': ':root { --w3-custom-flag: 1; }',
        }, SERVER_PORT='2087')
        self.assertEqual(ok_resp.status_code, 302)
        self.assertEqual(SystemSetting.get('custom_css', ''), ':root { --w3-custom-flag: 1; }')

        with patch('services.database.get_db_admin_tools_status', return_value={'phpmyadmin_available': False, 'pgadmin4_available': False}):
            dash = self.client.get('/dashboard/', SERVER_PORT='2087')
        self.assertIn('<style id="w3panel-custom-css">:root { --w3-custom-flag: 1; }</style>', dash.content.decode('utf-8'))
