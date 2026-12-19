"""
W3Panel v2 — W3Packager & Provisioning Engine Test Suite
Tests sequential W3Packager provisioning steps, diff calculations,
domain lock safety checks, and SSE live log streaming during provisioning.
"""
import json
from unittest.mock import patch
from django.test import TestCase, Client
from packages.core.models import User, Website, Package, SystemSetting


class W3PackagerTests(TestCase):
    def setUp(self):
        self.client = Client()
        SystemSetting.set('initial_setup_completed', 'true')
        self.admin = User.objects.create_user('packager_admin', 'admin@packager.local', 'AdminPass123!', role='admin')
        # Configure admin session
        session = self.client.session
        session['user_id'] = self.admin.id
        session['username'] = self.admin.username
        session['role'] = 'admin'
        session.save()

    def test_w3packager_view_renders_correctly(self):
        """Verify W3Packager loads with terminal diff and provisioning containers."""
        response = self.client.get('/software/w3packager/')
        self.assertEqual(response.status_code, 200)
        content = response.content.decode('utf-8')
        self.assertIn('Package Selection Manifest', content)
        self.assertIn('W3Packager Provisioning Console (APT Transaction Stream)', content)
        self.assertIn('startProvisioning()', content)
        self.assertIn('toInstallList', content)
        self.assertIn('toUninstallList', content)

    @patch('apps.admin.views._run_privileged', return_value=None)
    @patch('apps.admin.views.get_installed_php_versions', return_value=['8.3'])
    @patch('apps.admin.views.get_installed_dpkg_packages', return_value=['nginx', 'php8.3-fpm', 'php8.3-curl'])
    @patch('apps.admin.views.get_available_apt_packages', return_value=['libnginx-mod-http-brotli-filter'])
    @patch('apps.admin.views.subprocess.run')
    def test_provision_stream_endpoint(self, mock_sub, mock_avail, mock_pkgs, mock_vers, mock_priv):
        """Verify streaming provisioning endpoint streams SSE events and completes."""
        payload = {
            'selected_runtimes': ['8.3', '8.4'],
            'selected_extensions': ['php8.3-curl', 'php8.4-curl'],
            'selected_web': ['nginx', 'brotli'],
            'selected_cli': ['composer'],
            'save_profile_name': 'Automated CI Profile',
        }

        response = self.client.post(
            '/software/w3packager/provision/',
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_ACCEPT='text/event-stream'
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/event-stream')
        self.assertEqual(response['X-Accel-Buffering'], 'no')

        # Consume stream
        stream_chunks = [chunk.decode('utf-8') for chunk in response.streaming_content]
        full_stream = "".join(stream_chunks)

        self.assertIn('Initializing W3Packager Provisioning Engine', full_stream)
        self.assertIn('PROVISION_COMPLETE', full_stream)
        self.assertIn('Stack Provisioning Completed Successfully!', full_stream)

        # Verify profile was saved
        saved_raw = SystemSetting.get('w3packager_saved_profiles', '[]')
        saved_profiles = json.loads(saved_raw)
        self.assertTrue(any(p.get('name') == 'Automated CI Profile' for p in saved_profiles))

    @patch('apps.admin.views.get_installed_php_versions', return_value=['8.1', '8.3'])
    @patch('apps.admin.views.get_installed_dpkg_packages', return_value=['nginx', 'php8.1-fpm', 'php8.3-fpm'])
    def test_domain_lock_prevents_removal_in_stream(self, mock_pkgs, mock_vers):
        """Ensure active website on PHP 8.1 halts removal with fatal error in SSE stream."""
        Website.objects.create(domain='locked-site.test', owner=self.admin, php_version='8.1')

        # Payload tries to keep only 8.3, removing 8.1
        payload = {
            'selected_runtimes': ['8.3'],
            'selected_extensions': [],
            'selected_web': ['nginx'],
            'selected_cli': [],
        }

        response = self.client.post(
            '/software/w3packager/provision/',
            data=json.dumps(payload),
            content_type='application/json'
        )

        self.assertEqual(response.status_code, 200)
        stream_content = "".join([c.decode('utf-8') for c in response.streaming_content])
        self.assertIn('FATAL', stream_content)
        self.assertIn('Cannot remove PHP 8.1: Currently used by 1 domain(s)', stream_content)
        self.assertNotIn('PROVISION_COMPLETE', stream_content)

    def test_services_page_only_shows_installed_services_without_install_or_uninstall(self):
        """Ensure /services/ shows only installed services with status and moves install/uninstall to W3Packager."""
        from unittest.mock import MagicMock

        with patch('apps.admin.views._find_bin', side_effect=lambda *cmds: '/usr/sbin/nginx' if 'nginx' in cmds else None), \
             patch('services.database.manager.is_mariadb_installed', return_value=False), \
             patch('services.database.manager.is_postgresql_installed', return_value=False), \
             patch('services.mail.is_snappymail_installed', return_value=False), \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='active\n', stderr='')):
            resp = self.client.get('/services/')
            self.assertEqual(resp.status_code, 200)
            html = resp.content.decode('utf-8')
            self.assertIn('Nginx Web Server', html)
            self.assertIn('Running (Active)', html)
            # Uninstalled services must not be listed
            self.assertNotIn('MariaDB Database Server', html)
            self.assertNotIn('PostgreSQL Database Server', html)
            self.assertNotIn('Postfix Mail Server', html)
            self.assertNotIn('SnappyMail Webmail', html)
            # Install / Uninstall controls must not exist on /services/
            self.assertNotIn('Not Installed', html)
            self.assertNotIn('install_service', html)
            self.assertNotIn('uninstall_service', html)
            self.assertNotIn('startServiceInstall', html)

        # /services/install-stream/ endpoint removed
        self.assertEqual(self.client.post('/services/install-stream/', {'service': 'nginx'}).status_code, 404)

    def test_w3packager_includes_server_services_install_and_uninstall(self):
        """Verify W3Packager renders server services and supports installing/uninstalling them."""
        from unittest.mock import MagicMock

        resp = self.client.get('/software/w3packager/')
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        self.assertIn('5. Server Services', html)
        for svc_label in ('MariaDB Database Server', 'PostgreSQL Database Server', 'phpMyAdmin', 'pgAdmin 4', 'Postfix Mail Server', 'Dovecot IMAP Server', 'SnappyMail Webmail', 'UFW Host Firewall'):
            self.assertIn(svc_label, html)

        # Dependency guard: phpMyAdmin requires MariaDB
        with patch('services.database.manager.is_mariadb_installed', return_value=False), \
             patch('services.database.manager.is_postgresql_installed', return_value=False), \
             patch('apps.admin.views.get_installed_php_versions', return_value=['8.3']), \
             patch('apps.admin.views.get_installed_dpkg_packages', return_value=set()):
            dep_resp = self.client.post(
                '/software/w3packager/provision/',
                data=json.dumps({'selected_services': ['phpmyadmin']}),
                content_type='application/json',
            )
            dep_stream = "".join([c.decode('utf-8') for c in dep_resp.streaming_content])
            self.assertIn('MariaDB Database Server must be installed/selected before phpMyAdmin', dep_stream)
            self.assertNotIn('PROVISION_COMPLETE', dep_stream)

        # Uninstall service (snappymail) via W3Packager provision stream
        with patch('services.mail.is_snappymail_installed', return_value=True), \
             patch('services.mail.uninstall_snappymail', return_value={'success': True}) as mock_uninst, \
             patch('apps.admin.views._run_privileged', return_value=None), \
             patch('apps.admin.views.get_installed_php_versions', return_value=['8.3']), \
             patch('apps.admin.views.get_installed_dpkg_packages', return_value={'nginx', 'php8.3-fpm'}), \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')):
            rm_resp = self.client.post(
                '/software/w3packager/provision/',
                data=json.dumps({'selected_services': []}),
                content_type='application/json',
            )
            rm_stream = "".join([c.decode('utf-8') for c in rm_resp.streaming_content])
            self.assertIn('PROVISION_COMPLETE', rm_stream)
            mock_uninst.assert_called_once()

    def test_w3packager_phpmyadmin_install_via_stream_and_post(self):
        """Verify both SSE and POST W3Packager provision paths invoke install_phpmyadmin() without APT phpmyadmin."""
        from unittest.mock import MagicMock

        with patch('services.database.manager.is_mariadb_installed', return_value=True), \
             patch('services.database.manager.is_phpmyadmin_installed', return_value=False), \
             patch('services.database.install_phpmyadmin', return_value={'success': True, 'path': '/var/lib/w3panel/phpmyadmin'}) as mock_inst, \
             patch('services.database.configure_db_admin_webserver', return_value={'success': True}), \
             patch('apps.admin.views._run_privileged', return_value=None), \
             patch('apps.admin.views.get_installed_php_versions', return_value=['8.3']), \
             patch('apps.admin.views.get_installed_dpkg_packages', return_value={'nginx', 'php8.3-fpm', 'mariadb-server', 'php-mysql', 'php-mbstring', 'php-xml'}), \
             patch('apps.admin.views._stream_cmd', return_value=iter(['>> ok'])) as mock_stream, \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')):
            resp = self.client.post(
                '/software/w3packager/provision/',
                data=json.dumps({'selected_services': ['mariadb', 'phpmyadmin']}),
                content_type='application/json',
            )
            self.assertEqual(resp.status_code, 200)
            stream_out = "".join(c.decode('utf-8') for c in resp.streaming_content)
            self.assertIn('PROVISION_COMPLETE', stream_out)
            mock_inst.assert_called_once()
            for call_obj in mock_stream.call_args_list:
                self.assertNotIn('phpmyadmin', call_obj.args[0])

        with patch('services.database.manager.is_mariadb_installed', return_value=True), \
             patch('services.database.manager.is_phpmyadmin_installed', return_value=False), \
             patch('services.database.install_phpmyadmin', return_value={'success': True, 'path': '/var/lib/w3panel/phpmyadmin'}) as mock_inst, \
             patch('services.database.configure_db_admin_webserver', return_value={'success': True}), \
             patch('apps.admin.views._run_privileged', return_value=None), \
             patch('apps.admin.views.get_installed_php_versions', return_value=['8.3']), \
             patch('apps.admin.views.get_installed_dpkg_packages', return_value={'nginx', 'php8.3-fpm', 'mariadb-server', 'php-mysql', 'php-mbstring', 'php-xml'}), \
             patch('apps.admin.views._run_apt_transaction', return_value=(True, 'ok')) as mock_apt, \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')):
            post_resp = self.client.post(
                '/software/w3packager/',
                {'action': 'provision', 'selected_services': ['mariadb', 'phpmyadmin']},
            )
            self.assertEqual(post_resp.status_code, 302)
            mock_inst.assert_called_once()
            for call_obj in mock_apt.call_args_list:
                self.assertNotIn('phpmyadmin', call_obj.args[0])

    def test_openlitespeed_is_recommended_engine(self):
        """OpenLiteSpeed carries the Recommended flag (full feature parity:
        LSCache, ModSecurity v3, HTTP/3, Brotli, per-tenant PHP isolation)."""
        from apps.admin.views import get_w3packager_catalog
        catalog = get_w3packager_catalog()
        engines = {e['key']: e for e in catalog['webserver_engines']}
        self.assertTrue(engines['openlitespeed'].get('recommended'))
        self.assertFalse(engines['nginx'].get('recommended', False))
        self.assertFalse(engines['apache'].get('recommended', False))
        self.assertIn('LSCache', engines['openlitespeed']['description'])

        resp = self.client.get('/software/w3packager/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Recommended')
