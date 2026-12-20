"""
W3Panel v2 — Multi-Webserver (Nginx / Apache / OpenLiteSpeed) Test Suite
Verifies isolated vhost generation, syntax-checked custom editing & rollback,
engine switching, DB tools/webmail routing, Initial Setup Wizard, W3Packager,
Service Manager, and tenant vhost validation without touching host services.
"""
import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
from django.http import QueryDict
from django.test import TestCase, Client

from packages.core.models import User, Website, SystemSetting


class IsolatedWebserverEnvMixin:
    """Set isolated W3PANEL_* directories inside a TemporaryDirectory for each test."""

    def _setup_isolated_dirs(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp_dir.cleanup)
        root = Path(self.tmp_dir.name)
        self.env_dirs = {
            'W3PANEL_USERS_DIR': str(root / 'users'),
            'W3PANEL_VHOST_DIR': str(root / 'vhosts'),
            'W3PANEL_NGINX_SITES_DIR': str(root / 'nginx' / 'sites-available'),
            'W3PANEL_NGINX_ENABLED_DIR': str(root / 'nginx' / 'sites-enabled'),
            'W3PANEL_APACHE_SITES_DIR': str(root / 'apache2' / 'sites-available'),
            'W3PANEL_APACHE_ENABLED_DIR': str(root / 'apache2' / 'sites-enabled'),
            'W3PANEL_APACHE_CONF_DIR': str(root / 'apache2' / 'conf-enabled'),
            'W3PANEL_OLS_CONF_DIR': str(root / 'lsws' / 'conf'),
            'W3PANEL_OLS_VHOSTS_DIR': str(root / 'lsws' / 'conf' / 'vhosts'),
            'W3PANEL_OLS_MODULES_DIR': str(root / 'lsws' / 'modules'),
            'W3PANEL_PHP_POOL_DIR': str(root / 'php'),
            'W3PANEL_SSL_DIR': str(root / 'ssl'),
            'W3PANEL_LOG_DIR': str(root / 'log'),
        }
        for d in self.env_dirs.values():
            Path(d).mkdir(parents=True, exist_ok=True)
        # Seed baseline OpenLiteSpeed httpd_config.conf
        (Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf').write_text(
            "serverName                w3panel-test\n"
        )
        self.env_patcher = patch.dict(os.environ, self.env_dirs)
        self.env_patcher.start()
        self.addCleanup(self.env_patcher.stop)
        os.environ.pop('W3PANEL_WEBSERVER_CHOICE', None)


class WebserverDriverTests(IsolatedWebserverEnvMixin, TestCase):
    def setUp(self):
        self._setup_isolated_dirs()
        self.tenant = User.objects.create_user('alice', 'alice@example.test', 'AlicePass123!')
        doc_root = Path(self.env_dirs['W3PANEL_USERS_DIR']) / 'alice' / 'example.test' / 'public_html'
        doc_root.mkdir(parents=True, exist_ok=True)
        self.php_site = Website.objects.create(
            owner=self.tenant,
            domain='example.test',
            doc_root=str(doc_root),
            framework='wordpress',
            php_version='8.3',
            proxy_real_ip=True,
        )
        node_root = Path(self.env_dirs['W3PANEL_USERS_DIR']) / 'alice' / 'nodeapp.test' / 'public_html'
        node_root.mkdir(parents=True, exist_ok=True)
        self.node_site = Website.objects.create(
            owner=self.tenant,
            domain='nodeapp.test',
            doc_root=str(node_root),
            framework='nodejs',
            port=4100,
        )

    @patch('services.webserver.manager.reload_webserver', return_value=True)
    @patch('services.webserver.manager._has_sudo', return_value=False)
    def test_create_and_remove_vhost_across_all_three_engines(self, mock_sudo, mock_reload):
        from services.webserver import create_vhost, remove_vhost, get_vhost_path

        # 1. Nginx
        SystemSetting.set('webserver_choice', 'nginx')
        res_ng = create_vhost(self.php_site)
        self.assertTrue(res_ng['success'])
        ng_file = get_vhost_path('example.test', 'nginx')
        self.assertTrue(ng_file.exists())
        ng_text = ng_file.read_text()
        self.assertIn('server_name example.test www.example.test;', ng_text)
        self.assertIn('php8.3-fpm-alice.sock', ng_text)
        self.assertIn('set_real_ip_from', ng_text)

        # 2. Apache HTTP
        SystemSetting.set('webserver_choice', 'apache')
        res_ap = create_vhost(self.php_site)
        self.assertTrue(res_ap['success'])
        ap_file = get_vhost_path('example.test', 'apache')
        self.assertTrue(ap_file.exists())
        ap_text = ap_file.read_text()
        self.assertIn('<VirtualHost *:80>', ap_text)
        self.assertIn('ServerName example.test', ap_text)
        self.assertIn('php8.3-fpm-alice.sock|fcgi://localhost', ap_text)
        self.assertIn('RemoteIPHeader X-Forwarded-For', ap_text)

        res_ap_node = create_vhost(self.node_site)
        self.assertTrue(res_ap_node['success'])
        self.assertIn('ProxyPass / http://127.0.0.1:4100/', get_vhost_path('nodeapp.test', 'apache').read_text())

        # 3. OpenLiteSpeed (native LSPHP / LSAPI)
        SystemSetting.set('webserver_choice', 'openlitespeed')
        res_ols = create_vhost(self.php_site)
        self.assertTrue(res_ols['success'])
        ols_vh = get_vhost_path('example.test', 'openlitespeed')
        self.assertTrue(ols_vh.exists())
        ols_text = ols_vh.read_text()
        self.assertIn('type                    lsapi', ols_text)
        self.assertIn('/usr/local/lsws/lsphp83/bin/lsphp', ols_text)
        self.assertIn('address                 uds://tmp/lshttpd/w3p_lsphp_example.test.sock', ols_text)
        self.assertIn('extUser                 alice', ols_text)
        self.assertIn('extGroup                alice', ols_text)
        self.assertIn('add                     lsapi:w3p_lsphp_example.test php', ols_text)
        expected_stderr_log = Path(self.env_dirs['W3PANEL_LOG_DIR']) / 'example.test_stderr.log'
        self.assertIn(f'env                     LSAPI_STDERR_LOG={expected_stderr_log}', ols_text)
        self.assertIn('php_admin_value log_errors on', ols_text)
        # LSAPI stderr log is pre-created so extUser lsphp can write it
        self.assertTrue(expected_stderr_log.exists())
        httpd_conf = (Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf').read_text()
        self.assertIn('virtualHost example.test', httpd_conf)
        self.assertIn('map                     example.test example.test, www.example.test', httpd_conf)

        res_ols_node = create_vhost(self.node_site)
        self.assertTrue(res_ols_node['success'])
        self.assertIn('http://127.0.0.1:4100', get_vhost_path('nodeapp.test', 'openlitespeed').read_text())

        # Removal clears files cleanly
        remove_vhost('example.test')
        self.assertFalse(ng_file.exists())
        self.assertFalse(ap_file.exists())
        self.assertFalse(ols_vh.exists())

    @patch('services.webserver.manager.reload_webserver', return_value=True)
    @patch('services.webserver.manager._test_webserver_config')
    @patch('services.webserver.manager._has_sudo', return_value=False)
    def test_save_custom_vhost_syntax_rollback(self, mock_sudo, mock_test, mock_reload):
        from services.webserver import create_vhost, save_custom_vhost, get_vhost_content

        SystemSetting.set('webserver_choice', 'apache')
        create_vhost(self.php_site)
        original = get_vhost_content(self.php_site, 'apache')
        self.assertIn('ServerName example.test', original)

        # Simulate syntax check failure -> must roll back
        mock_test.return_value = (False, 'AH00526: Syntax error on line 3')
        bad_res = save_custom_vhost(self.php_site, '<VirtualHost *:80>\nBrokenDirective\n')
        self.assertFalse(bad_res['success'])
        self.assertIn('Syntax error', bad_res['error'])
        self.assertEqual(get_vhost_content(self.php_site, 'apache'), original)

        # Simulate valid save
        mock_test.return_value = (True, '')
        updated = original + '\n# Custom rule\n'
        good_res = save_custom_vhost(self.php_site, updated)
        self.assertTrue(good_res['success'])
        self.assertIn('# Custom rule', get_vhost_content(self.php_site, 'apache'))

    @patch('services.webserver.manager.reload_webserver', return_value=True)
    @patch('services.webserver.manager.subprocess.run')
    @patch('services.webserver.manager._has_sudo', return_value=True)
    @patch('services.webserver.manager.os.geteuid', return_value=1000)
    def test_switch_webserver_migrates_vhosts_and_services(self, mock_uid, mock_sudo, mock_sub, mock_reload):
        from services.webserver import switch_webserver, get_active_webserver, get_vhost_path

        SystemSetting.set('webserver_choice', 'nginx')
        mock_sub.return_value = MagicMock(returncode=0, stdout='', stderr='')

        res = switch_webserver('openlitespeed')
        self.assertTrue(res['success'])
        self.assertEqual(get_active_webserver(), 'openlitespeed')
        self.assertTrue(get_vhost_path('example.test', 'openlitespeed').exists())
        self.assertTrue(get_vhost_path('nodeapp.test', 'openlitespeed').exists())

        calls = [' '.join(c.args[0]) for c in mock_sub.call_args_list]
        self.assertTrue(any('systemctl disable --now nginx' in c for c in calls))
        self.assertTrue(any('systemctl disable --now apache2' in c for c in calls))
        self.assertTrue(any('systemctl enable --now lshttpd' in c or 'systemctl enable --now lsws' in c for c in calls))

    def test_ols_privileged_read_when_httpd_conf_raises_permission_error(self):
        from services.webserver.manager import _upsert_ols_managed_block, _sync_openlitespeed_httpd_config

        httpd_path = Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf'
        httpd_path.write_text('serverName restricted-host\n')
        orig_read_text = Path.read_text

        def guarded_read(p, *args, **kwargs):
            if p.name in ('httpd_config.conf', 'w3panel_vhosts.json'):
                raise PermissionError(13, 'Permission denied', str(p))
            return orig_read_text(p, *args, **kwargs)

        written = {}

        def fake_write(target, content):
            written[target.name] = content
            return True

        with patch.object(Path, 'read_text', guarded_read), \
             patch('services.webserver.manager._has_sudo', return_value=True), \
             patch('services.webserver.manager.os.geteuid', return_value=1000), \
             patch('services.webserver.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='serverName via-sudo\n', stderr='')), \
             patch('services.webserver.manager._write_privileged_file', side_effect=fake_write):
            ok = _upsert_ols_managed_block('W3PANEL MANAGED', 'virtualHost demo {}')
            self.assertTrue(ok)
            self.assertIn('serverName via-sudo', written['httpd_config.conf'])
            self.assertIn('virtualHost demo {}', written['httpd_config.conf'])
            _sync_openlitespeed_httpd_config(domain='demo.test', doc_root='/tmp/demo/public_html')
            self.assertIn('demo.test', written['w3panel_vhosts.json'])


class DbAndWebmailRoutingTests(IsolatedWebserverEnvMixin, TestCase):
    def setUp(self):
        self._setup_isolated_dirs()

    @patch('services.webserver.manager.reload_webserver', return_value=True)
    @patch('services.webserver.manager._test_webserver_config', return_value=(True, ''))
    @patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr=''))
    @patch('services.database.manager._has_sudo', return_value=False)
    @patch('services.database.manager.is_pgadmin4_installed', return_value=True)
    @patch('services.database.manager.is_phpmyadmin_installed', return_value=True)
    @patch('services.database.manager.is_mariadb_installed', return_value=True)
    @patch('services.database.manager.is_postgresql_installed', return_value=True)
    def test_configure_db_admin_webserver_for_apache_and_ols(self, mock_pg_installed, mock_maria_installed, mock_pma, mock_pg4, mock_sudo, mock_sub, mock_test, mock_reload):
        from services.database import configure_db_admin_webserver

        pma_dir = Path(self.env_dirs['W3PANEL_USERS_DIR']) / 'pma'
        pma_dir.mkdir(parents=True, exist_ok=True)

        with patch('services.database.manager._get_phpmyadmin_dir', return_value=pma_dir), \
             patch('services.database.manager._detect_php_fpm_socket', return_value='/run/php/php8.3-fpm.sock'):

            # Apache config
            SystemSetting.set('webserver_choice', 'apache')
            res_ap = configure_db_admin_webserver()
            self.assertTrue(res_ap.get('success'))
            ap_conf = Path(self.env_dirs['W3PANEL_APACHE_CONF_DIR']) / 'w3panel-dbtools.conf'
            self.assertTrue(ap_conf.exists())
            ap_text = ap_conf.read_text()
            self.assertIn('Listen 127.0.0.1:8090', ap_text)
            self.assertIn('/pgadmin4', ap_text)
            self.assertIn('php8.3-fpm.sock', ap_text)

            # OpenLiteSpeed config
            SystemSetting.set('webserver_choice', 'openlitespeed')
            res_ols = configure_db_admin_webserver()
            self.assertTrue(res_ols.get('success'))
            ols_vh = Path(self.env_dirs['W3PANEL_OLS_VHOSTS_DIR']) / 'w3panel_dbtools' / 'vhconf.conf'
            self.assertTrue(ols_vh.exists())
            ols_text = ols_vh.read_text()
            self.assertIn('docRoot', ols_text)
            self.assertIn('type                    lsapi', ols_text)
            self.assertIn('/usr/local/lsws/lsphp83/bin/lsphp', ols_text)
            self.assertIn('add                     lsapi:w3p_db_php php', ols_text)
            httpd_conf = (Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf').read_text()
            self.assertIn('W3PANEL DBTOOLS', httpd_conf)
            self.assertIn('127.0.0.1:8090', httpd_conf)

    @patch('services.database.manager.is_phpmyadmin_installed', return_value=True)
    @patch('services.database.manager.is_mariadb_installed', return_value=True)
    @patch('services.database.manager.is_postgresql_installed', return_value=False)
    def test_ensure_db_admin_webserver_configured_survives_unreadable_ols_httpd_config(self, mock_pg, mock_pma, mock_maria):
        from services.database.manager import ensure_db_admin_webserver_configured

        httpd_path = Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf'
        httpd_path.write_text('serverName restricted-host\n')
        orig_read_text = Path.read_text

        def guarded_read(p, *args, **kwargs):
            if p.name == 'httpd_config.conf':
                raise PermissionError(13, 'Permission denied', str(p))
            return orig_read_text(p, *args, **kwargs)

        sudo_output = '# BEGIN W3PANEL DBTOOLS\nlistener W3DBTools {}\n# END W3PANEL DBTOOLS\n'
        SystemSetting.set('webserver_choice', 'openlitespeed')
        with patch.object(Path, 'read_text', guarded_read), \
             patch('services.webserver.manager._has_sudo', return_value=True), \
             patch('services.webserver.manager.os.geteuid', return_value=1000), \
             patch('services.webserver.manager.subprocess.run',
                   return_value=MagicMock(returncode=0, stdout=sudo_output, stderr='')):
            res = ensure_db_admin_webserver_configured()
        self.assertTrue(res['success'])
        self.assertTrue(res['configured'])

    @patch('services.webserver.manager.reload_webserver', return_value=True)
    @patch('services.webserver.manager._test_webserver_config', return_value=(True, ''))
    @patch('services.mail.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr=''))
    @patch('services.mail.manager._has_sudo', return_value=False)
    def test_configure_webmail_webserver_for_apache_and_ols(self, mock_sudo, mock_sub, mock_test, mock_reload):
        from services.mail import configure_webmail_webserver

        snappy_dir = Path(self.env_dirs['W3PANEL_USERS_DIR']) / 'snappymail'
        snappy_dir.mkdir(parents=True, exist_ok=True)
        (snappy_dir / 'index.php').write_text('<?php echo "ok";')

        with patch.dict(os.environ, {'W3PANEL_WEBMAIL_DIR': str(snappy_dir)}), \
             patch('services.database.manager._detect_php_fpm_socket', return_value='/run/php/php8.3-fpm.sock'):

            # Apache config
            SystemSetting.set('webserver_choice', 'apache')
            res_ap = configure_webmail_webserver()
            self.assertTrue(res_ap.get('success'))
            ap_conf = Path(self.env_dirs['W3PANEL_APACHE_CONF_DIR']) / 'w3panel-webmail.conf'
            self.assertTrue(ap_conf.exists())
            self.assertIn('Listen 127.0.0.1:8091', ap_conf.read_text())

            # OpenLiteSpeed config
            SystemSetting.set('webserver_choice', 'openlitespeed')
            res_ols = configure_webmail_webserver()
            self.assertTrue(res_ols.get('success'))
            ols_vh = Path(self.env_dirs['W3PANEL_OLS_VHOSTS_DIR']) / 'w3panel_webmail' / 'vhconf.conf'
            self.assertTrue(ols_vh.exists())
            ols_sm_text = ols_vh.read_text()
            self.assertIn('type                    lsapi', ols_sm_text)
            self.assertIn('/usr/local/lsws/lsphp83/bin/lsphp', ols_sm_text)
            self.assertIn('add                     lsapi:w3p_sm_php php', ols_sm_text)
            httpd_conf = (Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf').read_text()
            self.assertIn('W3PANEL WEBMAIL', httpd_conf)
            self.assertIn('127.0.0.1:8091', httpd_conf)

    @patch('services.mail.manager.is_snappymail_installed', return_value=True)
    def test_ensure_webmail_webserver_configured_survives_unreadable_ols_httpd_config(self, mock_snappy):
        from services.mail.manager import ensure_webmail_webserver_configured

        httpd_path = Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf'
        httpd_path.write_text('serverName restricted-host\n')
        orig_read_text = Path.read_text

        def guarded_read(p, *args, **kwargs):
            if p.name == 'httpd_config.conf':
                raise PermissionError(13, 'Permission denied', str(p))
            return orig_read_text(p, *args, **kwargs)

        sudo_output = '# BEGIN W3PANEL WEBMAIL\nlistener W3Webmail {}\n# END W3PANEL WEBMAIL\n'
        SystemSetting.set('webserver_choice', 'openlitespeed')
        with patch.object(Path, 'read_text', guarded_read), \
             patch('services.mail.manager._has_sudo', return_value=True), \
             patch('services.mail.manager.subprocess.run',
                   return_value=MagicMock(returncode=0, stdout=sudo_output, stderr='')):
            res = ensure_webmail_webserver_configured()
        self.assertTrue(res['success'])
        self.assertTrue(res['configured'])


class WizardW3PackagerAndUiTests(IsolatedWebserverEnvMixin, TestCase):
    def setUp(self):
        self._setup_isolated_dirs()
        self.client = Client()
        SystemSetting.set('initial_setup_completed', 'true')
        self.admin = User.objects.create_user('ws_admin', 'admin@ws.test', 'AdminPass123!', role='admin')
        self.tenant = User.objects.create_user('bob', 'bob@ws.test', 'BobPass123!', role='user')
        doc_root = Path(self.env_dirs['W3PANEL_USERS_DIR']) / 'bob' / 'bobsite.test' / 'public_html'
        doc_root.mkdir(parents=True, exist_ok=True)
        self.site = Website.objects.create(
            owner=self.tenant,
            domain='bobsite.test',
            doc_root=str(doc_root),
            php_version='8.3',
        )

    def _login_as(self, user_obj):
        session = self.client.session
        session['user_id'] = user_obj.id
        session['username'] = user_obj.username
        session['role'] = user_obj.role
        session.save()

    @staticmethod
    def _empty_stack():
        keys = (
            'webserver_nginx', 'webserver_apache', 'webserver_openlitespeed',
            'php', 'mariadb', 'postgresql', 'postfix', 'dovecot',
            'rspamd', 'opendkim', 'pureftpd', 'bind9', 'ufw',
            'phpmyadmin', 'pgadmin4', 'snappymail',
        )
        stack = {k: {'installed': False, 'active': False} for k in keys}
        stack['any_webserver'] = False
        return stack

    def test_wizard_renders_all_three_webserver_cards(self):
        self._login_as(self.admin)
        with patch('apps.admin.views.get_server_stack_status', return_value=self._empty_stack()):
            resp = self.client.get('/wizards/')
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode('utf-8')
        self.assertIn('Nginx', body)
        self.assertIn('Apache HTTP', body)
        self.assertIn('OpenLiteSpeed', body)
        self.assertIn('Recommended', body)
        self.assertIn("webserver: 'openlitespeed'", body)
        step2 = body.split('Step 2: Web Server Selection', 1)[1]
        self.assertLess(step2.index('OpenLiteSpeed'), step2.index('Nginx'))
        self.assertLess(step2.index('Nginx'), step2.index('Apache HTTP'))

    def test_prepare_wizard_setup_for_apache_and_openlitespeed(self):
        from apps.admin.views import _prepare_wizard_setup

        stack_empty = self._empty_stack()

        qd_ap = QueryDict('webserver_choice=apache&default_php=8.3&php_versions=8.3')
        with patch('apps.admin.views.is_php_runtime_installed', return_value=False):
            pkgs_ap, svcs_ap, opts_ap = _prepare_wizard_setup(qd_ap, stack_empty, mark_completed=False)
        self.assertIn('apache2', pkgs_ap)
        self.assertIn('php8.3-fpm', pkgs_ap)
        self.assertIn('apache2', svcs_ap)
        self.assertIn('php8.3-fpm', svcs_ap)
        self.assertEqual(opts_ap['webserver_choice'], 'apache')
        self.assertEqual(SystemSetting.get('webserver_choice'), 'apache')

        qd_ols = QueryDict('webserver_choice=openlitespeed&default_php=8.3&php_versions=8.3')
        with patch('apps.admin.views.is_php_runtime_installed', return_value=False), \
             patch('apps.admin.views.get_available_apt_packages', return_value=set()):
            pkgs_ols, svcs_ols, opts_ols = _prepare_wizard_setup(qd_ols, stack_empty, mark_completed=False)
        self.assertIn('openlitespeed', pkgs_ols)
        self.assertIn('lsphp83', pkgs_ols)
        self.assertNotIn('php8.3-fpm', pkgs_ols)
        self.assertIn('lsws', svcs_ols)
        self.assertNotIn('php8.3-fpm', svcs_ols)
        self.assertEqual(opts_ols['webserver_choice'], 'openlitespeed')
        self.assertEqual(SystemSetting.get('webserver_choice'), 'openlitespeed')

    @patch('services.webserver.manager.resolve_webserver_unit', return_value='lshttpd')
    @patch('apps.admin.views._run_privileged', return_value=MagicMock(returncode=0, stdout='', stderr=''))
    @patch('services.webserver.install_openlitespeed_repo', return_value=(True, 'OLS repo ready'))
    @patch('apps.admin.views._stream_cmd', side_effect=lambda args: iter(['>> [SIMULATION] OK']))
    @patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='active\n', stderr=''))
    def test_wizard_provision_openlitespeed_stream(self, mock_sub, mock_stream, mock_ols_repo, mock_priv, mock_unit):
        self._login_as(self.admin)
        with patch('apps.admin.views.get_server_stack_status', return_value=self._empty_stack()):
            resp = self.client.post('/wizards/provision/', {
                'webserver_choice': 'openlitespeed',
                'default_php': '8.3',
                'php_versions': ['8.3'],
                'server_hostname': 'ols-test.local',
            })
        self.assertEqual(resp.status_code, 200)
        body = b''.join(resp.streaming_content).decode('utf-8')
        self.assertIn('Initial Server Setup completed successfully!', body)
        self.assertIn('Service openlitespeed: ACTIVE', body)
        self.assertNotIn('Service lsws: FAILED', body)
        self.assertTrue(mock_ols_repo.called)
        self.assertEqual(SystemSetting.get('webserver_choice'), 'openlitespeed')

        cmds = [' '.join(c.args[0]) for c in mock_priv.call_args_list]
        self.assertLess(cmds.index('systemctl disable --now nginx'), cmds.index('systemctl enable --now lshttpd'))
        self.assertLess(cmds.index('systemctl disable --now apache2'), cmds.index('systemctl enable --now lshttpd'))

    @patch('apps.admin.views.is_php_runtime_installed', return_value=False)
    @patch('services.webserver.switch_webserver', return_value={'success': True, 'webserver': 'openlitespeed'})
    @patch('services.webserver.install_openlitespeed_repo', return_value=(True, 'OLS repo ready'))
    @patch('apps.admin.views._stream_cmd', side_effect=lambda args: iter(['>> [SIMULATION] OK']))
    @patch('apps.admin.views._run_privileged', return_value=None)
    @patch('apps.admin.views.get_installed_php_versions', return_value=['8.3'])
    @patch('apps.admin.views.get_installed_dpkg_packages', return_value=['nginx', 'php8.3-fpm'])
    @patch('apps.admin.views.get_available_apt_packages', return_value=['openlitespeed', 'apache2'])
    @patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='active\n', stderr=''))
    def test_w3packager_switches_webserver(self, mock_sub, mock_avail, mock_pkgs, mock_vers, mock_priv, mock_stream, mock_ols_repo, mock_switch, mock_php_inst):
        self._login_as(self.admin)
        SystemSetting.set('webserver_choice', 'nginx')

        get_resp = self.client.get('/software/w3packager/')
        self.assertEqual(get_resp.status_code, 200)
        self.assertIn('Primary Web Server Engine', get_resp.content.decode('utf-8'))

        post_resp = self.client.post('/software/w3packager/provision/', data=json.dumps({
            'selected_webserver': 'openlitespeed',
            'selected_runtimes': ['8.3'],
            'selected_extensions': [],
            'selected_web': [],
            'selected_cli': [],
            'selected_services': [],
        }), content_type='application/json')
        self.assertEqual(post_resp.status_code, 200)
        stream_out = b''.join(post_resp.streaming_content).decode('utf-8')
        self.assertIn('PROVISION_COMPLETE', stream_out)
        self.assertIn('Target install list', stream_out)
        self.assertIn('lsphp83', stream_out)
        self.assertTrue(mock_ols_repo.called)
        mock_switch.assert_called_once_with('openlitespeed')

    @patch('services.webserver.manager.is_webserver_installed', return_value=True)
    @patch('services.webserver.is_webserver_installed', return_value=True)
    @patch('apps.admin.views.shutil.which', return_value='/usr/sbin/apache2')
    @patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='active\n', stderr=''))
    def test_admin_and_user_views_display_dynamic_webserver_label(self, mock_sub, mock_which, mock_inst1, mock_inst2):
        SystemSetting.set('webserver_choice', 'apache')

        self.client.post('/login/', {'username': 'ws_admin', 'password': 'AdminPass123!'}, SERVER_PORT='2087')
        dash_resp = self.client.get('/dashboard/', SERVER_PORT='2087')
        self.assertEqual(dash_resp.status_code, 200, getattr(dash_resp, 'url', ''))
        self.assertIn('Apache HTTP (Ports 80 & 443)', dash_resp.content.decode('utf-8'))

        svc_resp = self.client.get('/services/', SERVER_PORT='2087')
        self.assertEqual(svc_resp.status_code, 200)
        self.assertIn('Apache HTTP Server', svc_resp.content.decode('utf-8'))

        admin_vh = self.client.get(f'/websites/{self.site.id}/vhost/', SERVER_PORT='2087')
        self.assertEqual(admin_vh.status_code, 200)
        vh_html = admin_vh.content.decode('utf-8')
        self.assertIn('Apache HTTP VirtualHost', vh_html)
        self.assertIn('apache2ctl -t', vh_html)

        self.client.post('/login/', {'username': 'bob', 'password': 'BobPass123!'}, SERVER_PORT='2083')
        u_ws = self.client.get('/websites/', SERVER_PORT='2083')
        self.assertEqual(u_ws.status_code, 200)
        self.assertIn('Web Server: Apache HTTP', u_ws.content.decode('utf-8'))

        u_vh = self.client.get(f'/websites/{self.site.id}/vhost/', SERVER_PORT='2083')
        self.assertEqual(u_vh.status_code, 200)
        self.assertIn('Syntax: Apache VirtualHost', u_vh.content.decode('utf-8'))

    def test_tenant_vhost_validation_for_apache_and_openlitespeed(self):
        from apps.user.views import _validate_tenant_vhost

        SystemSetting.set('webserver_choice', 'apache')
        valid_apache = (
            f"<VirtualHost *:80>\nServerName {self.site.domain}\n"
            f"DocumentRoot {self.site.doc_root}\n"
            f'<FilesMatch ".php$">\n  SetHandler "proxy:unix:/run/php/php8.3-fpm-bob.sock|fcgi://localhost"\n</FilesMatch>\n'
            "</VirtualHost>"
        )
        self.assertIsNone(_validate_tenant_vhost(self.tenant, self.site, valid_apache))
        self.assertIsNotNone(_validate_tenant_vhost(
            self.tenant, self.site, 'ServerName bobsite.test\nDocumentRoot /home/otheruser/www'
        ))
        self.assertIsNotNone(_validate_tenant_vhost(
            self.tenant, self.site, 'SetHandler "proxy:unix:/run/php/php8.3-fpm-alice.sock|fcgi://localhost"'
        ))

        SystemSetting.set('webserver_choice', 'openlitespeed')
        valid_ols = (
            "docRoot $VH_ROOT/public_html\n"
            "extUser bob\nextGroup bob\n"
            "path /usr/local/lsws/lsphp83/bin/lsphp\n"
            "address uds://tmp/lshttpd/w3p_lsphp_bobsite.test.sock"
        )
        self.assertIsNone(_validate_tenant_vhost(self.tenant, self.site, valid_ols))
        self.assertIsNotNone(_validate_tenant_vhost(
            self.tenant, self.site, 'address uds://tmp/lshttpd/w3p_lsphp_other_test.sock'
        ))
        self.assertIsNotNone(_validate_tenant_vhost(
            self.tenant, self.site, 'extUser root\nextGroup root'
        ))
        self.assertIsNotNone(_validate_tenant_vhost(
            self.tenant, self.site, 'path /bin/sh'
        ))

    def test_ols_config_test_warnings_vs_errors(self):
        from services.webserver.manager import _test_webserver_config

        with patch('services.webserver.manager._has_sudo', return_value=True), \
             patch('services.webserver.manager.os.geteuid', return_value=0), \
             patch('services.webserver.manager._ols_bin_path', return_value='/usr/local/lsws/bin/openlitespeed'):
            with patch('services.webserver.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')):
                ok, _ = _test_webserver_config('openlitespeed')
                self.assertTrue(ok)

            with patch('services.webserver.manager.subprocess.run', return_value=MagicMock(returncode=1, stdout='[WARN] benign warning\n', stderr='')):
                ok, _ = _test_webserver_config('openlitespeed')
                self.assertTrue(ok)

            with patch('services.webserver.manager.subprocess.run', return_value=MagicMock(returncode=1, stdout='', stderr='')):
                ok, _ = _test_webserver_config('openlitespeed')
                self.assertFalse(ok)

            with patch('services.webserver.manager.subprocess.run', return_value=MagicMock(returncode=2, stdout='[ERROR] bad config\n', stderr='')):
                ok, _ = _test_webserver_config('openlitespeed')
                self.assertFalse(ok)

    def test_ols_htaccess_module_install_and_registration(self):
        from services.webserver import (
            install_ols_htaccess_module,
            get_ols_htaccess_module_status,
            ensure_webserver_configured,
            create_vhost,
            get_vhost_path,
        )

        SystemSetting.set('webserver_choice', 'openlitespeed')
        inst = install_ols_htaccess_module(build_if_missing=True)
        self.assertTrue(inst.get('success'), inst)
        target_so = Path(self.env_dirs['W3PANEL_OLS_MODULES_DIR']) / 'w3p_htaccess.so'
        self.assertTrue(target_so.exists())

        with patch('services.webserver.manager._has_sudo', return_value=False):
            ensure_webserver_configured('openlitespeed')
        httpd_conf = (Path(self.env_dirs['W3PANEL_OLS_CONF_DIR']) / 'httpd_config.conf').read_text()
        self.assertIn('module w3p_htaccess {', httpd_conf)
        self.assertIn('ls_enabled              1', httpd_conf)

        st = get_ols_htaccess_module_status()
        self.assertTrue(st['built'])
        self.assertTrue(st['installed'])
        self.assertTrue(st['enabled'])

        with patch('services.webserver.manager.reload_webserver', return_value=True), \
             patch('services.webserver.manager._has_sudo', return_value=False):
            create_vhost(self.site)
        vh_text = get_vhost_path('bobsite.test', 'openlitespeed').read_text()
        self.assertIn('LSPHP_ENABLE_USER_INI=on', vh_text)

    def test_sync_htaccess_php_user_ini_filters_restricted_directives(self):
        from services.webserver import sync_htaccess_php_user_ini

        doc_root = Path(self.site.doc_root)
        (doc_root / '.user.ini').write_text('custom_user_setting = keepme\n')
        (doc_root / '.htaccess').write_text(
            'php_value memory_limit 512M\n'
            'php_flag display_errors Off\n'
            'php_value open_basedir /etc\n'
            'php_admin_value disable_functions ""\n'
        )
        res = sync_htaccess_php_user_ini(self.site)
        self.assertTrue(res['success'])
        self.assertEqual(res['synced_count'], 2)
        ini_text = (doc_root / '.user.ini').read_text()
        self.assertIn('custom_user_setting = keepme', ini_text)
        self.assertIn('memory_limit = 512M', ini_text)
        self.assertIn('display_errors = Off', ini_text)
        self.assertNotIn('open_basedir', ini_text)
        self.assertNotIn('disable_functions', ini_text)
