"""future-updates.md roadmap: OpenLiteSpeed enhancements (items 1-7).

All directive spellings verified against OpenLiteSpeed master source:
- phpIniOverride { php_admin_value ... }      (src/http/httpvhost.cpp configPhpConfig)
- module cache { ls_enabled enableCache storagepath }  (src/modules/cache/cache.cpp)
- module mod_security { modsecurity ... }     (docs.openlitespeed.org/modules/modsecurity)
- quicEnable on listeners (default on; needs UDP 443)
- enableBrCompress in server tuning (0-6, src/main/httpserver.cpp)
- useIpInProxyHeader in server general (0-4)
- lswsctrl reload = graceful restart (dist/bin/lswsctrl)
"""
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import Client, TestCase

from packages.core.models import Package, SystemSetting, User, Website


def _ols_conf_env(conf_dir: str):
    return patch.dict(os.environ, {'W3PANEL_OLS_CONF_DIR': conf_dir})


class OlsRoadmapTests(TestCase):
    def setUp(self):
        self.pkg = Package.objects.create(name='OLS Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.admin = User.objects.create_user('olsadmin', 'olsadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('olstenant', 'olstenant@local.test', 'Pass123!', role='user', package=self.pkg)
        SystemSetting.set('initial_setup_completed', 'true')
        from packages.core.utils import reset_status_cache
        reset_status_cache()

    # -- 1. Per-tenant PHP isolation via phpIniOverride ----------------------

    def test_tenant_vhost_emits_php_ini_override(self):
        from services.webserver.manager import _generate_openlitespeed_vhost_config
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}):
            conf = _generate_openlitespeed_vhost_config(
                'ols.example.com', f'{users_dir}/olstenant/ols.example.com', '8.3',
                'wordpress', username='olstenant',
            )
        self.assertIn('phpIniOverride', conf)
        self.assertIn('php_admin_value open_basedir', conf)
        self.assertIn('upload_tmp_dir', conf)
        self.assertIn('session.save_path', conf)
        self.assertIn('memory_limit', conf)
        self.assertIn('upload_max_filesize', conf)
        base = str(Path(users_dir, 'olstenant'))
        self.assertIn(base, conf)  # jail paths mirror the PHP-FPM pool
        self.assertNotIn('/home/olstenant', conf.split('phpIniOverride')[1] if 'phpIniOverride' in conf else '')

    def test_system_vhost_has_no_php_ini_override(self):
        from services.webserver.manager import _generate_openlitespeed_vhost_config
        conf = _generate_openlitespeed_vhost_config(
            'sys.example.com', '/var/www/sys.example.com', '8.3', 'php', username='',
        )
        self.assertNotIn('phpIniOverride', conf)

    # -- 5. Security headers + real-IP parity -------------------------------

    def test_ols_security_headers_written_to_docroot_htaccess(self):
        from services.webserver.manager import sync_ols_security_headers
        with tempfile.TemporaryDirectory() as doc_root:
            site = Website.objects.create(
                owner=self.tenant, domain='hdr.example.com', doc_root=doc_root)
            res = sync_ols_security_headers(site)
            self.assertTrue(res.get('success'))
            content = (Path(doc_root, '.htaccess')).read_text()
            for marker in ('X-Frame-Options', 'X-Content-Type-Options', 'X-XSS-Protection',
                           'Referrer-Policy', 'BEGIN W3PANEL SECURITY HEADERS'):
                self.assertIn(marker, content)
            # Idempotent: second sync does not duplicate the block
            sync_ols_security_headers(site)
            content2 = (Path(doc_root, '.htaccess')).read_text()
            self.assertEqual(content2.count('BEGIN W3PANEL SECURITY HEADERS'), 1)

    def test_ols_real_ip_server_directive_scoped(self):
        from services.webserver.manager import sync_ols_real_ip
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            conf_file = Path(conf_dir, 'httpd_config.conf')
            conf_file.write_text(
                'general {\n  adminEmails admin@local.test\n}\n\n'
                'tuning {\n  enableGzipCompress 1\n}\n')
            sync_ols_real_ip(True)
            content = conf_file.read_text()
            self.assertIn('useIpInProxyHeader', content)
            self.assertIn('W3PANEL-MANAGED', content)
            # Turning it off removes only our managed line
            sync_ols_real_ip(False)
            content = conf_file.read_text()
            self.assertNotIn('useIpInProxyHeader', content)
            self.assertIn('adminEmails', content)  # user config untouched

    # -- 7. Brotli + graceful reload -----------------------------------------

    def test_brotli_enabled_in_server_tuning(self):
        from services.webserver.manager import ensure_ols_brotli
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            conf_file = Path(conf_dir, 'httpd_config.conf')
            conf_file.write_text('tuning {\n  enableGzipCompress 1\n}\n')
            ensure_ols_brotli()
            content = conf_file.read_text()
            self.assertIn('enableBrCompress', content)
            # idempotent
            ensure_ols_brotli()
            self.assertEqual(conf_file.read_text().count('enableBrCompress'), 1)

    def test_ols_reload_uses_graceful_reload(self):
        from services.webserver import reload_webserver
        with patch('services.webserver.manager._has_sudo', return_value=True), \
                patch('services.webserver.manager._ols_ctrl_path',
                      return_value='/usr/local/lsws/bin/lswsctrl'), \
                patch('services.webserver.manager._test_webserver_config', return_value=(True, '')), \
                patch('services.webserver.manager.subprocess.run') as mock_run:
            def fake_run(cmd, **kwargs):
                from subprocess import CompletedProcess
                if cmd[:2] == ['systemctl', 'is-active']:
                    return CompletedProcess(args=cmd, returncode=0, stdout='active\n', stderr='')
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            mock_run.side_effect = fake_run
            self.assertTrue(reload_webserver('openlitespeed'))
            invoked = [c.args[0] for c in mock_run.call_args_list]
            reload_calls = [cmd for cmd in invoked if any('lswsctrl' in part for part in cmd) and any('reload' == part for part in cmd)]
            restart_calls = [cmd for cmd in invoked if any('lswsctrl' in part for part in cmd) and any('restart' == part for part in cmd)]
            self.assertTrue(reload_calls, invoked)
            self.assertFalse(restart_calls)

    # -- 4. HTTP/3 listener + UDP firewall ------------------------------------

    def test_https_listener_enables_quic(self):
        from services.webserver.manager import _sync_openlitespeed_httpd_config
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            Path(conf_dir, 'httpd_config.conf').write_text('')
            _sync_openlitespeed_httpd_config(
                domain='h3.example.com', doc_root='/var/www/h3',
                ssl_cert='/etc/ssl/h3.crt', ssl_key='/etc/ssl/h3.key',
            )
            content = Path(conf_dir, 'httpd_config.conf').read_text()
            self.assertIn('quicEnable', content)
            self.assertIn('listener W3HTTPS', content)

    def test_wizard_firewall_opens_udp_443(self):
        from apps.admin.views import _apply_wizard_ufw
        with patch('apps.admin.views._run_privileged') as mock_priv:
            _apply_wizard_ufw({'enable_mail': False, 'enable_ftp': False, 'client_ip': ''})
            invoked = [' '.join(c.args[0]) for c in mock_priv.call_args_list]
            self.assertIn('ufw allow 443/udp', invoked)

    # -- 2. LSCache server toggle + per-vhost modulelist ----------------------

    def test_lscache_toggle_writes_server_module_block(self):
        from services.webserver.manager import set_ols_lscache
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            Path(conf_dir, 'httpd_config.conf').write_text('')
            res = set_ols_lscache(True)
            self.assertTrue(res.get('success'))
            content = Path(conf_dir, 'httpd_config.conf').read_text()
            self.assertIn('module cache', content)
            self.assertIn('ls_enabled', content)
            self.assertIn('cachedata', content)
            # disable removes the block
            set_ols_lscache(False)
            self.assertNotIn('module cache', Path(conf_dir, 'httpd_config.conf').read_text())

    def test_vhost_modulelist_when_lscache_enabled(self):
        from services.webserver.manager import _generate_openlitespeed_vhost_config
        SystemSetting.set('ols_lscache_enabled', 'true')
        try:
            conf = _generate_openlitespeed_vhost_config(
                'cache.example.com', '/var/www/cache', '8.3', 'php', username='olstenant')
            self.assertIn('modulelist', conf)
            self.assertIn('enableCache', conf)
        finally:
            SystemSetting.set('ols_lscache_enabled', 'false')
        conf_off = _generate_openlitespeed_vhost_config(
            'cache.example.com', '/var/www/cache', '8.3', 'php', username='olstenant')
        self.assertNotIn('modulelist', conf_off)

    # -- 3. ModSecurity v3 toggle ----------------------------------------------

    def test_modsec_toggle_writes_module_block_and_rules(self):
        from services.webserver.manager import set_ols_modsec
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            modules_dir = Path(conf_dir, 'modules')
            modules_dir.mkdir()
            (modules_dir / 'mod_security.so').write_text('binary')
            with patch.dict(os.environ, {'W3PANEL_OLS_MODULES_DIR': str(modules_dir)}):
                res = set_ols_modsec(True)
            self.assertTrue(res.get('success'))
            content = Path(conf_dir, 'httpd_config.conf').read_text()
            self.assertIn('module mod_security', content)
            self.assertIn('modsecurity_rules_file', content)
            rules = Path(conf_dir, 'w3panel-modsec.conf').read_text()
            self.assertIn('SecRuleEngine On', rules)
            # disable removes the block
            set_ols_modsec(False)
            self.assertNotIn('module mod_security', Path(conf_dir, 'httpd_config.conf').read_text())

    def test_modsec_refuses_without_module_binary(self):
        from services.webserver.manager import set_ols_modsec
        with tempfile.TemporaryDirectory() as conf_dir, _ols_conf_env(conf_dir):
            modules_dir = Path(conf_dir, 'modules')
            modules_dir.mkdir()
            with patch.dict(os.environ, {'W3PANEL_OLS_MODULES_DIR': str(modules_dir)}):
                res = set_ols_modsec(True)
            self.assertFalse(res.get('success'))

    # -- 6. .htaccess edits auto-sync .user.ini ---------------------------------

    def test_saving_htaccess_in_file_manager_triggers_user_ini_sync(self):
        c = Client()
        resp = c.post('/user/login/', {'username': 'olstenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)), \
                patch('apps.filemanager.filemanager._run') as mock_run:
            from subprocess import CompletedProcess

            def fake_run(cmd, input=None, timeout=30, cwd=None):
                # Mirror `sudo tee target` semantics without touching the host
                if len(cmd) > 1 and cmd[1] == 'tee' and input is not None:
                    Path(cmd[2]).write_text(input)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')
            mock_run.side_effect = fake_run
            doc_root = Path(users_dir, 'olstenant', 'sync.example.com')
            doc_root.mkdir(parents=True)
            Website.objects.create(owner=self.tenant, domain='sync.example.com', doc_root=str(doc_root))
            (doc_root / '.htaccess').write_text('# old\n')
            c.post('/filemanager/', {
                'action': 'save_file', 'file_path': 'sync.example.com/.htaccess',
                'content': 'php_value upload_max_filesize 128M\n',
            }, SERVER_PORT='2083')
            user_ini = doc_root / '.user.ini'
            self.assertTrue(user_ini.exists(), '.user.ini was not synced after .htaccess save')
            self.assertIn('upload_max_filesize', user_ini.read_text())
