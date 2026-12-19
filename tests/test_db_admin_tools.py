"""Isolated tests for gated phpMyAdmin & pgAdmin 4 integration across Host & User panels."""

import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import Client, TestCase

from apps.admin.views import _prepare_wizard_setup, get_server_stack_status
from packages.core.models import SystemSetting, User
from services.database.manager import (
    configure_db_admin_webserver,
    get_db_admin_tools_status,
    install_pgadmin4,
    install_phpmyadmin,
    uninstall_phpmyadmin,
)


class DbAdminToolsIntegrationTests(TestCase):
    def setUp(self):
        from packages.core.utils import reset_status_cache
        reset_status_cache()
        self.admin = User.objects.create_user('dbadmin', 'dbadmin@local.test', 'Pass123!', role='admin')
        self.user = User.objects.create_user('dbuser', 'dbuser@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')

    def _login(self, username, url='/login/', port='2087'):
        client = Client()
        resp = client.post(url, {'username': username, 'password': 'Pass123!'}, SERVER_PORT=port)
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': port}

    def test_tools_strictly_gated_on_db_engine_presence(self):
        """phpMyAdmin/pgAdmin4 are hidden/unavailable unless their DB engine is installed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            pma_dir = Path(tmpdir) / 'phpmyadmin'
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            pma_dir.mkdir()
            (pma_dir / 'index.php').write_text('<?php echo 1;')
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')

            with patch.dict(os.environ, {'W3PANEL_PHPMYADMIN_DIR': str(pma_dir), 'W3PANEL_PGADMIN4_DIR': str(pg4_dir)}), \
                 patch('services.database.manager.is_mariadb_installed', return_value=False), \
                 patch('services.database.manager.is_postgresql_installed', return_value=False):
                st = get_db_admin_tools_status()
                self.assertTrue(st['phpmyadmin_installed'])
                self.assertTrue(st['pgadmin4_installed'])
                self.assertFalse(st['phpmyadmin_available'])
                self.assertFalse(st['pgadmin4_available'])

                # Verify views hide both tools when DB engines are absent
                c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
                c_usr, usr_extra = self._login('dbuser', '/user/login/', '2083')

                with patch('apps.admin.views.shutil.which', return_value=None):
                    svc_resp = c_adm.get('/services/', **adm_extra)
                    dash_resp = c_adm.get('/dashboard/', **adm_extra)
                    self.assertNotContains(svc_resp, 'phpMyAdmin')
                    self.assertNotContains(svc_resp, 'pgAdmin 4')
                    self.assertNotContains(dash_resp, '/phpmyadmin/')
                    self.assertNotContains(dash_resp, '/pgadmin4/')

                u_dash = c_usr.get('/dashboard/', **usr_extra)
                u_db = c_usr.get('/databases/', **usr_extra)
                self.assertNotContains(u_dash, '/phpmyadmin/')
                self.assertNotContains(u_dash, '/pgadmin4/')
                self.assertNotContains(u_db, '/phpmyadmin/')
                self.assertNotContains(u_db, '/pgadmin4/')

    def test_only_matching_db_tool_rendered_when_engine_installed(self):
        """Show phpMyAdmin only when MariaDB is installed and pgAdmin 4 only when PostgreSQL is installed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            pma_dir = Path(tmpdir) / 'phpmyadmin'
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            pma_dir.mkdir()
            (pma_dir / 'index.php').write_text('<?php echo 1;')
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')

            c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
            c_usr, usr_extra = self._login('dbuser', '/user/login/', '2083')

            with patch.dict(os.environ, {'W3PANEL_PHPMYADMIN_DIR': str(pma_dir), 'W3PANEL_PGADMIN4_DIR': str(pg4_dir)}), \
                 patch('services.database.manager.is_mariadb_installed', return_value=True), \
                 patch('services.database.manager.is_postgresql_installed', return_value=False):
                svc_resp = c_adm.get('/services/', **adm_extra)
                self.assertContains(svc_resp, 'phpMyAdmin')
                self.assertContains(svc_resp, '/services/db-tool/phpmyadmin/')
                self.assertNotContains(svc_resp, 'pgAdmin 4')
                self.assertContains(svc_resp, 'Restart')

                launch_adm = c_adm.get('/services/db-tool/phpmyadmin/', **adm_extra)
                self.assertEqual(launch_adm.status_code, 302)
                self.assertEqual(launch_adm.url, '/phpmyadmin/')

                u_db = c_usr.get('/databases/', **usr_extra)
                self.assertContains(u_db, '/databases/launch/phpmyadmin/')
                self.assertNotContains(u_db, '/databases/launch/pgadmin4/')
                self.assertNotContains(u_db, 'MariaDB / MySQL Server')
                self.assertNotContains(u_db, 'PostgreSQL Server')
                self.assertNotContains(u_db, 'Active & Ready for relational SQL queries')
                self.assertNotContains(u_db, 'Can be installed by admin in W3Host Manager')

                launch_usr = c_usr.get('/databases/launch/phpmyadmin/', **usr_extra)
                self.assertEqual(launch_usr.status_code, 302)
                self.assertEqual(launch_usr.url, '/phpmyadmin/')

            with patch.dict(os.environ, {'W3PANEL_PHPMYADMIN_DIR': str(pma_dir), 'W3PANEL_PGADMIN4_DIR': str(pg4_dir)}), \
                 patch('services.database.manager.is_mariadb_installed', return_value=False), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True), \
                 patch('services.database.manager.is_pgadmin4_running', return_value=True):
                from packages.core.utils import reset_status_cache
                reset_status_cache()  # engine state changed; sidebar probes must re-run
                svc_resp = c_adm.get('/services/', **adm_extra)
                self.assertNotContains(svc_resp, 'phpMyAdmin')
                self.assertContains(svc_resp, 'pgAdmin 4')
                self.assertContains(svc_resp, '/services/db-tool/pgadmin4/')

                u_dash = c_usr.get('/dashboard/', **usr_extra)
                self.assertContains(u_dash, '/databases/launch/pgadmin4/')
                self.assertNotContains(u_dash, '/databases/launch/phpmyadmin/')

    def test_mariadb_restart_and_minimal_path_detection(self):
        """MariaDB is detected even when PATH lacks /usr/sbin and Restart invokes systemctl cleanly."""
        c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
        with patch('services.database.manager.is_mariadb_installed', return_value=True), \
             patch('services.database.manager.is_postgresql_installed', return_value=False), \
             patch('apps.admin.views._run_privileged', return_value=MagicMock(returncode=0, stdout='', stderr='')) as mock_priv:
            resp = c_adm.post('/services/', {'service': 'mariadb', 'action': 'restart'}, **adm_extra)
            self.assertEqual(resp.status_code, 302)
            mock_priv.assert_called_once_with(['systemctl', 'restart', 'mariadb'], timeout=15)

        with patch('apps.admin.views.shutil.which', side_effect=lambda name, path=None: '/usr/sbin/mariadbd' if (name == 'mariadbd' and path) else None), \
             patch('services.database.manager.is_mariadb_installed', return_value=True), \
             patch('services.database.manager.is_postgresql_installed', return_value=False), \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(stdout='active\n')):
            svc_resp = c_adm.get('/services/', **adm_extra)
            self.assertContains(svc_resp, 'MariaDB Database Server')
            self.assertContains(svc_resp, 'value="restart"')

    def test_install_guards_and_no_cli_secret_for_pgadmin4(self):
        """Installers refuse without their engine and never pass passwords on CLI args."""
        with patch('services.database.manager.is_mariadb_installed', return_value=False):
            res_pma = install_phpmyadmin()
            self.assertFalse(res_pma['success'])

        with patch('services.database.manager.is_postgresql_installed', return_value=False):
            res_pg4 = install_pgadmin4()
            self.assertFalse(res_pg4['success'])

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {
                 'W3PANEL_PGADMIN4_DIR': str(Path(tmpdir) / 'pgadmin4'),
                 'W3PANEL_APT_SOURCES_DIR': str(Path(tmpdir) / 'sources'),
                 'W3PANEL_SYSTEMD_DIR': str(Path(tmpdir) / 'systemd'),
                 'W3PANEL_NGINX_SITES_DIR': str(Path(tmpdir) / 'sites-avail'),
                 'W3PANEL_NGINX_ENABLED_DIR': str(Path(tmpdir) / 'sites-enabled'),
             }), \
             patch('services.database.manager.is_postgresql_installed', return_value=True), \
             patch('services.database.manager.is_mariadb_installed', return_value=False), \
             patch('services.database.manager._has_sudo', return_value=False), \
             patch('services.database.manager.shutil.which', return_value=None), \
             patch('services.database.manager.subprocess.run') as mock_run:
            mock_run.side_effect = lambda cmd, **kw: MagicMock(returncode=0, stdout=(b'FAKE-GPG' if not kw.get('text') else ''), stderr=(b'' if not kw.get('text') else ''))
            res = install_pgadmin4(admin_email='pg@example.com', admin_password='SuperSecretValue99!')
            self.assertTrue(res['success'])

            for call_obj in mock_run.call_args_list:
                cmd_args = call_obj.args[0] if call_obj.args else []
                self.assertNotIn('SuperSecretValue99!', ' '.join(str(x) for x in cmd_args))
                self.assertNotIn('-E', cmd_args)

            bash_calls = [c for c in mock_run.call_args_list if '/bin/bash' in (c.args[0] if c.args else [])]
            self.assertEqual(len(bash_calls), 1)
            apt_calls = [c for c in mock_run.call_args_list if 'apt-get' in (c.args[0] if c.args else [])]
            self.assertTrue(any('DPkg::Lock::Timeout=120' in ' '.join(c.args[0]) for c in apt_calls))

    def test_pgadmin4_requires_service_unit_self_heals_and_recovers_dpkg(self):
        """Partial pgadmin4 install without service unit stays not_installed until configured or self-healed on start."""
        from services.database.manager import _run_apt_safe, is_pgadmin4_installed

        with tempfile.TemporaryDirectory() as tmpdir:
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            sysd_dir = Path(tmpdir) / 'systemd'
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            sysd_dir.mkdir()

            with patch.dict(os.environ, {'W3PANEL_PGADMIN4_DIR': str(pg4_dir), 'W3PANEL_SYSTEMD_DIR': str(sysd_dir)}):
                self.assertFalse(is_pgadmin4_installed())

                c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
                with patch('services.database.configure_pgadmin4_runtime', return_value={'success': True}) as mock_cfg, \
                     patch('services.database.manager.is_pgadmin4_running', return_value=False):
                    resp = c_adm.post('/services/', {'service': 'pgadmin4', 'action': 'start'}, **adm_extra)
                    self.assertEqual(resp.status_code, 302)
                    mock_cfg.assert_called_once()

                # Broken unit referencing /usr/local/w3panel/ must be rewritten automatically
                unit_file = sysd_dir / 'pgadmin4.service'
                unit_file.write_text('ExecStart=/usr/local/w3panel/venv/bin/gunicorn pgAdmin4:app\n')
                with patch('services.database.manager._has_sudo', return_value=False), \
                     patch('services.database.manager.is_mariadb_installed', return_value=False), \
                     patch('services.database.manager.is_postgresql_installed', return_value=False), \
                     patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')):
                    from services.database import ensure_pgadmin4_service_ready
                    rep = ensure_pgadmin4_service_ready()
                    self.assertTrue(rep['success'])
                    unit_txt = unit_file.read_text()
                    self.assertNotIn('/usr/local/w3panel/venv/bin/gunicorn', unit_txt)
                    self.assertIn('pgAdmin4.py', unit_txt)

                # Missing ENHANCED_COOKIE_PROTECTION triggers runtime reconfiguration + restart when running
                cfg_file = Path(os.environ['W3PANEL_PGADMIN4_DIR']) / 'web' / 'config_local.py'
                cfg_file.write_text('SERVER_MODE = True\n')
                with patch('services.database.manager._has_sudo', return_value=False), \
                     patch('services.database.manager.is_pgadmin4_running', return_value=True), \
                     patch('services.database.manager.configure_db_admin_webserver', return_value={'success': True}), \
                     patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')) as mock_sysd:
                    rep = ensure_pgadmin4_service_ready()
                    self.assertTrue(rep['success'])
                    self.assertTrue(any('restart pgadmin4' in ' '.join(c.args[0]) for c in mock_sysd.call_args_list))
                    self.assertIn('ENHANCED_COOKIE_PROTECTION = False', cfg_file.read_text())

                # Valid unit file + ENHANCED_COOKIE_PROTECTION present does not call configure_pgadmin4_runtime
                with patch('services.database.manager._has_sudo', return_value=False), \
                     patch('services.database.manager.is_pgadmin4_running', return_value=True), \
                     patch('services.database.manager.configure_pgadmin4_runtime') as mock_reconf:
                    rep = ensure_pgadmin4_service_ready()
                    self.assertTrue(rep['success'])
                    mock_reconf.assert_not_called()

                self.assertTrue(is_pgadmin4_installed())

                # Verify W3Packager streaming provision endpoint handles pgadmin4 cleanly
                import json as _json
                with patch('services.database.is_postgresql_installed', return_value=True), \
                     patch('services.database.manager.is_postgresql_installed', return_value=True), \
                     patch('services.database.manager.is_mariadb_installed', return_value=False), \
                     patch('services.database.manager._priv_prefix', return_value=[]), \
                     patch('apps.admin.views.get_installed_php_versions', return_value=['8.3']), \
                     patch('apps.admin.views.get_installed_dpkg_packages', return_value={'nginx', 'php8.3-fpm', 'postgresql'}), \
                     patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout=b'FAKE', stderr='')), \
                     patch('apps.admin.views._stream_cmd', return_value=iter(['>> ok'])), \
                     patch('services.webserver.manager._write_privileged_file', return_value=True), \
                     patch('services.database.configure_pgadmin4_runtime', return_value={'success': True, 'email': 'dbadmin@local.test', 'password': 'pw'}):
                    stream_resp = c_adm.post(
                        '/software/w3packager/provision/',
                        data=_json.dumps({'selected_services': ['postgresql', 'pgadmin4']}),
                        content_type='application/json',
                        **adm_extra,
                    )
                    self.assertEqual(stream_resp.status_code, 200)
                    body = b''.join(stream_resp.streaming_content).decode()
                    self.assertIn('"status": "complete"', body)

        # Verify _run_apt_safe runs dpkg --configure -a on interrupted dpkg
        with patch('services.database.manager.subprocess.run') as mock_run:
            mock_run.side_effect = [
                MagicMock(returncode=100, stdout='', stderr='E: dpkg was interrupted, you must manually run dpkg --configure -a'),
                MagicMock(returncode=0, stdout='', stderr=''),
                MagicMock(returncode=0, stdout='ok', stderr=''),
            ]
            res = _run_apt_safe(['install', '-y', 'pgadmin4-web'])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(mock_run.call_count, 3)
            self.assertIn('dpkg', mock_run.call_args_list[1].args[0])

    def test_configure_db_admin_webserver_nginx_config_and_cleanup(self):
        """configure_db_admin_webserver writes gated locations, avoids default_server conflicts, and cleans up."""
        with tempfile.TemporaryDirectory() as tmpdir:
            pma_dir = Path(tmpdir) / 'phpmyadmin'
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            sites_avail = Path(tmpdir) / 'sites-avail'
            sites_en = Path(tmpdir) / 'sites-enabled'
            ssl_dir = Path(tmpdir) / 'ssl'
            pma_dir.mkdir()
            (pma_dir / 'index.php').write_text('<?php echo 1;')
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            sites_avail.mkdir()
            sites_en.mkdir()
            ssl_dir.mkdir()
            (ssl_dir / 'panel.crt').write_text('CERT')
            (ssl_dir / 'panel.key').write_text('KEY')
            (sites_en / 'default').write_text('server { listen 80 default_server; }')

            env = {
                'W3PANEL_PHPMYADMIN_DIR': str(pma_dir),
                'W3PANEL_PGADMIN4_DIR': str(pg4_dir),
                'W3PANEL_NGINX_SITES_DIR': str(sites_avail),
                'W3PANEL_NGINX_ENABLED_DIR': str(sites_en),
                'W3PANEL_SSL_DIR': str(ssl_dir),
            }
            with patch.dict(os.environ, env), \
                 patch('services.database.manager.is_mariadb_installed', return_value=True), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True), \
                 patch('services.database.manager.shutil.which', return_value=None):
                res = configure_db_admin_webserver()
                self.assertTrue(res['success'])
                conf_file = sites_avail / 'w3panel-dbtools.conf'
                self.assertTrue(conf_file.exists())
                content = conf_file.read_text()
                self.assertIn('listen 127.0.0.1:8090;', content)
                self.assertIn('location ^~ /phpmyadmin', content)
                self.assertIn('location ^~ /pgadmin4/', content)
                self.assertIn('X-Script-Name /pgadmin4', content)
                self.assertIn('proxy_pass http://127.0.0.1:5050;', content)
                self.assertNotIn('default_server', content)

                # Cleanup when engines uninstalled
                with patch('services.database.manager.is_mariadb_installed', return_value=False), \
                     patch('services.database.manager.is_postgresql_installed', return_value=False):
                    res2 = configure_db_admin_webserver()
                    self.assertFalse(res2['configured'])
                    self.assertFalse(conf_file.exists())

    def test_wizard_db_tools_respect_selected_engine(self):
        """Wizard only enables phpMyAdmin/pgAdmin 4 if their database engine is enabled."""
        from django.http import QueryDict
        stack = {
            'webserver_nginx': {'installed': True, 'active': True},
            'webserver_apache': {'installed': False, 'active': False},
            'db_mariadb': {'installed': True, 'active': True},
            'db_postgresql': {'installed': True, 'active': True},
            'mail_postfix': {'installed': True, 'active': True},
            'ftp_pureftpd': {'installed': True, 'active': True},
        }
        q_off = QueryDict('webserver_choice=nginx&default_php=8.3&enable_phpmyadmin=1&enable_pgadmin4=1')
        _, _, opts_off = _prepare_wizard_setup(q_off, stack, mark_completed=False)
        self.assertFalse(opts_off['enable_phpmyadmin'])
        self.assertFalse(opts_off['enable_pgadmin4'])

        q_on = QueryDict('webserver_choice=nginx&default_php=8.3&enable_mariadb=1&enable_postgresql=1&enable_phpmyadmin=1&enable_pgadmin4=1')
        _, _, opts_on = _prepare_wizard_setup(q_on, stack, mark_completed=False)
        self.assertTrue(opts_on['enable_phpmyadmin'])
        self.assertTrue(opts_on['enable_pgadmin4'])

    def test_wizard_mariadb_tuning_follows_mariadb_selection(self):
        """MariaDB tuning never runs when MariaDB was not selected in the wizard."""
        from django.http import QueryDict
        stack = {
            'webserver_nginx': {'installed': True, 'active': True},
            'webserver_apache': {'installed': False, 'active': False},
            'webserver_openlitespeed': {'installed': False, 'active': False},
            'db_mariadb': {'installed': True, 'active': True},
            'db_postgresql': {'installed': False, 'active': False},
            'mail_postfix': {'installed': False, 'active': False},
            'ftp_pureftpd': {'installed': False, 'active': False},
        }
        q_off = QueryDict('webserver_choice=nginx&default_php=8.3&tune_mariadb=1')
        _, _, opts_off = _prepare_wizard_setup(q_off, stack, mark_completed=False)
        self.assertFalse(opts_off['tune_mariadb'])

        q_on = QueryDict('webserver_choice=nginx&default_php=8.3&enable_mariadb=1&tune_mariadb=1')
        _, _, opts_on = _prepare_wizard_setup(q_on, stack, mark_completed=False)
        self.assertTrue(opts_on['tune_mariadb'])

    def test_wizard_db_tools_hidden_and_bound_to_db_selection(self):
        """Wizard binds phpMyAdmin/pgAdmin 4 as hidden inputs synced to MariaDB/PostgreSQL selection."""
        c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
        resp = c_adm.get('/wizards/', **adm_extra)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, '<input type="hidden" name="enable_phpmyadmin" value="1" :value="mariadb ? \'1\' : \'0\'">', html=False)
        self.assertContains(resp, '<input type="hidden" name="enable_pgadmin4" value="0" :value="postgresql ? \'1\' : \'0\'">', html=False)
        self.assertNotContains(resp, 'Install phpMyAdmin (/phpmyadmin/)')
        self.assertNotContains(resp, 'Install pgAdmin 4 (/pgadmin4/)')

    def test_wizard_stream_cmd_apt_lock_and_db_fallback_install(self):
        """Wizard _stream_cmd passes DPkg::Lock::Timeout and retries missing DB engines before tools."""
        from apps.admin.views import _stream_cmd

        class _FakeStdout:
            def __init__(self, lines):
                self._it = iter(lines)
            def readline(self):
                return next(self._it, '')
            def close(self):
                pass

        p1 = MagicMock()
        p1.stdout = _FakeStdout(['E: dpkg was interrupted, you must manually run dpkg --configure -a\n'])
        p1.wait.return_value = 100
        p2 = MagicMock()
        p2.stdout = _FakeStdout(['Setting up mariadb-server...\n'])
        p2.wait.return_value = 0

        with patch('apps.admin.views.os.geteuid', return_value=0), \
             patch('apps.admin.views.subprocess.Popen', side_effect=[p1, p2]) as mock_popen, \
             patch('apps.admin.views.subprocess.run') as mock_run:
            out = list(_stream_cmd(['apt-get', 'install', '-y', 'mariadb-server']))
            self.assertIn('>> Recovering interrupted dpkg state...', out)
            self.assertIn('Setting up mariadb-server...', out)
            self.assertFalse(any(l.startswith('>> [ERROR]') for l in out))
            cmd_used = mock_popen.call_args_list[0].args[0]
            self.assertIn('DPkg::Lock::Timeout=120', ' '.join(cmd_used))
            mock_run.assert_called_once()

        c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
        stack_mock = {
            'webserver_nginx': {'installed': True, 'active': True},
            'webserver_apache': {'installed': False, 'active': False},
            'db_mariadb': {'installed': False, 'active': False},
            'db_postgresql': {'installed': False, 'active': False},
            'mail_postfix': {'installed': True, 'active': True},
            'ftp_pureftpd': {'installed': True, 'active': True},
        }
        stream_calls = []
        def _fake_stream(cmd_args):
            stream_calls.append(list(cmd_args))
            return iter(['>> OK'])

        with patch('apps.admin.views.get_server_stack_status', return_value=stack_mock), \
             patch('apps.admin.views._stream_cmd', side_effect=_fake_stream), \
             patch('apps.admin.views._run_privileged', return_value=MagicMock(returncode=0)), \
             patch('services.webserver.manager._has_sudo', return_value=True), \
             patch('services.database.is_mariadb_installed', return_value=False), \
             patch('services.database.is_postgresql_installed', return_value=False), \
             patch('services.database.install_phpmyadmin', return_value={'success': True}) as pma_mock, \
             patch('services.database.install_pgadmin4', return_value={'success': True, 'email': 'dbadmin@local.test'}) as pg4_mock:
            prov = c_adm.post('/wizards/provision/', {
                'server_hostname': 'host.example.com',
                'webserver_choice': 'nginx',
                'default_php': '8.3',
                'enable_mariadb': '1',
                'enable_postgresql': '1',
                'enable_phpmyadmin': '1',
                'enable_pgadmin4': '1',
            }, **adm_extra)
            body = b''.join(prov.streaming_content).decode()
            self.assertIn(['apt-get', 'install', '-y', 'mariadb-server', 'mariadb-client'], stream_calls)
            self.assertIn(['apt-get', 'install', '-y', 'postgresql', 'postgresql-contrib'], stream_calls)
            self.assertTrue(pma_mock.called)
            self.assertTrue(pg4_mock.called)
            self.assertIn('phpMyAdmin configured at /phpmyadmin/', body)
            self.assertIn('pgAdmin 4 configured at /pgadmin4/', body)

    def test_wizard_stream_survives_service_timeout_and_tool_exceptions(self):
        """Wizard SSE stream handles TimeoutExpired on service start and exceptions in DB tool setup."""
        import subprocess
        c_adm, adm_extra = self._login('dbadmin', '/login/', '2087')
        stack_mock = {
            'webserver_nginx': {'installed': True, 'active': True},
            'webserver_apache': {'installed': False, 'active': False},
            'db_mariadb': {'installed': True, 'active': True},
            'db_postgresql': {'installed': True, 'active': True},
            'mail_postfix': {'installed': False, 'active': False},
            'ftp_pureftpd': {'installed': True, 'active': True},
        }
        def _priv_side_effect(cmd_args, timeout=10):
            if 'opendkim' in cmd_args:
                raise subprocess.TimeoutExpired(cmd_args, timeout)
            return MagicMock(returncode=0)

        with patch('apps.admin.views.get_server_stack_status', return_value=stack_mock), \
             patch('apps.admin.views.shutil.which', return_value=None), \
             patch('apps.admin.views._stream_cmd', return_value=iter(['>> OK'])), \
             patch('apps.admin.views._run_privileged', side_effect=_priv_side_effect), \
             patch('services.mail.configure_mail_stack', return_value={'success': True}), \
             patch('services.database.install_phpmyadmin', side_effect=RuntimeError('boom pma')), \
             patch('services.database.install_pgadmin4', side_effect=RuntimeError('boom pg4')):
            prov = c_adm.post('/wizards/provision/', {
                'server_hostname': 'host.example.com',
                'webserver_choice': 'nginx',
                'default_php': '8.3',
                'enable_mariadb': '1',
                'enable_postgresql': '1',
                'enable_phpmyadmin': '1',
                'enable_pgadmin4': '1',
                'enable_mail': '1',
                'enable_dkim': '1',
            }, **adm_extra)
            body = b''.join(prov.streaming_content).decode()
            self.assertIn('Service dovecot: ACTIVE', body)
            self.assertIn('Service opendkim: FAILED', body)
            self.assertIn('phpMyAdmin skipped: boom pma', body)
            self.assertIn('pgAdmin 4 skipped: boom pg4', body)
            self.assertIn('"status": "complete"', body)

    def test_same_origin_db_tool_proxy_requires_auth_and_preserves_port_and_cookies(self):
        """Proxy requires panel auth, preserves panel origin/port in Location, and forwards Set-Cookie."""
        unauth = Client().get('/phpmyadmin/', SERVER_PORT='12087')
        self.assertEqual(unauth.status_code, 302)

        with tempfile.TemporaryDirectory() as tmpdir:
            pma_dir = Path(tmpdir) / 'phpmyadmin'
            pma_dir.mkdir()
            (pma_dir / 'index.php').write_text('<?php echo 1;')

            c_adm, adm_extra = self._login('dbadmin', '/login/', '12087')

            class _FakeHeaders(list):
                def get_all(self, name):
                    return [v for k, v in self if k.lower() == name.lower()]

            fake_hdrs = _FakeHeaders([
                ('Content-Type', 'text/html; charset=utf-8'),
                ('Location', 'http://127.0.0.1:8090/phpmyadmin/index.php?route=/'),
                ('Set-Cookie', 'phpMyAdmin=sess123; path=/phpmyadmin/; HttpOnly'),
                ('Set-Cookie', 'pma_lang=en; path=/phpmyadmin/'),
            ])
            fake_resp = MagicMock()
            fake_resp.status = 302
            fake_resp.read.return_value = b''
            fake_resp.getheaders.return_value = fake_hdrs
            fake_resp.headers = fake_hdrs

            fake_conn = MagicMock()
            fake_conn.getresponse.return_value = fake_resp

            with patch.dict(os.environ, {'W3PANEL_PHPMYADMIN_DIR': str(pma_dir)}), \
                 patch('services.database.manager.is_mariadb_installed', return_value=True), \
                 patch('services.database.manager.ensure_db_admin_webserver_configured', return_value={'success': True}), \
                 patch('services.database.manager.http.client.HTTPConnection', return_value=fake_conn):
                resp = c_adm.get('/phpmyadmin/', **adm_extra)
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp['Location'], '/phpmyadmin/index.php?route=/')
                self.assertEqual(resp.cookies['phpMyAdmin'].value, 'sess123')
                self.assertEqual(resp.cookies['pma_lang'].value, 'en')

            # Verify pgAdmin 4 proxy forwards X-pgA-CSRFToken, Referer, Origin, and X-Script-Name
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            sysd_dir = Path(tmpdir) / 'systemd'
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            sysd_dir.mkdir()
            (sysd_dir / 'pgadmin4.service').write_text('[Service]\n')
            pg_resp = MagicMock(
                status=200,
                headers=_FakeHeaders([('Content-Type', 'application/json')]),
            )
            pg_resp.read.return_value = b'{"ok":true}'
            pg_resp.getheaders.return_value = pg_resp.headers
            pg_conn = MagicMock()
            pg_conn.getresponse.return_value = pg_resp
            with patch.dict(os.environ, {'W3PANEL_PGADMIN4_DIR': str(pg4_dir), 'W3PANEL_SYSTEMD_DIR': str(sysd_dir)}), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True), \
                 patch('services.database.manager.http.client.HTTPConnection', return_value=pg_conn):
                pref = c_adm.get(
                    '/pgadmin4/preferences/get_all',
                    HTTP_X_PGA_CSRFTOKEN='pga_tok_1',
                    HTTP_REFERER='http://testserver:12087/pgadmin4/browser/',
                    HTTP_ORIGIN='http://testserver:12087',
                    **adm_extra,
                )
                self.assertEqual(pref.status_code, 200)
                fwd = pg_conn.request.call_args.kwargs['headers']
                self.assertEqual(fwd['X-Script-Name'], '/pgadmin4')
                self.assertEqual(fwd['X-pgA-CSRFToken'], 'pga_tok_1')
                self.assertEqual(fwd['Referer'], 'http://testserver:12087/pgadmin4/browser/')
                self.assertEqual(fwd['Origin'], 'http://testserver:12087')
                self.assertIn('X-Forwarded-For', fwd)

    def test_phpmyadmin_signon_provisioning_scoping_and_php_syntax(self):
        """phpMyAdmin SSO provisions admin vs tenant-scoped SQL grants, writes valid PHP, and sets W3PanelPMASignon."""
        import shutil
        import subprocess as real_subproc
        from packages.core.models import Database
        from services.database.manager import ensure_phpmyadmin_signon_configured, provision_phpmyadmin_sso_credentials

        other = User.objects.create_user('otherpma', 'otherpma@local.test', 'Pass123!', role='user')
        Database.objects.create(owner=self.user, name='dbuser_app', db_type='mariadb', db_user='dbuser_u')
        Database.objects.create(owner=other, name='otherpma_secret', db_type='mariadb', db_user='otherpma_u')

        with tempfile.TemporaryDirectory() as tmpdir:
            pma_dir = Path(tmpdir) / 'phpmyadmin'
            conf_dir = Path(tmpdir) / 'conf'
            pma_dir.mkdir()
            (conf_dir / 'conf.d').mkdir(parents=True)
            (pma_dir / 'index.php').write_text('<?php echo 1;')

            env = {
                'W3PANEL_PHPMYADMIN_DIR': str(pma_dir),
                'W3PANEL_PHPMYADMIN_CONF_DIR': str(conf_dir),
            }
            with patch.dict(os.environ, env), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.database.manager.is_mariadb_installed', return_value=True):
                self.assertTrue(ensure_phpmyadmin_signon_configured())
                conf_php = conf_dir / 'conf.d' / '99-w3panel.php'
                signon_php = pma_dir / 'w3p-signon.php'
                self.assertTrue(conf_php.exists())
                self.assertTrue(signon_php.exists())
                self.assertIn('W3PanelPMASignon', conf_php.read_text())
                self.assertIn("$cfg['ShowCreateDb'] = false;", conf_php.read_text())
                self.assertIn("$cfg['AllowUserDropDatabase'] = false;", conf_php.read_text())
                self.assertIn("$cfg['ShowChgPassword'] = false;", conf_php.read_text())
                self.assertIn('PMA_single_signon_user', signon_php.read_text())

                if shutil.which('php'):
                    for pf in (conf_php, signon_php):
                        lint = real_subproc.run(['php', '-l', str(pf)], capture_output=True, text=True)
                        self.assertEqual(lint.returncode, 0, lint.stderr)

                with patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')) as mock_sql:
                    adm_cred = provision_phpmyadmin_sso_credentials(self.admin)
                    self.assertTrue(adm_cred['success'])
                    self.assertEqual(adm_cred['db_user'], 'w3p_admin_pma')
                    adm_sql = mock_sql.call_args.args[0][-1]
                    self.assertIn('ON *.* TO', adm_sql)

                with patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')) as mock_sql:
                    usr_cred = provision_phpmyadmin_sso_credentials(self.user)
                    self.assertTrue(usr_cred['success'])
                    self.assertEqual(usr_cred['db_user'], 'dbuser_pma')
                    usr_sql = mock_sql.call_args.args[0][-1]
                    self.assertIn('ON `dbuser_app`.* TO', usr_sql)
                    self.assertNotIn('otherpma_secret', usr_sql)
                    self.assertNotIn('*.*', usr_sql)

                # Launch flow forwards W3PanelPMASignon cookie onto /phpmyadmin/ redirect
                c_adm, adm_extra = self._login('dbadmin', '/login/', '12087')

                class _FakeHeaders(list):
                    def get_all(self, name):
                        return [v for k, v in self if k.lower() == name.lower()]

                signon_hdrs = _FakeHeaders([('Set-Cookie', 'W3PanelPMASignon=phpsess999; path=/phpmyadmin; HttpOnly; SameSite=Lax')])
                signon_resp = MagicMock(status=200, headers=signon_hdrs)
                signon_resp.read.return_value = b'{"success":true}'
                fake_conn = MagicMock()
                fake_conn.getresponse.return_value = signon_resp

                with patch('services.database.manager.ensure_db_admin_webserver_configured', return_value={'success': True}), \
                     patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')), \
                     patch('services.database.manager.http.client.HTTPConnection', return_value=fake_conn):
                    launch = c_adm.get('/services/db-tool/phpmyadmin/', **adm_extra)
                    self.assertEqual(launch.status_code, 302)
                    self.assertEqual(launch.url, '/phpmyadmin/')
                    self.assertEqual(launch.cookies['W3PanelPMASignon'].value, 'phpsess999')

    def test_pgadmin4_sso_provisioning_scoping_and_launch(self):
        """pgAdmin 4 SSO provisions scoped accounts/servers without CLI secrets and forwards session cookies."""
        from packages.core.models import Database
        from services.database.manager import provision_pgadmin4_sso_credentials

        other = User.objects.create_user('otherpg', 'otherpg@local.test', 'Pass123!', role='user')
        Database.objects.create(owner=self.user, name='pguser_app', db_type='postgresql', db_user='pguser_u')
        Database.objects.create(owner=other, name='otherpg_secret', db_type='postgresql', db_user='otherpg_u')

        with tempfile.TemporaryDirectory() as tmpdir:
            pg4_dir = Path(tmpdir) / 'pgadmin4'
            sysd_dir = Path(tmpdir) / 'systemd'
            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'venv' / 'bin').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            (pg4_dir / 'web' / 'setup.py').write_text('# stub')
            (pg4_dir / 'venv' / 'bin' / 'python').write_text('#!/bin/sh\n')
            sysd_dir.mkdir()
            (sysd_dir / 'pgadmin4.service').write_text('[Service]\nExecStart=/usr/pgadmin4/venv/bin/gunicorn --bind 127.0.0.1:5050 pgAdmin4:app\n')

            env = {
                'W3PANEL_PGADMIN4_DIR': str(pg4_dir),
                'W3PANEL_SYSTEMD_DIR': str(sysd_dir),
            }
            with patch.dict(os.environ, env), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True):
                captured_scripts = []

                def _fake_subproc_run(cmd, **kwargs):
                    for part in cmd:
                        if isinstance(part, str) and part.endswith('.py') and Path(part).exists():
                            captured_scripts.append(Path(part).read_text())
                    return MagicMock(returncode=0, stdout='', stderr='')

                with patch('services.database.manager.subprocess.run', side_effect=_fake_subproc_run) as mock_run:
                    adm_cred = provision_pgadmin4_sso_credentials(self.admin)
                    self.assertTrue(adm_cred['success'])
                    # Special-use .test/.local domains map to localhost.localdomain for pgAdmin email_validator
                    self.assertEqual(adm_cred['email'], 'admin@localhost.localdomain')
                    self.assertEqual(adm_cred['db_user'], 'w3p_admin_pg4')
                    real_admin = User.objects.create_user('realadm', 'realadm@example.com', 'Pass123!', role='admin')
                    real_cred = provision_pgadmin4_sso_credentials(real_admin)
                    self.assertTrue(real_cred['success'])
                    self.assertEqual(real_cred['email'], 'realadm@example.com')
                    for c_obj in mock_run.call_args_list:
                        cmd_str = ' '.join(str(x) for x in c_obj.args[0])
                        self.assertNotIn(adm_cred['password'], cmd_str)
                    self.assertIn('SUPERUSER', ' '.join(str(x) for c in mock_run.call_args_list for x in c.args[0]))

                captured_scripts.clear()
                with patch('services.database.manager.subprocess.run', side_effect=_fake_subproc_run) as mock_run:
                    usr_cred = provision_pgadmin4_sso_credentials(self.user)
                    self.assertTrue(usr_cred['success'])
                    self.assertEqual(usr_cred['email'], 'dbuser@w3panel.localdomain')
                    self.assertEqual(usr_cred['db_user'], 'dbuser_pg4')
                    self.assertEqual(len(captured_scripts), 1)
                    self.assertIn('pguser_app', captured_scripts[0])
                    self.assertNotIn('otherpg_secret', captured_scripts[0])
                    self.assertNotIn('SUPERUSER', ' '.join(str(x) for c in mock_run.call_args_list for x in c.args[0]))

                # Launch flow GETs /pgadmin4/login for CSRF token, POSTs /pgadmin4/authenticate/login, and forwards pga4_session
                c_adm, adm_extra = self._login('dbadmin', '/login/', '12087')

                class _FakeHeaders(list):
                    def get_all(self, name):
                        return [v for k, v in self if k.lower() == name.lower()]
                    def get(self, name, default=None):
                        vals = self.get_all(name)
                        return vals[0] if vals else default

                login_get_resp = MagicMock(
                    status=200,
                    headers=_FakeHeaders([('Set-Cookie', 'pga4_session=init_tok; Path=/pgadmin4; HttpOnly; SameSite=Lax')]),
                )
                login_get_resp.read.return_value = (
                    b'<script>window.renderSecurityPage({&#34;loginUrl&#34;: &#34;/pgadmin4/authenticate/login&#34;, '
                    b'&#34;csrfToken&#34;: &#34;csrf_xyz_123&#34;});</script>'
                )

                login_post_resp = MagicMock(
                    status=302,
                    headers=_FakeHeaders([
                        ('Location', '/pgadmin4'),
                        ('Set-Cookie', 'pga4_session=authed_pg4_999; Path=/pgadmin4; HttpOnly; SameSite=Lax'),
                    ]),
                )
                login_post_resp.read.return_value = b''
                verify_resp = MagicMock(status=200, headers=_FakeHeaders([]))
                verify_resp.read.return_value = b''

                fake_conn = MagicMock()
                fake_conn.getresponse.side_effect = [login_get_resp, login_post_resp, verify_resp]

                with patch('services.database.manager.ensure_db_admin_webserver_configured', return_value={'success': True}), \
                     patch('services.database.manager.ensure_pgadmin4_service_ready', return_value={'success': True}), \
                     patch('services.database.manager.provision_pgadmin4_sso_credentials', return_value={'success': True, 'email': 'dbadmin@local.test', 'password': 'pw', 'db_user': 'w3p_admin_pg4'}), \
                     patch('services.database.manager.http.client.HTTPConnection', return_value=fake_conn):
                    launch = c_adm.get(
                        '/services/db-tool/pgadmin4/',
                        HTTP_USER_AGENT='Mozilla/5.0 W3Test',
                        HTTP_ACCEPT_LANGUAGE='en-US,en;q=0.9',
                        REMOTE_ADDR='203.0.113.10',
                        **adm_extra,
                    )
                    self.assertEqual(launch.status_code, 302)
                    self.assertEqual(launch.url, '/pgadmin4/')
                    self.assertEqual(launch.cookies['pga4_session'].value, 'authed_pg4_999')
                    req_calls = fake_conn.request.call_args_list
                    self.assertEqual(req_calls[0].args[0], 'GET')
                    self.assertEqual(req_calls[0].args[1], '/pgadmin4/login')
                    self.assertEqual(req_calls[0].kwargs['headers']['User-Agent'], 'Mozilla/5.0 W3Test')
                    self.assertEqual(req_calls[0].kwargs['headers']['Accept-Language'], 'en-US,en;q=0.9')
                    self.assertEqual(req_calls[0].kwargs['headers']['X-Real-IP'], '203.0.113.10')
                    self.assertEqual(req_calls[0].kwargs['headers']['X-Forwarded-For'], '203.0.113.10')
                    self.assertEqual(req_calls[1].args[0], 'POST')
                    self.assertEqual(req_calls[1].args[1], '/pgadmin4/authenticate/login')
                    self.assertEqual(req_calls[1].kwargs['headers']['User-Agent'], 'Mozilla/5.0 W3Test')
                    self.assertEqual(req_calls[1].kwargs['headers']['X-Forwarded-For'], '203.0.113.10')
                    self.assertEqual(req_calls[1].kwargs['headers']['X-CSRFToken'], 'csrf_xyz_123')
                    self.assertEqual(req_calls[1].kwargs['headers']['X-pgA-CSRFToken'], 'csrf_xyz_123')
                    self.assertIn(b'csrf_token=csrf_xyz_123', req_calls[1].kwargs['body'])
                    self.assertIn(b'internal_button=Login', req_calls[1].kwargs['body'])
                    self.assertEqual(req_calls[2].args[0], 'GET')
                    self.assertEqual(req_calls[2].args[1], '/pgadmin4/browser/')

                    # Failed pgAdmin login redirects to /pgadmin4 (SCRIPT_NAME) and must NOT set pga4_session
                    c_adm.cookies.pop('pga4_session', None)
                    fail_post_resp = MagicMock(
                        status=302,
                        headers=_FakeHeaders([
                            ('Location', '/pgadmin4'),
                            ('Set-Cookie', 'pga4_session=unauthed_fail_111; Path=/pgadmin4; HttpOnly; SameSite=Lax'),
                        ]),
                    )
                    fail_post_resp.read.return_value = b''
                    fail_verify_resp = MagicMock(
                        status=302,
                        headers=_FakeHeaders([('Location', '/pgadmin4/login?next=/pgadmin4/browser/')]),
                    )
                    fail_verify_resp.read.return_value = b''
                    fail_diag_resp = MagicMock(status=200, headers=_FakeHeaders([]))
                    fail_diag_resp.read.return_value = b'{"messages": [["Warning", "Email/Username is not valid"]]}'
                    fake_conn.getresponse.side_effect = [login_get_resp, fail_post_resp, fail_verify_resp, fail_diag_resp]
                    failed_launch = c_adm.get('/services/db-tool/pgadmin4/', **adm_extra)
                    self.assertEqual(failed_launch.status_code, 302)
                    self.assertNotIn('pga4_session', failed_launch.cookies)

                # Verify configure_pgadmin4_runtime disables ENHANCED_COOKIE_PROTECTION and enables PROXY_X_FOR_COUNT
                from services.database.manager import configure_pgadmin4_runtime
                with patch('services.database.manager.subprocess.run', return_value=MagicMock(returncode=0, stdout='', stderr='')), \
                     patch('services.database.manager.configure_db_admin_webserver', return_value={'success': True}):
                    cfg = configure_pgadmin4_runtime(admin_email='dbadmin@local.test', admin_password='pw')
                    self.assertTrue(cfg['success'])
                    cfg_text = (pg4_dir / 'web' / 'config_local.py').read_text()
                    self.assertIn('ENHANCED_COOKIE_PROTECTION = False', cfg_text)
                    self.assertIn('PROXY_X_FOR_COUNT = 1', cfg_text)

    def test_phpmyadmin_zip_install_signon_and_uninstall(self):
        """phpMyAdmin ZIP installer flattens archive, blocks traversal/symlinks, writes 32-byte blowfish_secret, and uninstalls cleanly."""
        import re as real_re
        import shutil
        import subprocess as real_subproc
        import zipfile
        from services.database.manager import ensure_phpmyadmin_signon_configured

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pma_dir = root / 'pma'
            pg4_dir = root / 'pgadmin4'
            sysd_dir = root / 'systemd'
            sites_avail = root / 'sites-avail'
            sites_en = root / 'sites-enabled'
            zip_file = root / 'phpMyAdmin-5.2.3-all-languages.zip'

            (pg4_dir / 'web').mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            sysd_dir.mkdir()
            (sysd_dir / 'pgadmin4.service').write_text('[Service]\n')
            sites_avail.mkdir()
            sites_en.mkdir()

            with zipfile.ZipFile(zip_file, 'w') as zf:
                zf.writestr('phpMyAdmin-5.2.3-all-languages/index.php', '<?php echo "pma";')
                zf.writestr('phpMyAdmin-5.2.3-all-languages/libraries/common.inc.php', '<?php')
                zf.writestr('../zipslip_evil.txt', 'bad')
                sym = zipfile.ZipInfo('phpMyAdmin-5.2.3-all-languages/evil_link')
                sym.create_system = 3
                sym.external_attr = 0o120777 << 16
                zf.writestr(sym, '/etc/passwd')

            env = {
                'W3PANEL_PHPMYADMIN_DIR': str(pma_dir),
                'W3PANEL_PHPMYADMIN_ZIP': str(zip_file),
                'W3PANEL_PGADMIN4_DIR': str(pg4_dir),
                'W3PANEL_SYSTEMD_DIR': str(sysd_dir),
                'W3PANEL_NGINX_SITES_DIR': str(sites_avail),
                'W3PANEL_NGINX_ENABLED_DIR': str(sites_en),
            }
            with patch.dict(os.environ, env), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.database.manager.os.geteuid', return_value=1000), \
                 patch('services.database.manager.is_mariadb_installed', return_value=True), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True), \
                 patch('services.database.manager.shutil.which', return_value=None):
                res = install_phpmyadmin()
                self.assertTrue(res['success'], res)
                self.assertTrue((pma_dir / 'index.php').exists())
                self.assertEqual(pma_dir.stat().st_mode & 0o777, 0o755)
                self.assertTrue((pma_dir / 'libraries' / 'common.inc.php').exists())
                self.assertTrue((pma_dir / 'tmp').is_dir())
                self.assertFalse((pma_dir / 'phpMyAdmin-5.2.3-all-languages').exists())
                self.assertFalse((root / 'zipslip_evil.txt').exists())
                self.assertFalse((pma_dir / 'evil_link').exists())

                cfg_inc = pma_dir / 'config.inc.php'
                signon_php = pma_dir / 'w3p-signon.php'
                self.assertTrue(cfg_inc.exists())
                self.assertTrue(signon_php.exists())
                cfg_txt = cfg_inc.read_text()
                self.assertIn("$cfg['ShowCreateDb'] = false;", cfg_txt)
                self.assertIn("$cfg['AllowUserDropDatabase'] = false;", cfg_txt)
                self.assertIn("$cfg['ShowChgPassword'] = false;", cfg_txt)
                m = real_re.search(r"\$cfg\['blowfish_secret'\]\s*=\s*'([^']+)';", cfg_txt)
                self.assertIsNotNone(m)
                self.assertEqual(len(m.group(1).encode('utf-8')), 32)

                # Re-running signon setup preserves blowfish_secret
                self.assertTrue(ensure_phpmyadmin_signon_configured())
                m2 = real_re.search(r"\$cfg\['blowfish_secret'\]\s*=\s*'([^']+)';", cfg_inc.read_text())
                self.assertEqual(m2.group(1), m.group(1))

                if shutil.which('php'):
                    for pf in (cfg_inc, signon_php):
                        lint = real_subproc.run(['php', '-l', str(pf)], capture_output=True, text=True)
                        self.assertEqual(lint.returncode, 0, lint.stderr)

                conf_txt = (sites_avail / 'w3panel-dbtools.conf').read_text()
                self.assertIn('location ^~ /phpmyadmin', conf_txt)
                self.assertIn('location ^~ /pgadmin4/', conf_txt)

                # Uninstall removes phpMyAdmin while keeping pgAdmin 4 nginx route
                un_res = uninstall_phpmyadmin()
                self.assertTrue(un_res['success'])
                self.assertFalse(pma_dir.exists())
                conf_after = (sites_avail / 'w3panel-dbtools.conf').read_text()
                self.assertNotIn('location ^~ /phpmyadmin', conf_after)
                self.assertIn('location ^~ /pgadmin4/', conf_after)

    def test_pgadmin4_static_direct_gzip_etag_and_proxy_compression_forwarding(self):
        """pgAdmin 4 static assets are served directly with gzip/ETag/304, and proxy forwards Accept-Encoding/Content-Encoding."""
        import gzip
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pg4_dir = root / 'pgadmin4'
            sysd_dir = root / 'systemd'
            static_js = pg4_dir / 'web' / 'pgadmin' / 'static' / 'js' / 'generated'
            static_js.mkdir(parents=True)
            (pg4_dir / 'web' / 'pgAdmin4.py').write_text('# stub')
            bundle_payload = ('console.log("pgadmin4");\n' * 100).encode('utf-8')
            (static_js / 'app.bundle.js').write_bytes(bundle_payload)
            (root / 'secret.txt').write_text('outside-static')
            sysd_dir.mkdir()
            (sysd_dir / 'pgadmin4.service').write_text('[Service]\n')

            c_adm, adm_extra = self._login('dbadmin', '/login/', '12087')

            with patch.dict(os.environ, {'W3PANEL_PGADMIN4_DIR': str(pg4_dir), 'W3PANEL_SYSTEMD_DIR': str(sysd_dir)}), \
                 patch('services.database.manager.is_postgresql_installed', return_value=True), \
                 patch('services.database.manager.http.client.HTTPConnection') as mock_http:
                r_js = c_adm.get(
                    '/pgadmin4/static/js/generated/app.bundle.js',
                    HTTP_ACCEPT_ENCODING='gzip, deflate, br',
                    **adm_extra,
                )
                self.assertEqual(r_js.status_code, 200)
                self.assertEqual(r_js['Content-Encoding'], 'gzip')
                self.assertIn('max-age=86400', r_js['Cache-Control'])
                self.assertEqual(gzip.decompress(r_js.content), bundle_payload)
                mock_http.assert_not_called()

                etag = r_js['ETag']
                r_304 = c_adm.get(
                    '/pgadmin4/static/js/generated/app.bundle.js',
                    HTTP_IF_NONE_MATCH=etag,
                    **adm_extra,
                )
                self.assertEqual(r_304.status_code, 304)
                mock_http.assert_not_called()

                # Traversal must not read outside static root; falls through to upstream (which returns 404/502)
                mock_http.side_effect = ConnectionRefusedError('no backend')
                r_trav = c_adm.get('/pgadmin4/static/../../../secret.txt', **adm_extra)
                self.assertNotIn(b'outside-static', r_trav.content)

                # Dynamic API responses forward Accept-Encoding and preserve Content-Encoding
                class _FakeHeaders(list):
                    def get_all(self, name):
                        return [v for k, v in self if k.lower() == name.lower()]

                gz_json = gzip.compress(b'{"prefs":true}')
                api_resp = MagicMock(
                    status=200,
                    headers=_FakeHeaders([('Content-Type', 'application/json'), ('Content-Encoding', 'gzip')]),
                )
                api_resp.read.return_value = gz_json
                api_resp.getheaders.return_value = api_resp.headers
                api_conn = MagicMock()
                api_conn.getresponse.return_value = api_resp
                mock_http.side_effect = None
                mock_http.return_value = api_conn

                r_api = c_adm.get('/pgadmin4/preferences/get_all', HTTP_ACCEPT_ENCODING='gzip, br', **adm_extra)
                self.assertEqual(r_api.status_code, 200)
                self.assertEqual(r_api['Content-Encoding'], 'gzip')
                self.assertEqual(r_api.content, gz_json)
                self.assertEqual(api_conn.request.call_args.kwargs['headers']['Accept-Encoding'], 'gzip, br')
