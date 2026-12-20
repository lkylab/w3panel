"""Isolated security & panel hardening tests for Host Panel, User Panel, Services, and Middleware."""

import json
import os
import re
import tempfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

import pyotp
from django.test import TestCase, Client

from packages.core.models import (
    CronJob,
    DNSRecord,
    Database,
    FTPAccount,
    Package,
    SystemSetting,
    User,
    Website,
)
from services.cron.manager import is_valid_cron_command, is_valid_cron_schedule, sync_cron_jobs
from services.database.manager import _validate_db_identifier, create_database, delete_database_user


class HostAndUserPanelHardeningTests(TestCase):
    def setUp(self):
        self.pkg = Package.objects.create(
            name='Limited Plan',
            disk_limit_mb=5000,
            bandwidth_limit_gb=50,
            websites_limit=1,
            databases_limit=1,
            ftp_limit=1,
        )
        self.admin = User.objects.create_user('secadmin', 'secadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user(
            'sectenant',
            'sectenant@local.test',
            'Pass123!',
            role='user',
            package=self.pkg,
        )
        self.other_tenant = User.objects.create_user(
            'otheruser',
            'other@local.test',
            'Pass123!',
            role='user',
            package=self.pkg,
        )
        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('webserver_choice', 'nginx')
        self.client = Client()

    def _login(self, username, password='Pass123!', url='/login/', port='2087'):
        client = Client()
        resp = client.post(url, {'username': username, 'password': password}, SERVER_PORT=port)
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': port}

    # ------------------------------------------------------------------
    # 1. Middleware Authentication & Role Isolation
    # ------------------------------------------------------------------

    def test_unauthenticated_redirect_on_default_port(self):
        """Non-2087/2083 proxy/HTTP ports still enforce login on protected panel routes."""
        resp_admin = self.client.get('/dashboard/', SERVER_PORT='80')
        self.assertEqual(resp_admin.status_code, 302)
        self.assertIn('/login/', resp_admin.url)

        resp_user = self.client.get('/user/websites/', SERVER_PORT='80')
        self.assertEqual(resp_user.status_code, 302)
        self.assertIn('/user/login/', resp_user.url)

    def test_tenant_blocked_from_host_panel_routes(self):
        """role='user' cannot reach Host Panel routes regardless of SERVER_PORT."""
        c, extra = self._login('sectenant', url='/user/login/', port='80')
        for path in ('/dashboard/', '/users/', '/settings/', '/terminal/'):
            resp = c.get(path, **extra)
            self.assertEqual(resp.status_code, 302)
            self.assertIn('/user/', resp.url)

    def test_reseller_route_and_non_admin_mutation_blocked(self):
        """Removed /resellers/ route is unavailable and non-admins cannot mutate users on Host Panel."""
        c, extra = self._login('sectenant', url='/user/login/', port='80')

        for restricted in ('/administrators/', '/settings/', '/security/firewall/', '/migration/', '/terminal/', '/resellers/'):
            resp = c.get(restricted, **extra)
            self.assertEqual(resp.status_code, 302, f'{restricted} should redirect non-admin')
            self.assertIn('/user/', resp.url)

        for forbidden_target in (self.admin.id, self.other_tenant.id):
            resp = c.post(f'/users/{forbidden_target}/edit/', {'email': 'pwn@evil.test'}, **extra)
            self.assertEqual(resp.status_code, 302)
            resp_toggle = c.post(f'/users/{forbidden_target}/toggle-status/', **extra)
            self.assertEqual(resp_toggle.status_code, 302)
            resp_del = c.post(f'/users/{forbidden_target}/delete/', **extra)
            self.assertEqual(resp_del.status_code, 302)

    # ------------------------------------------------------------------
    # 2. 2FA Setup & Login Enforcement (Host Panel + User Panel)
    # ------------------------------------------------------------------

    def test_admin_2fa_setup_and_login_enforcement(self):
        """Host Panel 2FA init -> confirm -> enforced TOTP check on login."""
        c, extra = self._login('secadmin', url='/login/', port='2087')

        c.post('/security/2fa/', {'action': 'init_setup'}, **extra)
        self.admin.refresh_from_db()
        self.assertTrue(bool(self.admin.otp_secret))
        self.assertFalse(self.admin.is_2fa_enabled)

        # Wrong OTP fails
        c.post('/security/2fa/', {'action': 'confirm_enable', 'otp_code': '000000'}, **extra)
        self.admin.refresh_from_db()
        self.assertFalse(self.admin.is_2fa_enabled)

        # Valid OTP enables 2FA
        valid_code = pyotp.TOTP(self.admin.otp_secret).now()
        c.post('/security/2fa/', {'action': 'confirm_enable', 'otp_code': valid_code}, **extra)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_2fa_enabled)

        # Fresh client verifies login requires 2FA step
        c2 = Client()
        resp_step1 = c2.post('/login/', {'username': 'secadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        self.assertEqual(resp_step1.status_code, 200)
        self.assertContains(resp_step1, 'name="otp_code"')

        # Wrong OTP fails step 2
        resp_bad = c2.post('/login/', {'otp_code': '000000'}, SERVER_PORT='2087')
        self.assertEqual(resp_bad.status_code, 200)
        self.assertEqual(c2.get('/dashboard/', SERVER_PORT='2087').status_code, 302)

        # Valid OTP completes login
        valid_code2 = pyotp.TOTP(self.admin.otp_secret).now()
        resp_ok = c2.post('/login/', {'otp_code': valid_code2}, SERVER_PORT='2087')
        self.assertEqual(resp_ok.status_code, 302)
        self.assertIn('/dashboard/', resp_ok.url)
        self.assertEqual(c2.get('/dashboard/', SERVER_PORT='2087').status_code, 200)

    def test_user_2fa_setup_and_login_enforcement(self):
        """User Panel 2FA init -> confirm -> enforced TOTP check on login."""
        c, extra = self._login('sectenant', url='/user/login/', port='2083')

        c.post('/user/profile/', {'action': 'init_2fa'}, **extra)
        self.tenant.refresh_from_db()
        self.assertTrue(bool(self.tenant.otp_secret))

        valid_code = pyotp.TOTP(self.tenant.otp_secret).now()
        c.post('/user/profile/', {'action': 'confirm_2fa', 'otp_code': valid_code}, **extra)
        self.tenant.refresh_from_db()
        self.assertTrue(self.tenant.is_2fa_enabled)

        c2 = Client()
        resp_step1 = c2.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(resp_step1.status_code, 200)
        self.assertContains(resp_step1, 'name="otp_code"')

        valid_code2 = pyotp.TOTP(self.tenant.otp_secret).now()
        resp_ok = c2.post('/user/login/', {'otp_code': valid_code2}, SERVER_PORT='2083')
        self.assertEqual(resp_ok.status_code, 302)
        self.assertIn('/dashboard/', resp_ok.url)
        self.assertEqual(c2.get('/dashboard/', SERVER_PORT='2083').status_code, 200)

    # ------------------------------------------------------------------
    # 3. Database Manager & User Panel Database Isolation
    # ------------------------------------------------------------------

    def test_database_identifier_validation_blocks_sqli(self):
        self.assertEqual(_validate_db_identifier('app_db_1'), 'app_db_1')
        with self.assertRaises(ValueError):
            _validate_db_identifier('bad; DROP TABLE users;--')
        with self.assertRaises(ValueError):
            _validate_db_identifier("bad`name")

        res_create = create_database('bad;drop', 'user1', 'pass')
        self.assertFalse(res_create['success'])
        res_del = delete_database_user("root' OR '1'='1")
        self.assertFalse(res_del['success'])

    def test_user_databases_ownership_and_limit_enforcement(self):
        """Tenants cannot reset root/other user passwords or exceed databases_limit."""
        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        Database.objects.create(owner=self.tenant, name='sectenant_one', db_type='mariadb', db_user='sectenant_user')
        Database.objects.create(owner=self.other_tenant, name='otheruser_db', db_type='mariadb', db_user='otheruser_u')

        # Limit = 1 already reached
        with patch('services.database.create_database') as mock_create_db:
            c.post('/user/databases/', {'action': 'create_database', 'name': 'seconddb'}, **extra)
            mock_create_db.assert_not_called()
            self.assertEqual(Database.objects.filter(owner=self.tenant).count(), 1)

        # Cross-tenant / root DB user password reset blocked
        with patch('services.database.change_user_password') as mock_chg_pw:
            c.post(
                '/user/databases/',
                {'action': 'change_password', 'db_user': 'root', 'new_password': 'Hacked123!'},
                **extra,
            )
            c.post(
                '/user/databases/',
                {'action': 'change_password', 'db_user': 'otheruser_u', 'new_password': 'Hacked123!'},
                **extra,
            )
            mock_chg_pw.assert_not_called()

        # Grant privileges on unowned DB user blocked
        owned_db = Database.objects.get(owner=self.tenant)
        with patch('services.database.grant_user_privileges') as mock_grant:
            c.post(
                '/user/databases/',
                {'action': 'grant_privileges', 'database_id': owned_db.id, 'db_user': 'otheruser_u'},
                **extra,
            )
            mock_grant.assert_not_called()

    # ------------------------------------------------------------------
    # 4. Website Creation Limit, Domain Validation & VHost Tenant Validation
    # ------------------------------------------------------------------

    def test_user_website_create_limit_and_domain_validation(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')

        # Invalid domain rejected
        with patch('services.webserver.create_vhost') as mock_vhost:
            c.post('/user/websites/create/', {'domain': '../../etc/passwd'}, **extra)
            mock_vhost.assert_not_called()
            self.assertEqual(Website.objects.filter(owner=self.tenant).count(), 0)

        # First valid site succeeds (limit = 1)
        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmpdir}), \
             patch('services.webserver.create_vhost') as mock_vhost:
            c.post('/user/websites/create/', {'domain': 'tenant-one.example.com'}, **extra)
            self.assertEqual(Website.objects.filter(owner=self.tenant).count(), 1)
            self.assertEqual(mock_vhost.call_count, 1)

            # Second valid site blocked by websites_limit=1
            c.post('/user/websites/create/', {'domain': 'tenant-two.example.com'}, **extra)
            self.assertEqual(Website.objects.filter(owner=self.tenant).count(), 1)

    def test_user_website_vhost_sandbox(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        site = Website.objects.create(
            owner=self.tenant,
            domain='sandbox.example.com',
            doc_root='/home/sectenant/public_html/sandbox.example.com',
        )

        dangerous_configs = [
            'server { server_name sandbox.example.com; root /etc; }',
            'server { server_name sandbox.example.com; include /etc/passwd; }',
            'server { server_name *; root /home/sectenant/public_html; }',
            'server { server_name sandbox.example.com; location ~ \\.php$ { fastcgi_pass unix:/run/php/php8.3-fpm-otheruser.sock; } }',
            'server { server_name sandbox.example.com; lua_need_request_body on; }',
        ]
        for bad_cfg in dangerous_configs:
            with patch('services.webserver.save_custom_vhost') as mock_write:
                c.post(
                    f'/user/websites/{site.id}/vhost/',
                    {'action': 'save_vhost', 'vhost_content': bad_cfg},
                    **extra,
                )
                mock_write.assert_not_called()

        valid_cfg = (
            'server {\n'
            '    listen 80;\n'
            '    server_name sandbox.example.com;\n'
            '    root /home/sectenant/public_html/sandbox.example.com;\n'
            '    location / { try_files $uri $uri/ =404; }\n'
            '}\n'
        )
        with patch('services.webserver.save_custom_vhost', return_value={'success': True}) as mock_write:
            c.post(
                f'/user/websites/{site.id}/vhost/',
                {'action': 'save_vhost', 'vhost_content': valid_cfg},
                **extra,
            )
            mock_write.assert_called_once()

    # ------------------------------------------------------------------
    # 5. FTP Traversal + Limits & Cron Injection Validation
    # ------------------------------------------------------------------

    def test_user_ftp_traversal_and_limit_enforcement(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {'W3PANEL_USERS_DIR': tmpdir}), \
             patch('services.ftp.create_ftp_user') as mock_ftp:
            # Traversal outside home directory must be rejected
            c.post('/user/ftp/', {'username': 'evilftp', 'directory': '../../etc'}, **extra)
            mock_ftp.assert_not_called()
            self.assertEqual(FTPAccount.objects.filter(owner=self.tenant).count(), 0)

            # Valid FTP account created inside home (limit=1)
            c.post('/user/ftp/', {'username': 'deploy', 'directory': 'public_html'}, **extra)
            mock_ftp.assert_called_once()
            self.assertEqual(FTPAccount.objects.filter(owner=self.tenant).count(), 1)

            # Second FTP account blocked by ftp_limit=1
            c.post('/user/ftp/', {'username': 'second', 'directory': 'public_html'}, **extra)
            self.assertEqual(mock_ftp.call_count, 1)

    def test_cron_injection_rejected_and_sync_isolated(self):
        self.assertTrue(is_valid_cron_schedule('*/5 * * * *'))
        self.assertFalse(is_valid_cron_schedule('*/5 * * * *\n* * * * *'))
        self.assertTrue(is_valid_cron_command('/usr/bin/php /home/sectenant/cron.php'))
        self.assertFalse(is_valid_cron_command('/usr/bin/id\n* * * * * root /bin/sh'))

        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        with patch('services.cron.manager.sync_cron_jobs') as mock_sync:
            c.post(
                '/user/cron/',
                {'schedule': '0 * * * *', 'command': 'echo ok\n* * * * * id'},
                **extra,
            )
            mock_sync.assert_not_called()
            self.assertEqual(CronJob.objects.filter(owner=self.tenant).count(), 0)

        with tempfile.TemporaryDirectory() as crondir, \
             patch.dict(os.environ, {'W3PANEL_CRON_DIR': crondir}), \
             patch('services.webserver.manager._has_sudo', return_value=False), \
             patch('services.cron.manager.subprocess.run'):
            CronJob.objects.create(owner=self.tenant, schedule='0 * * * *', command='/usr/bin/php ~/job.php')
            res = sync_cron_jobs(self.tenant.username, CronJob.objects.filter(owner=self.tenant))
            self.assertTrue(res['success'])
            cron_file = Path(crondir) / f'w3panel_{self.tenant.username}'
            self.assertTrue(cron_file.exists())
            content = cron_file.read_text()
            self.assertIn('/usr/bin/php ~/job.php', content)

    def test_cron_jobs_run_as_tenant_user(self):
        """cron.d run-as field must be the tenant user, not the privileged panel user."""
        with tempfile.TemporaryDirectory() as crondir, \
                patch.dict(os.environ, {'W3PANEL_CRON_DIR': crondir}), \
                patch('services.webserver.manager._has_sudo', return_value=False), \
                patch('services.cron.manager.subprocess.run'):
            CronJob.objects.create(owner=self.tenant, schedule='30 4 * * *', command='/usr/bin/backup.sh')
            res = sync_cron_jobs(self.tenant.username, CronJob.objects.filter(owner=self.tenant))
            self.assertTrue(res['success'])
            content = (Path(crondir) / f'w3panel_{self.tenant.username}').read_text()
            self.assertIn(f'30 4 * * * {self.tenant.username} /usr/bin/backup.sh', content)
            self.assertNotIn(' w3panel ', content)

    def test_user_terminal_never_falls_back_to_panel_user(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        self.tenant.shell_enabled = True
        self.tenant.save()

        fake_run = MagicMock(return_value=CompletedProcess(args=[], returncode=0, stdout='PWNED', stderr=''))

        # Missing tenant POSIX account -> hard fail, no execution at all
        with patch('pwd.getpwnam', side_effect=KeyError('sectenant')), \
                patch('services.webserver.manager._has_sudo', return_value=True), \
                patch('packages.core.utils.subprocess.run', fake_run):
            resp = c.post('/user/terminal/exec/', {'command': 'whoami'}, **extra)
        self.assertEqual(resp.status_code, 403)
        fake_run.assert_not_called()

        # POSIX account present but no sandbox runner (sudo) -> hard fail
        with patch('pwd.getpwnam', return_value=MagicMock(pw_uid=10001, pw_gid=10001, pw_dir='/home/sectenant')), \
                patch('grp.getgrgid', return_value=MagicMock(gr_name='sectenant')), \
                patch('grp.getgrall', return_value=[]), \
                patch('services.webserver.manager._has_sudo', return_value=False), \
                patch('packages.core.utils.subprocess.run', fake_run):
            resp = c.post('/user/terminal/exec/', {'command': 'whoami'}, **extra)
        self.assertEqual(resp.status_code, 403)
        fake_run.assert_not_called()

    def test_user_terminal_blocks_privileged_uid_gid_groups_and_reserved_names(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        self.tenant.shell_enabled = True
        self.tenant.save()
        fake_run = MagicMock()

        # UID < 1000 (root / system user)
        for bad_pw in (
            MagicMock(pw_uid=0, pw_gid=0, pw_dir='/root'),
            MagicMock(pw_uid=999, pw_gid=999, pw_dir='/opt/w3panel'),
            MagicMock(pw_uid=10001, pw_gid=0, pw_dir='/home/sectenant'),
        ):
            with patch('pwd.getpwnam', return_value=bad_pw), \
                    patch('grp.getgrgid', return_value=MagicMock(gr_name='sectenant')), \
                    patch('grp.getgrall', return_value=[]), \
                    patch('services.webserver.manager._has_sudo', return_value=True), \
                    patch('packages.core.utils.subprocess.run', fake_run):
                for ep in ('/user/terminal/exec/', '/user/terminal/complete/'):
                    resp = c.post(ep, {'command': 'id', 'line': 'ls ', 'cursor': '3'}, **extra)
                    self.assertEqual(resp.status_code, 403, f'{ep} allowed {bad_pw}')
        fake_run.assert_not_called()

        # Privileged supplementary group membership (sudo / docker / lxd)
        for bad_grp in ('sudo', 'docker', 'lxd', 'root'):
            with patch('pwd.getpwnam', return_value=MagicMock(pw_uid=10001, pw_gid=10001, pw_dir='/home/sectenant')), \
                    patch('grp.getgrgid', return_value=MagicMock(gr_name='sectenant')), \
                    patch('grp.getgrall', return_value=[MagicMock(gr_name=bad_grp, gr_mem=['sectenant'])]), \
                    patch('services.webserver.manager._has_sudo', return_value=True), \
                    patch('packages.core.utils.subprocess.run', fake_run):
                resp = c.post('/user/terminal/exec/', {'command': 'id'}, **extra)
                self.assertEqual(resp.status_code, 403, f'Allowed group {bad_grp}')
        fake_run.assert_not_called()

        # Reserved usernames denied even if POSIX user exists with high UID
        orig = self.tenant.username
        self.tenant.username = 'w3panel'
        self.tenant.save(update_fields=['username'])
        try:
            with patch('pwd.getpwnam', return_value=MagicMock(pw_uid=10001, pw_gid=10001, pw_dir='/opt/w3panel')), \
                    patch('grp.getgrgid', return_value=MagicMock(gr_name='w3panel')), \
                    patch('grp.getgrall', return_value=[]), \
                    patch('services.webserver.manager._has_sudo', return_value=True), \
                    patch('packages.core.utils.subprocess.run', fake_run):
                resp = c.post('/user/terminal/exec/', {'command': 'id'}, **extra)
                self.assertEqual(resp.status_code, 403)
        finally:
            self.tenant.username = orig
            self.tenant.save(update_fields=['username'])
        fake_run.assert_not_called()

    def test_terminal_cmd_builder_sanitizes_env_and_blocks_root(self):
        from packages.core.utils import _build_terminal_cmd

        for bad_user in ('root', 'w3panel', '-u', '../etc'):
            with self.assertRaises(ValueError):
                _build_terminal_cmd('id', sudo_user=bad_user, use_sudo=True)

        argv, proc_cwd = _build_terminal_cmd('id', sudo_user='alice', use_sudo=True, home_dir='/home/alice')
        self.assertEqual(proc_cwd, '/')
        self.assertEqual(argv[:6], ['sudo', '-n', '-H', '-u', 'alice', '--'])
        self.assertIn('env', argv)
        self.assertIn('-i', argv)
        self.assertIn('HOME=/home/alice', argv)
        self.assertIn('USER=alice', argv)

    def test_terminal_tab_autocomplete_behavior_and_injection_safety(self):
        from django.test import RequestFactory
        from packages.core.utils import complete_terminal_command

        req = RequestFactory().post('/user/terminal/complete/')
        req.session = {'user_terminal_cwd': '/tmp'}

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'alpha.txt').write_text('a')
            Path(tmp, 'alpine').mkdir()
            Path(tmp, 'beta.log').write_text('b')
            req.session['user_terminal_cwd'] = tmp

            # Single file match adds trailing space
            r1 = complete_terminal_command(req, 'cat bet', 7, tmp, 'user_terminal_cwd', use_sudo=False)
            self.assertEqual(r1['line'], 'cat beta.log ')
            self.assertEqual(r1['cursor'], len('cat beta.log '))

            # cd completes directories only with trailing slash
            r2 = complete_terminal_command(req, 'cd al', 5, tmp, 'user_terminal_cwd', use_sudo=False)
            self.assertEqual(r2['line'], 'cd alpine/')
            self.assertEqual(r2['cursor'], len('cd alpine/'))

            # Multiple matches expand to common prefix (alp) and list candidates
            r3 = complete_terminal_command(req, 'ls a', 4, tmp, 'user_terminal_cwd', use_sudo=False)
            self.assertEqual(r3['line'], 'ls alp')
            self.assertIn('alpha.txt', r3['matches'])
            self.assertIn('alpine/', r3['matches'])

            # Injection payload in token must NOT be executed
            marker = Path(tmp, 'pwned')
            complete_terminal_command(
                req, f'ls $(touch {marker})', len(f'ls $(touch {marker})'), tmp, 'user_terminal_cwd', use_sudo=False
            )
            self.assertFalse(marker.exists())

            # Tilde expansion preserves ~/ prefix
            r4 = complete_terminal_command(req, 'cat ~/bet', 9, tmp, 'user_terminal_cwd', use_sudo=False, home_dir=tmp)
            self.assertEqual(r4['line'], 'cat ~/beta.log ')

        # Verify both templates bind Tab key to autocomplete()
        tpl_root = Path(__file__).resolve().parent.parent / 'templates'
        for rel in ('admin/terminal.html', 'user/terminal.html'):
            content = (tpl_root / rel).read_text(encoding='utf-8')
            self.assertIn('@keydown.tab.prevent="autocomplete()"', content)

    def test_sync_system_user_shell_provisions_missing_tenant_account(self):
        from services.webserver import manager as wm

        calls = []

        def fake_subproc(cmd, **kw):
            calls.append(cmd)
            return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('W3PANEL_USERS_DIR', None)
            with patch('services.webserver.manager._has_sudo', return_value=True), \
                    patch('pwd.getpwnam', side_effect=KeyError('sid')), \
                    patch('services.webserver.manager.subprocess.run', side_effect=fake_subproc):
                self.assertTrue(wm.sync_system_user_shell('sid', True))
                self.assertFalse(wm.sync_system_user_shell('root', True))
                self.assertFalse(wm.sync_system_user_shell('w3panel', True))

        self.assertEqual(calls, [
            ['sudo', '-n', 'useradd', '-m', '-s', '/bin/false', '-d', '/home/sid', 'sid'],
            ['sudo', '-n', 'usermod', '-s', '/bin/bash', 'sid'],
        ])

    def test_ensure_system_user_chowns_existing_home_dir_and_logs_warnings(self):
        from services.webserver import manager as wm

        with tempfile.TemporaryDirectory() as tmp:
            home_dir = Path(tmp, 'sid')
            home_dir.mkdir()
            calls = []

            def fake_subproc(cmd, **kw):
                calls.append(cmd)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')

            pw_calls = [KeyError('sid'), MagicMock(pw_uid=999999)]
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('W3PANEL_USERS_DIR', None)
                with patch('services.webserver.manager._has_sudo', return_value=True), \
                        patch('pwd.getpwnam', side_effect=pw_calls), \
                        patch('services.webserver.manager.subprocess.run', side_effect=fake_subproc):
                    self.assertEqual(wm._ensure_system_user('sid', home_dir), 'sid')

            self.assertEqual(calls, [
                ['sudo', '-n', 'useradd', '-m', '-s', '/bin/false', '-d', str(home_dir), 'sid'],
                ['sudo', '-n', 'chown', '-RP', 'sid:sid', str(home_dir)],
            ])

            # Non-zero useradd logs warning instead of failing silently
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('W3PANEL_USERS_DIR', None)
                with patch('services.webserver.manager._has_sudo', return_value=True), \
                        patch('pwd.getpwnam', side_effect=KeyError('badu')), \
                        patch('services.webserver.manager.subprocess.run',
                              return_value=CompletedProcess(args=[], returncode=9, stdout='', stderr='boom')), \
                        self.assertLogs('w3panel.webserver', level='WARNING') as cm:
                    self.assertNotEqual(wm._ensure_system_user('badu', home_dir), 'badu')
            self.assertTrue(any('boom' in m for m in cm.output))

    def test_admin_user_check_username_endpoint_and_form_hook(self):
        c, extra = self._login('secadmin', url='/login/', port='2087')
        with tempfile.TemporaryDirectory() as users_dir:
            (Path(users_dir) / 'takenhome').mkdir()
            with patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)):
                # Clean username passes
                with patch('pwd.getpwnam', side_effect=KeyError), \
                        patch('grp.getgrnam', side_effect=KeyError):
                    r_ok = c.get('/users/check-username/?username=freshuser', **extra)
                self.assertEqual(r_ok.status_code, 200)
                self.assertTrue(r_ok.json()['available'])

                # Existing home directory rejected
                with patch('pwd.getpwnam', side_effect=KeyError), \
                        patch('grp.getgrnam', side_effect=KeyError):
                    r_home = c.get('/users/check-username/?username=takenhome', **extra)
                self.assertFalse(r_home.json()['available'])
                self.assertIn('Home directory', r_home.json()['error'])

                # Existing OS user rejected
                with patch('pwd.getpwnam', return_value=MagicMock(pw_uid=1001)):
                    r_sys = c.get('/users/check-username/?username=osuser', **extra)
                self.assertFalse(r_sys.json()['available'])

                # Invalid format & reserved name rejected
                r_inv = c.get('/users/check-username/?username=bad!name', **extra)
                self.assertFalse(r_inv.json()['available'])
                r_res = c.get('/users/check-username/?username=root', **extra)
                self.assertFalse(r_res.json()['available'])

        # User-create page includes the pre-submit check URL
        form_resp = c.get('/users/create/', **extra)
        self.assertContains(form_resp, '/users/check-username/')

    def test_api_user_create_syncs_shell_and_password(self):
        import hashlib
        from packages.core.models import APIToken
        raw_tok = 'apitok_shell_sync_123456'
        APIToken.objects.create(
            user=self.admin,
            name='t',
            token_hash=hashlib.sha256(raw_tok.encode()).hexdigest(),
        )
        c = Client()
        with tempfile.TemporaryDirectory() as users_dir, \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)), \
                patch('pwd.getpwnam', side_effect=KeyError), \
                patch('grp.getgrnam', side_effect=KeyError), \
                patch('services.webserver.sync_system_user_shell', return_value=True) as mock_shell, \
                patch('services.webserver.sync_system_user_password', return_value=True) as mock_pw, \
                patch('apps.api.views.create_user_php_pool', return_value={}):
            resp = c.post(
                '/api/v1/users/',
                data=json.dumps({
                    'username': 'apisid',
                    'password': 'StrongPassword1!',
                    'email': 'apisid@local.test',
                    'shell_enabled': True,
                }),
                content_type='application/json',
                HTTP_AUTHORIZATION=f'Bearer {raw_tok}',
                SERVER_PORT='2087',
            )
        self.assertEqual(resp.status_code, 201)
        mock_shell.assert_called_once_with('apisid', True)
        mock_pw.assert_called_once_with('apisid', 'StrongPassword1!')

    def test_delete_system_user_stops_procs_removes_user_and_guards_reserved(self):
        from services.webserver import manager as wm

        with tempfile.TemporaryDirectory() as users_dir:
            home_dir = Path(users_dir, 'sid')
            home_dir.mkdir()
            calls = []

            def fake_subproc(cmd, **kw):
                calls.append(cmd)
                return CompletedProcess(args=cmd, returncode=0, stdout='', stderr='')

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop('W3PANEL_USERS_DIR', None)
                with patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)), \
                        patch('services.webserver.manager._has_sudo', return_value=True), \
                        patch('pwd.getpwnam', return_value=MagicMock(pw_uid=1005)), \
                        patch('services.webserver.manager.subprocess.run', side_effect=fake_subproc):
                    self.assertTrue(wm.delete_system_user('sid', remove_home=True))
                    self.assertFalse(wm.delete_system_user('root', remove_home=True))
                    self.assertFalse(wm.delete_system_user('w3panel', remove_home=True))

            self.assertEqual(calls, [
                ['sudo', '-n', 'pkill', '-u', 'sid'],
                ['sudo', '-n', 'userdel', '-r', 'sid'],
                ['sudo', '-n', 'rm', '-rf', str(home_dir.resolve())],
            ])

    def test_admin_user_delete_cleans_up_all_tenant_resources(self):
        from packages.core.models import (
            Backup, CronJob, Database, DatabaseUser, EmailCatchAll,
            EmailForwarder, FTPAccount, Mailbox,
        )
        c, extra = self._login('secadmin', url='/login/', port='2087')
        victim = User.objects.create_user('victim1', 'v@local.test', 'Pass123!', role='user')
        site = Website.objects.create(
            owner=victim, domain='victim1.example.com',
            doc_root='/home/victim1/victim1.example.com/public_html',
            framework='nodejs', php_version='8.2',
        )
        db = Database.objects.create(owner=victim, name='victim1_db', db_user='victim1_u', db_type='mariadb')
        dbu = DatabaseUser.objects.create(owner=victim, username='victim1_u2', db_type='postgresql')
        mb = Mailbox.objects.create(owner=victim, email='hi@victim1.example.com', domain='victim1.example.com')
        fwd = EmailForwarder.objects.create(owner=victim, source='a@victim1.example.com', destination='b@other.test', domain='victim1.example.com')
        ca = EmailCatchAll.objects.create(owner=victim, domain='victim1.example.com', action='discard')
        ftp = FTPAccount.objects.create(owner=victim, username='ftp_victim1', directory='/')
        CronJob.objects.create(owner=victim, schedule='0 * * * *', command='echo ok')
        bk = Backup.objects.create(owner=victim, backup_type='full', file_path='', status='completed')

        with tempfile.TemporaryDirectory() as tmpdir, \
                patch('services.webserver.remove_vhost') as m_vhost, \
                patch('services.webserver.remove_user_php_pool') as m_pool, \
                patch('services.webserver.delete_system_user', return_value=True) as m_del_sys, \
                patch('services.webserver.manager._remove_privileged_file') as m_rm_priv, \
                patch('services.process_manager.remove_app_service') as m_app, \
                patch('services.database.delete_database') as m_db, \
                patch('services.database.delete_database_user') as m_dbu, \
                patch('services.mail.remove_mailbox_sieve') as m_sieve, \
                patch('services.mail.delete_mailbox') as m_mb, \
                patch('services.mail.delete_mail_alias') as m_alias, \
                patch('services.mail.delete_domain_catchall') as m_ca, \
                patch('services.ftp.delete_ftp_user') as m_ftp, \
                patch('services.backup.delete_backup') as m_bk:
            resp = c.post(f'/users/{victim.id}/delete/', {}, **extra)

        self.assertEqual(resp.status_code, 302)
        self.assertFalse(User.objects.filter(id=victim.id).exists())
        m_app.assert_called_once_with(site)
        m_vhost.assert_called_once_with('victim1.example.com')
        pool_versions = {call.kwargs['php_version'] for call in m_pool.call_args_list}
        self.assertEqual(pool_versions, {'8.2', '8.3'})
        m_db.assert_called_once_with(db.name, db.db_user, db_type='mariadb')
        m_dbu.assert_called_once_with(dbu.username, db_type='postgresql')
        m_sieve.assert_called_once_with(mb.email)
        m_mb.assert_called_once_with(mb.email)
        m_alias.assert_called_once_with(fwd.source)
        m_ca.assert_called_once_with(ca.domain)
        m_ftp.assert_called_once_with(ftp.username)
        m_bk.assert_called_once_with(bk)
        m_del_sys.assert_called_once_with('victim1', remove_home=True)
        self.assertGreaterEqual(m_rm_priv.call_count, 4)  # zone, crt, key, cron file

    def test_filemanager_compress_rejects_traversal_items(self):
        from apps.filemanager import filemanager as fm
        fake = CompletedProcess(args=[], returncode=0, stdout='', stderr='')
        with tempfile.TemporaryDirectory() as base:
            Path(base, 'secret.txt').write_text('x')
            Path(base, 'sub').mkdir()

            # Traversal and absolute item names must be rejected before any
            # privileged command runs
            for evil in ('../../etc/shadow', '/etc/shadow', '../otheruser/.bashrc'):
                with patch('apps.filemanager.filemanager._run', return_value=fake) as mock_run, \
                        patch('apps.filemanager.filemanager.shutil.which', return_value='/usr/bin/zip'):
                    res = fm.compress_items(base, '', [evil], 'evil', 'zip', dest_dir='')
                    self.assertEqual(json.loads(res.content).get('status'), 0, evil)
                    mock_run.assert_not_called()

            # Legitimate items still compress
            with patch('apps.filemanager.filemanager._run', return_value=fake) as mock_run, \
                    patch('apps.filemanager.filemanager.shutil.which', return_value='/usr/bin/zip'):
                res = fm.compress_items(base, '', ['secret.txt', 'sub'], 'good', 'zip', dest_dir='')
                self.assertEqual(json.loads(res.content).get('status'), 1)
                self.assertTrue(mock_run.called)

    # ------------------------------------------------------------------
    # 6. DNS Input Validation
    # ------------------------------------------------------------------

    def test_dns_rejects_newline_and_invalid_type(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')
        site = Website.objects.create(owner=self.tenant, domain='dns.example.com', doc_root='/home/sectenant/dns')

        c.post(
            f'/user/dns/?domain_id={site.id}',
            {'action': 'add_record', 'record_type': 'BOGUS', 'name': 'www', 'value': '1.2.3.4'},
            **extra,
        )
        c.post(
            f'/user/dns/?domain_id={site.id}',
            {'action': 'add_record', 'record_type': 'TXT', 'name': 'txt', 'value': 'ok\n* IN A 6.6.6.6'},
            **extra,
        )
        self.assertEqual(DNSRecord.objects.filter(domain=site).count(), 0)

    def test_admin_user_create_primary_domain_stack_selection(self):
        c, extra = self._login('secadmin', url='/login/', port='2087')
        SystemSetting.set('server_ip', '198.51.100.42')

        get_resp = c.get('/users/create/', **extra)
        self.assertEqual(get_resp.status_code, 200)
        self.assertContains(get_resp, 'Application Stack / Framework')
        self.assertContains(get_resp, 'name="framework"')
        self.assertContains(get_resp, 'name="php_version"')
        self.assertContains(get_resp, 'name="port"')

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {
                 'W3PANEL_USERS_DIR': f'{tmpdir}/users',
                 'W3PANEL_VHOST_DIR': f'{tmpdir}/vhosts',
                 'W3PANEL_PHP_POOL_DIR': f'{tmpdir}/pools',
             }), \
             patch('services.webserver.manager._has_sudo', return_value=False), \
             patch('services.webserver.sync_system_user_shell', return_value=True), \
             patch('services.webserver.sync_system_user_password', return_value=True):
            # Laravel primary domain uses /public doc_root, selected PHP version, and server_ip A record
            r1 = c.post('/users/create/', {
                'username': 'laraclient',
                'email': 'lara@example.com',
                'password': 'StrongPassword123!',
                'domain': 'lara.example.com',
                'framework': 'laravel',
                'php_version': '8.4',
            }, **extra)
            self.assertEqual(r1.status_code, 302)
            site1 = Website.objects.get(domain='lara.example.com')
            self.assertEqual(site1.framework, 'laravel')
            self.assertEqual(site1.php_version, '8.4')
            self.assertTrue(site1.doc_root.endswith('/laraclient/lara.example.com/public_html/public'))
            self.assertEqual(DNSRecord.objects.get(domain=site1, record_type='A', name='@').value, '198.51.100.42')
            vhost1 = (Path(tmpdir) / 'vhosts' / 'lara.example.com.conf').read_text()
            self.assertIn('Mode: laravel', vhost1)
            self.assertIn('php8.4-fpm-laraclient.sock', vhost1)

            # Node.js primary domain preserves validated port and generates reverse proxy config
            r2 = c.post('/users/create/', {
                'username': 'nodeclient',
                'email': 'node@example.com',
                'password': 'StrongPassword123!',
                'domain': 'nodeapp.example.com',
                'framework': 'nodejs',
                'port': '4500',
            }, **extra)
            self.assertEqual(r2.status_code, 302)
            site2 = Website.objects.get(domain='nodeapp.example.com')
            self.assertEqual(site2.framework, 'nodejs')
            self.assertEqual(site2.port, 4500)
            vhost2 = (Path(tmpdir) / 'vhosts' / 'nodeapp.example.com.conf').read_text()
            self.assertIn('proxy_pass http://127.0.0.1:4500;', vhost2)

            # Invalid framework/port safely fall back to defaults
            r3 = c.post('/users/create/', {
                'username': 'badstack',
                'email': 'bad@example.com',
                'password': 'StrongPassword123!',
                'domain': 'badstack.example.com',
                'framework': 'invalid_stack',
                'php_version': '9.9',
                'port': '80',
            }, **extra)
            self.assertEqual(r3.status_code, 302)
            site3 = Website.objects.get(domain='badstack.example.com')
            self.assertEqual(site3.framework, 'none')
            self.assertEqual(site3.php_version, '8.3')
            self.assertEqual(site3.port, 3000)

    def test_user_website_alias_domain_sharing_and_ownership(self):
        # Allow multiple websites under tenant's package for alias creation test
        self.pkg.websites_limit = 3
        self.pkg.save()
        c, extra = self._login('sectenant', url='/user/login/', port='2083')

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {
                 'W3PANEL_USERS_DIR': f'{tmpdir}/users',
                 'W3PANEL_VHOST_DIR': f'{tmpdir}/vhosts',
                 'W3PANEL_PHP_POOL_DIR': f'{tmpdir}/pools',
             }), \
             patch('services.webserver.manager._has_sudo', return_value=False):
            main_doc = f'{tmpdir}/users/sectenant/main.example.com/public_html/public'
            Path(main_doc).mkdir(parents=True, exist_ok=True)
            main_site = Website.objects.create(
                owner=self.tenant,
                domain='main.example.com',
                doc_root=main_doc,
                framework='laravel',
                php_version='8.4',
            )
            foreign_site = Website.objects.create(
                owner=self.other_tenant,
                domain='foreign.example.com',
                doc_root=f'{tmpdir}/users/otheruser/foreign.example.com/public_html',
                framework='none',
                php_version='8.3',
            )

            # GET create page lists owned domain for aliasing (and not foreign domain)
            form_resp = c.get('/websites/create/', **extra)
            self.assertEqual(form_resp.status_code, 200)
            self.assertContains(form_resp, 'Alias Domain (Share Existing Doc Root)')
            self.assertContains(form_resp, 'main.example.com')
            self.assertNotContains(form_resp, 'foreign.example.com')

            # Creating alias referencing another tenant's site must be rejected
            c.post('/websites/create/', {
                'domain': 'hijack.example.com',
                'domain_mode': 'alias',
                'alias_target_id': str(foreign_site.id),
            }, **extra)
            self.assertFalse(Website.objects.filter(domain='hijack.example.com').exists())

            # Creating alias referencing own domain shares doc_root, stack, PHP version, and skips unused dir
            ok_resp = c.post('/websites/create/', {
                'domain': 'parked.example.com',
                'domain_mode': 'alias',
                'alias_target_id': str(main_site.id),
                'proxy_real_ip': '1',
            }, **extra)
            self.assertEqual(ok_resp.status_code, 302)

            alias_site = Website.objects.get(domain='parked.example.com')
            self.assertEqual(alias_site.doc_root, main_doc)
            self.assertEqual(alias_site.framework, 'laravel')
            self.assertEqual(alias_site.php_version, '8.4')
            self.assertTrue(alias_site.proxy_real_ip)
            self.assertFalse((Path(tmpdir) / 'users' / 'sectenant' / 'parked.example.com').exists())

            alias_vhost = (Path(tmpdir) / 'vhosts' / 'parked.example.com.conf').read_text()
            self.assertIn(f'root {main_doc};', alias_vhost)
            self.assertIn('php8.4-fpm-sectenant.sock', alias_vhost)

            # Domains list indicates alias target and links Files to shared doc_root path
            list_resp = c.get('/websites/', **extra)
            self.assertEqual(list_resp.status_code, 200)
            self.assertContains(list_resp, 'Alias &rarr; main.example.com')
            self.assertContains(list_resp, '/filemanager/?path=main.example.com/public_html/public')
            fm_resp = c.get('/filemanager/?path=main.example.com/public_html/public', **extra)
            self.assertEqual(fm_resp.status_code, 200)

    def test_user_webmail_and_filemanager_links_open_in_new_tab(self):
        c, extra = self._login('sectenant', url='/user/login/', port='2083')

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {'W3PANEL_USERS_DIR': f'{tmpdir}/users'}), \
             patch('services.mail.is_snappymail_installed', return_value=True), \
             patch('services.process_manager.get_app_status', return_value={'status': 'inactive', 'is_running': False, 'port': 3000}):
            site = Website.objects.create(
                owner=self.tenant,
                domain='tabcheck.example.com',
                doc_root=f'{tmpdir}/users/sectenant/tabcheck.example.com/public_html/public',
                framework='laravel',
                php_version='8.3',
            )

            anchor_re = re.compile(r'<a\b[^>]*href="/(?:filemanager|webmail|snappymail)[^"]*"[^>]*>')
            for path, expected_hrefs in [
                ('/', ['/filemanager/', '/webmail/']),
                ('/websites/', ['/filemanager/?path=tabcheck.example.com/public_html/public']),
                (f'/websites/{site.id}/manage/', ['/filemanager/?path=tabcheck.example.com/public_html/public']),
                ('/emails/', ['/webmail/']),
                ('/webmail/', ['/snappymail/']),
            ]:
                resp = c.get(path, **extra)
                self.assertEqual(resp.status_code, 200)
                html = resp.content.decode()
                for href in expected_hrefs:
                    self.assertIn(f'href="{href}"', html)
                tags = anchor_re.findall(html)
                self.assertTrue(tags, f'Expected target links on {path}')
                for tag in tags:
                    self.assertIn('target="_blank"', tag, f'Missing target="_blank" in {tag} on {path}')
                    self.assertIn('rel="noopener noreferrer"', tag, f'Missing rel="noopener noreferrer" in {tag} on {path}')

    def test_hosting_account_creation_rejects_system_user_conflicts(self):
        import json
        from packages.core.models import APIToken
        c, extra = self._login('secadmin', url='/login/', port='2087')

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {'W3PANEL_USERS_DIR': f'{tmpdir}/users'}), \
             patch('services.webserver.sync_system_user_password') as mock_sync_pw:
            # 1. Existing Linux system user (pwd.getpwnam succeeds)
            with patch('pwd.getpwnam', return_value=MagicMock(pw_name='existingos')), \
                 patch('grp.getgrnam', side_effect=KeyError('no grp')):
                r_sys = c.post('/users/create/', {
                    'username': 'existingos',
                    'email': 'ex@example.com',
                    'password': 'StrongPassword123!',
                }, **extra)
                self.assertEqual(r_sys.status_code, 200)
                self.assertContains(r_sys, 'System user')
                self.assertFalse(User.objects.filter(username='existingos').exists())
                mock_sync_pw.assert_not_called()

            # 2. Existing Linux system group (grp.getgrnam succeeds)
            with patch('pwd.getpwnam', side_effect=KeyError('no pwd')), \
                 patch('grp.getgrnam', return_value=MagicMock(gr_name='existinggrp')):
                r_grp = c.post('/users/create/', {
                    'username': 'existinggrp',
                    'email': 'grp@example.com',
                    'password': 'StrongPassword123!',
                }, **extra)
                self.assertEqual(r_grp.status_code, 200)
                self.assertContains(r_grp, 'System group')
                self.assertFalse(User.objects.filter(username='existinggrp').exists())

            # 3. Reserved system account name
            r_res = c.post('/users/create/', {
                'username': 'postgres',
                'email': 'pg@example.com',
                'password': 'StrongPassword123!',
            }, **extra)
            self.assertEqual(r_res.status_code, 200)
            self.assertContains(r_res, 'reserved by the system')
            self.assertFalse(User.objects.filter(username='postgres').exists())

            # 4. Pre-existing home directory
            (Path(tmpdir) / 'users' / 'orphanhome').mkdir(parents=True)
            with patch('pwd.getpwnam', side_effect=KeyError('no pwd')), \
                 patch('grp.getgrnam', side_effect=KeyError('no grp')):
                r_home = c.post('/users/create/', {
                    'username': 'orphanhome',
                    'email': 'home@example.com',
                    'password': 'StrongPassword123!',
                }, **extra)
                self.assertEqual(r_home.status_code, 200)
                self.assertContains(r_home, 'Home directory')
                self.assertFalse(User.objects.filter(username='orphanhome').exists())

            # 5. API /api/v1/users/ also rejects existing system user with 409
            import hashlib
            raw_tok = 'w3p_conflict_tok_1234567890'
            APIToken.objects.create(
                user=self.admin,
                name='conflict-test',
                token_hash=hashlib.sha256(raw_tok.encode()).hexdigest(),
            )
            with patch('pwd.getpwnam', return_value=MagicMock(pw_name='existingos')), \
                 patch('grp.getgrnam', side_effect=KeyError('no grp')):
                r_api = self.client.post(
                    '/api/v1/users/',
                    data=json.dumps({
                        'username': 'existingos',
                        'password': 'StrongPassword123!',
                        'email': 'ex@example.com',
                    }),
                    content_type='application/json',
                    HTTP_AUTHORIZATION=f'Bearer {raw_tok}',
                )
                self.assertEqual(r_api.status_code, 409)
                self.assertIn('System user', r_api.json()['error'])
                self.assertFalse(User.objects.filter(username='existingos').exists())


class AuthAndPrivilegeHardeningTests(TestCase):
    """Batch-2 hardening: OTP throttling, session rotation, last-admin guard,
    root-crontab validation, and PHP extension / apt whitelisting."""

    def setUp(self):
        Package.objects.create(name='Hardening Plan', disk_limit_mb=5000, bandwidth_limit_gb=50)
        self.admin = User.objects.create_user('secadmin', 'secadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')

    def _enable_2fa(self, user):
        user.is_2fa_enabled = True
        user.otp_secret = pyotp.random_base32()
        user.save(update_fields=['is_2fa_enabled', 'otp_secret'])
        return pyotp.TOTP(user.otp_secret)

    def _login(self, username, password='Pass123!', url='/login/', port='2087'):
        client = Client()
        resp = client.post(url, {'username': username, 'password': password}, SERVER_PORT=port)
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': port}

    def _port_session(self, client, cookie_name):
        """Load the port-scoped session store the panel actually uses."""
        from importlib import import_module
        from django.conf import settings
        engine = import_module(settings.SESSION_ENGINE)
        return engine.SessionStore(client.cookies[cookie_name].value)

    # -- 5. OTP attempts are capped inside the pending-2FA window -----------

    def test_otp_bruteforce_closes_pending_window_admin(self):
        totp = self._enable_2fa(self.admin)
        c = Client()
        c.post('/login/', {'username': 'secadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        for _ in range(5):
            resp = c.post('/login/', {'otp_code': '000000'}, SERVER_PORT='2087')
            self.assertEqual(resp.status_code, 200)
        # Pending window must be closed: even a VALID code must not log in now
        resp = c.post('/login/', {'otp_code': totp.now()}, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('user_id', self._port_session(c, 'w3p_host_session'))

    def test_otp_bruteforce_closes_pending_window_user(self):
        totp = self._enable_2fa(self.tenant)
        c = Client()
        c.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        for _ in range(5):
            resp = c.post('/user/login/', {'otp_code': '000000'}, SERVER_PORT='2083')
            self.assertEqual(resp.status_code, 200)
        resp = c.post('/user/login/', {'otp_code': totp.now()}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('user_id', self._port_session(c, 'w3p_client_session'))

    def test_valid_otp_after_few_attempts_still_logs_in(self):
        totp = self._enable_2fa(self.tenant)
        c = Client()
        c.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        c.post('/user/login/', {'otp_code': '000000'}, SERVER_PORT='2083')
        resp = c.post('/user/login/', {'otp_code': totp.now()}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('user_id', self._port_session(c, 'w3p_client_session'))

    # -- 6. Login rotates the session key (fixation defense) ----------------

    def test_login_rotates_session_key(self):
        totp = self._enable_2fa(self.tenant)
        c = Client()
        # Password step arms the pending-2FA state and creates the session
        c.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        old_key = c.cookies['w3p_client_session'].value
        self.assertTrue(old_key)
        resp = c.post('/user/login/', {'otp_code': totp.now()}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        new_key = c.cookies['w3p_client_session'].value
        self.assertNotEqual(new_key, old_key)
        self.assertEqual(self._port_session(c, 'w3p_client_session').get('user_id'), self.tenant.pk)

    # -- 7. Last active administrator cannot be demoted/deactivated ---------

    def test_cannot_demote_last_active_admin_via_edit(self):
        c, extra = self._login('secadmin')

        c.post(f'/users/{self.admin.id}/edit/', {
            'email': 'secadmin@local.test', 'package': '', 'role': 'user', 'is_active': '1',
        }, **extra)
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.role, 'admin')

        c.post(f'/users/{self.admin.id}/edit/', {
            'email': 'secadmin@local.test', 'package': '', 'role': 'admin', 'is_active': '',
        }, **extra)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_active)

        # With a second active admin, demotion/deactivation is allowed
        User.objects.create_user('secadmin2', 'secadmin2@local.test', 'Pass123!', role='admin')
        c.post(f'/users/{self.admin.id}/edit/', {
            'email': 'secadmin@local.test', 'package': '', 'role': 'user', 'is_active': '1',
        }, **extra)
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.role, 'user')

    # -- 8. Root crontab writes validate schedule/command -------------------

    def test_root_crontab_rejects_newline_injection(self):
        c, extra = self._login('secadmin')
        with patch('apps.admin.views.subprocess.run') as mock_run, \
                patch('apps.admin.views.subprocess.Popen') as mock_popen:
            c.post('/services/cron/', {
                'action': 'create_cron', 'target_user': 'root',
                'schedule': '0 0 * * *', 'command': 'id\n* * * * * root /bin/bash -c evil',
            }, **extra)
            mock_run.assert_not_called()
            mock_popen.assert_not_called()

        # A valid entry still reaches the root crontab writer
        with patch('apps.admin.views.subprocess.run', return_value=CompletedProcess(
                args=[], returncode=0, stdout='SHELL=/bin/bash\n', stderr='')), \
                patch('apps.admin.views.subprocess.Popen') as mock_popen:
            c.post('/services/cron/', {
                'action': 'create_cron', 'target_user': 'root',
                'schedule': '30 4 * * *', 'command': '/usr/local/bin/nightly.sh',
            }, **extra)
            self.assertTrue(mock_popen.called)
            injected = mock_popen.return_value.communicate.call_args.kwargs.get('input', '')
            self.assertIn('30 4 * * * /usr/local/bin/nightly.sh', injected)

    # -- 9. PHP extensions and apt plan names are whitelisted ---------------

    def test_php_extension_whitelist_blocks_arbitrary_packages(self):
        from apps.admin.views import install_php_extension, uninstall_php_extension
        with patch('apps.admin.views._run_apt_transaction', return_value=(True, '')) as mock_apt, \
                patch('apps.admin.views.is_ondrej_ppa_enabled', return_value=True), \
                patch('services.webserver.get_active_webserver', return_value='nginx'), \
                patch('services.webserver.reload_php_fpm'):
            ok, _ = install_php_extension('8.3', 'evil')
            self.assertFalse(ok)
            ok, _ = uninstall_php_extension('8.3', 'evil')
            self.assertFalse(ok)
            ok, _ = install_php_extension('99.9', 'redis')
            self.assertFalse(ok)
            mock_apt.assert_not_called()
            # Known extension proceeds to the apt transaction
            ok, _ = install_php_extension('8.3', 'redis')
            self.assertTrue(ok)
            self.assertEqual(mock_apt.call_count, 1)

    def test_w3packager_plan_filters_unknown_extension_packages(self):
        from apps.admin.views import _resolve_w3packager_plan
        catalog = {
            'all_extensions': [{'pkg_name': 'php8.3-redis'}, {'pkg_name': 'php8.3-gd'}],
            'web_components': [],
            'cli_runtimes': [],
            'service_components': [],
        }
        plan, err = _resolve_w3packager_plan(
            {'selected_extensions': ['php8.3-redis', 'php8.3-evil', 'libnasty']},
            default_php='8.3', installed_runtimes=[], installed_pkgs=set(), catalog=catalog)
        self.assertEqual(err, '')
        self.assertIn('php8.3-redis', plan['apt_install_pkgs'])
        self.assertNotIn('php8.3-evil', plan['apt_install_pkgs'])
        self.assertNotIn('libnasty', plan['apt_install_pkgs'])


class SandboxAndReAuthHardeningTests(TestCase):
    """Batch-3 hardening: file-manager jail, tar extraction traversal, and
    re-authentication for sensitive account actions."""

    def setUp(self):
        Package.objects.create(name='Sandbox Plan', disk_limit_mb=5000, bandwidth_limit_gb=50)
        self.admin = User.objects.create_user('secadmin', 'secadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')

    def _login(self, username, password='Pass123!', url='/user/login/', port='2083'):
        client = Client()
        resp = client.post(url, {'username': username, 'password': password}, SERVER_PORT=port)
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': port}

    # -- 10. File manager directory jail must not leak sibling tenants ------

    def test_filemanager_jail_blocks_sibling_prefix_escape(self):
        c, extra = self._login('sectenant')
        with tempfile.TemporaryDirectory() as users_dir:
            base = Path(users_dir, 'sectenant')
            base.mkdir()
            sibling = Path(users_dir, 'sectenant2')
            sibling.mkdir()
            (sibling / 'sibling-secret.txt').write_text('x')
            with patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)):
                resp = c.get('/filemanager/', {'path': '../sectenant2'}, **extra)
            self.assertEqual(resp.status_code, 200)
            # A sibling tenant whose name shares our prefix must not be listed
            self.assertNotContains(resp, 'sibling-secret.txt')

    # -- 11. Tar extraction cannot escape via traversal members -------------

    def test_tar_extraction_blocks_traversal_members(self):
        import io
        import tarfile
        from apps.filemanager import filemanager as fm
        # _run is mocked so no privileged binary is invoked on the test host;
        # rc=1 forces the in-process Python extraction path under test.
        fake = CompletedProcess(args=[], returncode=1, stdout='', stderr='')
        with tempfile.TemporaryDirectory() as base:
            # Remove leftovers from previous runs (an old extraction escape
            # would land beside the temp dir and survive its cleanup)
            stale = Path(base).resolve().parent / 'escaped.txt'
            stale.unlink(missing_ok=True)
            evil = Path(base, 'evil.tar.gz')
            with tarfile.open(evil, 'w:gz') as t:
                info = tarfile.TarInfo('../escaped.txt')
                info.size = 5
                t.addfile(info, io.BytesIO(b'pwned'))
            with patch('apps.filemanager.filemanager._run', return_value=fake):
                res = fm.extract_archive(base, 'evil.tar.gz', '')
            self.assertFalse((Path(base).parent / 'escaped.txt').exists())

            # A benign archive still extracts
            good = Path(base, 'good.tar.gz')
            with tarfile.open(good, 'w:gz') as t:
                info = tarfile.TarInfo('hello.txt')
                info.size = 5
                t.addfile(info, io.BytesIO(b'hello'))
            with patch('apps.filemanager.filemanager._run', return_value=fake):
                res = fm.extract_archive(base, 'good.tar.gz', '')
            self.assertEqual(json.loads(res.content).get('status'), 1)
            self.assertTrue(Path(base, 'hello.txt').exists())

    # -- 12. Password change / 2FA disable require the current password -----

    def test_sensitive_account_actions_require_current_password(self):
        c, extra = self._login('sectenant')

        # Password change without current password → rejected
        c.post('/user/profile/', {'action': 'update_profile', 'email': '', 'password': 'NewPass456!'}, **extra)
        self.tenant.refresh_from_db()
        self.assertTrue(self.tenant.check_password('Pass123!'))

        # Wrong current password → rejected
        c.post('/user/profile/', {
            'action': 'update_profile', 'email': '', 'password': 'NewPass456!', 'current_password': 'wrong',
        }, **extra)
        self.tenant.refresh_from_db()
        self.assertTrue(self.tenant.check_password('Pass123!'))

        # Correct current password → change allowed (POSIX sync mocked)
        with patch('services.webserver.sync_system_user_password', return_value=True) as mock_sync:
            c.post('/user/profile/', {
                'action': 'update_profile', 'email': '', 'password': 'NewPass456!', 'current_password': 'Pass123!',
            }, **extra)
            mock_sync.assert_called_once()
        self.tenant.refresh_from_db()
        self.assertTrue(self.tenant.check_password('NewPass456!'))

        # Disabling 2FA without current password → rejected
        self.tenant.is_2fa_enabled = True
        self.tenant.otp_secret = 'JBSWY3DPEHPK3PXP'
        self.tenant.save(update_fields=['is_2fa_enabled', 'otp_secret'])
        c.post('/user/profile/', {'action': 'disable_2fa'}, **extra)
        self.tenant.refresh_from_db()
        self.assertTrue(self.tenant.is_2fa_enabled)

        # With current password → allowed
        c.post('/user/profile/', {'action': 'disable_2fa', 'current_password': 'NewPass456!'}, **extra)
        self.tenant.refresh_from_db()
        self.assertFalse(self.tenant.is_2fa_enabled)


class Batch4HardeningTests(TestCase):
    """Batch-4 hardening: per-domain logs, per-IP login throttle, JSON script escaping."""

    def setUp(self):
        Package.objects.create(name='B4 Plan', disk_limit_mb=5000, bandwidth_limit_gb=50)
        self.admin = User.objects.create_user('secadmin', 'secadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')

    def _login(self, username, password='Pass123!', url='/user/login/', port='2083'):
        client = Client()
        resp = client.post(url, {'username': username, 'password': password}, SERVER_PORT=port)
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': port}

    # -- 13. Website log viewer never falls back to global server logs ------

    def test_website_logs_stay_per_domain(self):
        c, extra = self._login('sectenant')
        site = Website.objects.create(owner=self.tenant, domain='logtest.example.com', doc_root='/tmp/x')
        with tempfile.TemporaryDirectory() as logdir:
            (Path(logdir, 'error.log')).write_text('GLOBAL-OTHER-TENANT-DATA\n')
            own = Path(logdir, 'logtest.example.com_error.log')
            own.write_text('OWN-DOMAIN-LOG-LINE\n')
            with patch.dict(os.environ, {'W3PANEL_LOG_DIR': logdir}), \
                    patch('services.webserver.manager.subprocess.run') as mock_tail:
                mock_tail.return_value = CompletedProcess(
                    args=[], returncode=0, stdout='OWN-DOMAIN-LOG-LINE\n', stderr='')
                resp = c.get(f'/user/websites/{site.id}/logs/', **extra)
            self.assertContains(resp, 'OWN-DOMAIN-LOG-LINE')
            tail_cmd = mock_tail.call_args.args[0]
            self.assertTrue(tail_cmd[-1].endswith('logtest.example.com_error.log'), tail_cmd)

        # Missing domain log → no fallback to the global webserver log
        with tempfile.TemporaryDirectory() as empty_logdir, \
                patch.dict(os.environ, {'W3PANEL_LOG_DIR': empty_logdir}):
            resp = c.get(f'/user/websites/{site.id}/logs/', **extra)
            self.assertNotContains(resp, 'GLOBAL-OTHER-TENANT-DATA')
            self.assertContains(resp, 'No error log entries recorded yet')

    # -- 14. Login failures are throttled per source IP ----------------------

    def test_login_throttled_per_ip_after_repeated_failures(self):
        c = Client(REMOTE_ADDR='203.0.113.50')
        for _ in range(10):
            c.post('/user/login/', {'username': 'sectenant', 'password': 'wrong'}, SERVER_PORT='2083')

        # The IP is now throttled: even the CORRECT password is rejected
        r = c.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'Too many failed attempts')

        # A different client IP is not throttled and can log into another account
        User.objects.create_user('seconduser', 'second@local.test', 'Pass123!')
        c2 = Client(REMOTE_ADDR='198.51.100.9')
        r2 = c2.post('/user/login/', {'username': 'seconduser', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(r2.status_code, 302)

    # -- 15. Embedded JSON payloads cannot break out of script blocks --------

    def test_filemanager_json_is_script_escaped(self):
        c, extra = self._login('sectenant')
        with tempfile.TemporaryDirectory() as users_dir:
            base = Path(users_dir, 'sectenant')
            base.mkdir()
            (base / '<script>alert(1).txt').write_text('x')
            with patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)):
                resp = c.get('/filemanager/', **extra)
            self.assertEqual(resp.status_code, 200)
            content = resp.content.decode()
            self.assertNotIn('<script>alert(1)', content)
            self.assertIn('\\u003Cscript\\u003Ealert(1)', content)

    def test_w3packager_init_json_is_script_escaped(self):
        c, extra = self._login('secadmin', url='/login/', port='2087')
        SystemSetting.set('w3packager_saved_profiles', json.dumps([
            {'id': 'custom_evil', 'name': '</script><img src=x onerror=alert(1)>',
             'badge': 'Custom', 'badge_class': 'text-purple-700', 'description': 'x',
             'tags': [], 'runtimes': [], 'extensions': [], 'web': [], 'cli': [],
             'services': [], 'is_custom': True},
        ]))
        resp = c.get('/software/w3packager/', **extra)
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()
        self.assertNotIn('</script><img src=x onerror=alert(1)>', content)
        self.assertIn('\\u003C/script\\u003E', content)
