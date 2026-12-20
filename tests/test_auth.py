"""
W3Panel v2 — Auth, Impersonation & Role Enforcement Tests
"""
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

from django.test import TestCase, Client
from packages.core.models import User, Package, LoginToken


class AuthAndRoleTests(TestCase):
    def setUp(self):
        from packages.core.models import SystemSetting
        self.client = Client()
        self.admin = User.objects.create_user('admin_test', 'admin@local.test', 'Pass123!', role='admin')
        self.user = User.objects.create_user('client_test', 'user@local.test', 'Pass123!', role='user')
        self.package = Package.objects.create(name='Pro Plan', disk_limit_mb=10000, bandwidth_limit_gb=50)
        SystemSetting.set('initial_setup_completed', 'true')

    def test_user_creation_and_roles(self):
        self.assertEqual(self.admin.role, 'admin')
        self.assertEqual(self.user.role, 'user')
        self.assertTrue(self.admin.check_password('Pass123!'))
        self.assertTrue(self.user.check_password('Pass123!'))

    def test_static_assets_are_version_busted(self):
        """Static links carry the panel version so browser caches refresh on upgrade."""
        resp_admin = self.client.get('/login/', SERVER_PORT='2087')
        content = resp_admin.content.decode('utf-8')
        self.assertIn('.css?v=2.0.0%2B', content)  # version-encoded hash, changes per commit

    def test_login_page_shows_panel_features(self):
        """Mockup design: W3Panel branding, USP row, Panel Features card, security note."""
        resp_admin = self.client.get('/login/', SERVER_PORT='2087')
        self.assertEqual(resp_admin.status_code, 200)
        content = resp_admin.content.decode('utf-8')
        for feature in ('Powerful. Simple.', 'Panel Features', 'Web Servers Selection',
                        'Mail Stack', 'DNS &amp; SSL', 'Software Manager',
                        'Zero-Bloat', 'Per-Tenant', 'HTTP/3', 'On-Demand',
                        'Fast. Reliable. Future-Ready.',
                        'Access your W3Panel account', 'Username or Email',
                        'W3Host Manager'):
            self.assertIn(feature, content)
        self.assertNotIn('Port 2087', content)

        resp_user = self.client.get('/user/login/', SERVER_PORT='2083')
        self.assertEqual(resp_user.status_code, 200)
        content = resp_user.content.decode('utf-8')
        for feature in ('Panel Features', 'Web Servers Selection', 'W3Client Portal'):
            self.assertIn(feature, content)
        self.assertNotIn('Port 2083', content)

    def test_login_with_email_works(self):
        """authenticate_user accepts the account email in the username field."""
        resp = self.client.post('/user/login/', {
            'username': 'user@local.test', 'password': 'Pass123!',
        }, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.user.pk, User.objects.get(username='client_test').pk)

    def test_login_page_renders(self):
        # Admin / Host Manager login
        response = self.client.get('/login/')
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'W3Host Manager')
        self.assertContains(response, 'Host Manager')

        # User / Client Portal login
        user_resp = self.client.get('/user/login/')
        self.assertEqual(user_resp.status_code, 200)
        self.assertContains(user_resp, 'W3Client Portal')
        self.assertContains(user_resp, 'Client Portal')
        self.assertNotContains(user_resp, 'Port 2083')

    def test_admin_login_success(self):
        response = self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session.get('user_id'), self.admin.id)

    def test_first_login_redirects_to_wizard_until_completed(self):
        from unittest.mock import patch
        from packages.core.models import SystemSetting
        SystemSetting.set('initial_setup_completed', 'false')
        first_resp = self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        self.assertRedirects(first_resp, '/wizards/', fetch_redirect_response=False)

        # While incomplete, admin cannot move to other pages or revisit login
        for blocked_path in ('/login/', '/dashboard/', '/users/', '/settings/', '/services/cron/', '/software/w3packager/'):
            blocked_resp = self.client.get(blocked_path)
            self.assertRedirects(blocked_resp, '/wizards/', fetch_redirect_response=False)

        # Wizard renders clean single step numbers and locked navigation
        with patch('apps.admin.views.subprocess.run') as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = ''
            wiz_resp = self.client.get('/wizards/')
        self.assertEqual(wiz_resp.status_code, 200)
        for label in ('Network', 'Web', 'PHP', 'Database', 'Mail', 'FTP', 'Finish'):
            self.assertContains(wiz_resp, f'<span class="truncate">{label}</span>', html=False)
        for dup in ('1. Network', '2. Web', '3. PHP', '4. Database', '5. Mail', '6. FTP', '7. Finish'):
            self.assertNotContains(wiz_resp, dup)
        self.assertNotContains(wiz_resp, 'href="/users/"')
        self.assertNotContains(wiz_resp, 'href="/dashboard"')
        wiz_html = wiz_resp.content.decode('utf-8')
        self.assertNotIn('<aside', wiz_html)

        # Failed SSE provisioning keeps wizard mandatory
        with patch('apps.admin.views.subprocess.run') as mock_run, \
             patch('apps.admin.views.shutil.which', return_value=None), \
             patch('apps.admin.views.Path.exists', return_value=False), \
             patch('apps.admin.views._stream_cmd', side_effect=[iter(['>> Hit:1 ...']), iter(['>> [ERROR] apt failed'])]):
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = ''
            err_sse = self.client.post('/wizards/provision/', {
                'server_hostname': 'test.host.com',
                'webserver_choice': 'nginx',
                'default_php': '8.3',
            })
            body = b''.join(err_sse.streaming_content).decode()
            self.assertIn('"status": "error"', body)
        self.assertEqual(SystemSetting.get('initial_setup_completed'), 'false')
        self.assertRedirects(self.client.get('/dashboard/'), '/wizards/', fetch_redirect_response=False)

        # Logout remains accessible even before setup is completed
        logout_resp = self.client.get('/logout/')
        self.assertRedirects(logout_resp, '/login/', fetch_redirect_response=False)

        SystemSetting.set('initial_setup_completed', 'true')
        next_resp = self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        self.assertRedirects(next_resp, '/dashboard/', fetch_redirect_response=False)
        with patch('apps.admin.views.subprocess.run') as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = ''
            dash_resp = self.client.get('/dashboard/')
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, 'href="/users/"')
        dash_html = dash_resp.content.decode('utf-8')
        dash_aside = dash_html.split('<aside', 1)[1].split('</aside>', 1)[0]
        self.assertNotIn('Initial Setup Wizard', dash_aside)
        self.assertNotIn('/logout/', dash_aside)

    def test_invalid_login_fails(self):
        response = self.client.post('/login/', {'username': 'admin_test', 'password': 'WrongPassword!'})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.client.session.get('user_id'))

    def test_admin_rejected_on_client_login(self):
        response = self.client.post('/user/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        self.assertEqual(response.status_code, 200)
        # Wrong-panel attempts must look exactly like invalid credentials
        # (no account confirmation, no infrastructure details)
        self.assertContains(response, 'Invalid credentials.')
        self.assertNotContains(response, 'W3Host Manager')
        self.assertNotContains(response, 'port 2087')
        self.assertIsNone(self.client.session.get('user_id'))

        port_resp = self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(port_resp.status_code, 200)
        self.assertContains(port_resp, 'Invalid credentials.')

    def test_sury_repo_not_in_wizard_or_settings(self):
        from unittest.mock import patch
        from packages.core.models import SystemSetting

        SystemSetting.set('sury_repo_enabled', 'true')
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        with patch('apps.admin.views.subprocess.run') as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = ''

            resp_wiz = self.client.get('/wizards/')
            self.assertEqual(resp_wiz.status_code, 200)
            self.assertNotContains(resp_wiz, 'enable_sury_repo')

            resp_wiz_post = self.client.post('/wizards/', {
                'server_hostname': 'test.host.com',
                'webserver_choice': 'none',
                'default_php': '8.3',
            })
            self.assertEqual(resp_wiz_post.status_code, 302)
            self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'true')

            resp_set_get = self.client.get('/settings/')
            self.assertEqual(resp_set_get.status_code, 200)
            self.assertNotContains(resp_set_get, 'enable_sury_repo')

            with patch('apps.admin.views._apply_system_hostname', return_value=(True, '')):
                resp_set_post = self.client.post('/settings/', {
                    'panel_name': 'W3Panel',
                    'server_hostname': 'test.host.com',
                    'default_php': '8.3',
                    'api_rate_limit': '50',
                })
            self.assertEqual(resp_set_post.status_code, 302)
            self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'true')

    def test_wizard_multi_php_selection(self):
        from unittest.mock import patch
        from packages.core.models import SystemSetting

        SystemSetting.set('sury_repo_enabled', 'true')
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        with patch('apps.admin.views.subprocess.run') as mock_run, \
             patch('apps.admin.views.shutil.which', return_value=None), \
             patch('apps.admin.views.Path.exists', return_value=False), \
             patch('services.webserver.manager._has_sudo', return_value=True):
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = ''

            resp_get = self.client.get('/wizards/')
            self.assertEqual(resp_get.status_code, 200)
            self.assertNotContains(resp_get, '3. PHP')
            self.assertContains(resp_get, '<span class="truncate">PHP</span>', html=False)
            self.assertContains(resp_get, 'name="php_versions"')
            self.assertContains(resp_get, 'PHP 8.4')
            self.assertContains(resp_get, 'PHP 8.2')

            resp_post = self.client.post('/wizards/', {
                'server_hostname': 'test.host.com',
                'webserver_choice': 'nginx',
                'default_php': '8.3',
                'php_versions': ['8.3', '8.2'],
            })
            self.assertEqual(resp_post.status_code, 302)
            self.assertEqual(SystemSetting.get('default_php'), '8.3')

            apt_install_calls = [
                c.args[0] for c in mock_run.call_args_list
                if c.args and isinstance(c.args[0], list) and 'install' in c.args[0]
            ]
            self.assertTrue(apt_install_calls)
            pkgs = apt_install_calls[0]
            self.assertIn('php8.3-fpm', pkgs)
            self.assertIn('php8.2-fpm', pkgs)

            with patch('apps.admin.views._stream_cmd', return_value=iter(['>> Simulated install OK'])):
                resp_sse = self.client.post('/wizards/provision/', {
                    'server_hostname': 'test.host.com',
                    'webserver_choice': 'nginx',
                    'default_php': '8.3',
                    'php_versions': ['8.3', '8.2'],
                })
                self.assertEqual(resp_sse.status_code, 200)
                self.assertIn('text/event-stream', resp_sse['Content-Type'])
                body = b''.join(resp_sse.streaming_content).decode()
                self.assertIn('"status": "complete"', body)
                self.assertIn('php8.3-fpm', body)
                self.assertIn('php8.2-fpm', body)

    def test_admin_user_edit_and_password_reset(self):
        # Log in as admin
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        
        # 1. GET user edit page
        resp_get = self.client.get(f'/users/{self.user.id}/edit/')
        self.assertEqual(resp_get.status_code, 200)
        self.assertContains(resp_get, 'client_test')

        # 2. POST update user details and reset password
        resp_post = self.client.post(f'/users/{self.user.id}/edit/', {
            'email': 'updated@local.test',
            'package': self.package.id,
            'role': 'user',
            'password': 'BrandNewPassword999!',
            'is_active': '1',
            'shell_enabled': '1',
        })
        self.assertEqual(resp_post.status_code, 302)

        self.user.refresh_from_db()
        self.assertEqual(self.user.email, 'updated@local.test')
        self.assertEqual(self.user.package_id, self.package.id)
        self.assertTrue(self.user.shell_enabled)
        self.assertTrue(self.user.is_active)
        self.assertTrue(self.user.check_password('BrandNewPassword999!'))

    def test_admin_user_toggle_status_and_shell(self):
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        # 1. Toggle status
        self.assertTrue(self.user.is_active)
        resp_status = self.client.post(f'/users/{self.user.id}/toggle-status/')
        self.assertEqual(resp_status.status_code, 302)
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)

        # 2. Toggle shell
        self.assertFalse(self.user.shell_enabled)
        resp_shell = self.client.post(f'/users/{self.user.id}/toggle-shell/')
        self.assertEqual(resp_shell.status_code, 302)
        self.user.refresh_from_db()
        self.assertTrue(self.user.shell_enabled)

    def test_impersonation_sso_flow(self):
        # Admin initiates autologin in new tab
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        resp_autologin = self.client.get(f'/users/{self.user.id}/autologin/')
        self.assertEqual(resp_autologin.status_code, 302)
        sso_url = resp_autologin.url
        self.assertIn('/sso/?token=', sso_url)

        token_str = sso_url.split('token=')[1]
        token_obj = LoginToken.objects.get(token=token_str)
        self.assertEqual(token_obj.user, self.user)
        self.assertEqual(token_obj.created_by, self.admin)
        self.assertFalse(token_obj.is_used)

        # Switch to user client session visiting SSO endpoint
        from importlib import import_module
        from django.conf import settings
        SessionStore = import_module(settings.SESSION_ENGINE).SessionStore

        sso_client = Client()
        resp_sso = sso_client.get(f'/sso/?token={token_str}', follow=True, SERVER_PORT='2083')
        self.assertEqual(resp_sso.status_code, 200)
        client_session = SessionStore(sso_client.cookies['w3p_client_session'].value)
        self.assertEqual(client_session.get('user_id'), self.user.id)
        self.assertEqual(client_session.get('impersonated_by'), self.admin.username)
        # Verify no impersonation banner is shown to user
        self.assertNotContains(resp_sso, 'Administrator Single Sign-On')
        self.assertNotContains(resp_sso, 'Impersonation')
        self.assertNotContains(resp_sso, 'Return to Host Manager')
        self.assertContains(resp_sso, 'client_test')

        # Verify token cannot be reused
        token_obj.refresh_from_db()
        self.assertTrue(token_obj.is_used)
        resp_reuse = sso_client.get(f'/sso/?token={token_str}', SERVER_PORT='2083')
        self.assertEqual(resp_reuse.status_code, 302)
        self.assertEqual(resp_reuse.url, '/login/')

    def test_non_admin_autologin_blocked(self):
        user_1 = User.objects.create_user('non_admin_1', 'u1@local.test', 'Pass123!', role='user')
        other_user = User.objects.create_user('other_user', 'other@local.test', 'Pass123!', role='user')

        u_client = Client()
        u_client.post('/user/login/', {'username': 'non_admin_1', 'password': 'Pass123!'})

        resp_blocked = u_client.get(f'/users/{other_user.id}/autologin/')
        self.assertEqual(resp_blocked.status_code, 302)
        self.assertEqual(resp_blocked.url, '/user/dashboard/')
        self.assertEqual(user_1.role, 'user')

    def test_terminal_admin_and_user_access(self):
        # 1. Admin terminal
        from packages.core.models import Website
        Website.objects.create(owner=self.user, domain='example.com', ssl_enabled=True)
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        resp_admin_term = self.client.get('/terminal/')
        self.assertEqual(resp_admin_term.status_code, 200)
        for label in ('System', 'Network', 'Web', 'Database', 'Mail', 'FTP', 'Security', 'Docker'):
            self.assertContains(resp_admin_term, label)
        self.assertContains(resp_admin_term, 'disk inodes')
        self.assertContains(resp_admin_term, 'flush queue (action)')
        self.assertContains(resp_admin_term, 'https://example.com')

        # Admin terminal exec safe command & cwd persistence
        resp_admin_exec = self.client.post('/terminal/exec/', {'command': 'echo admin_ok'})
        self.assertEqual(resp_admin_exec.status_code, 200)
        data = resp_admin_exec.json()
        self.assertIn('admin_ok', data.get('stdout', ''))

        resp_admin_cd = self.client.post('/terminal/exec/', {'command': 'cd /tmp'})
        self.assertEqual(resp_admin_cd.status_code, 200)
        self.assertEqual(resp_admin_cd.json().get('cwd'), '/tmp')

        resp_admin_pwd = self.client.post('/terminal/exec/', {'command': 'pwd'})
        self.assertEqual(resp_admin_pwd.status_code, 200)
        self.assertEqual(resp_admin_pwd.json().get('stdout', '').strip(), '/tmp')

        # Admin terminal blocked command
        resp_admin_blocked = self.client.post('/terminal/exec/', {'command': 'rm -rf /'})
        self.assertEqual(resp_admin_blocked.status_code, 200)
        self.assertIn('blocked', resp_admin_blocked.json().get('stderr', '').lower())

        # 2. User terminal
        user_client = Client()
        user_client.post('/user/login/', {'username': 'client_test', 'password': 'Pass123!'})
        
        # User terminal page renders
        resp_user_term = user_client.get('/user/terminal/')
        self.assertEqual(resp_user_term.status_code, 200)

        # User terminal exec with shell disabled (default False)
        resp_user_exec_dis = user_client.post('/user/terminal/exec/', {'command': 'whoami'})
        self.assertEqual(resp_user_exec_dis.status_code, 403)

        # User terminal exec with shell enabled: must execute as the tenant
        # POSIX user via sudo, never as the panel process user. POSIX account
        # and sudo are mocked (no host accounts in the test suite).
        self.user.shell_enabled = True
        self.user.save()

        # Without a tenant POSIX account the sandbox must hard-fail
        with patch('pwd.getpwnam', side_effect=KeyError('client_test')):
            resp_user_noposix = user_client.post('/user/terminal/exec/', {'command': 'whoami'})
        self.assertEqual(resp_user_noposix.status_code, 403)

        with patch('pwd.getpwnam', return_value=MagicMock(pw_uid=10001)), \
                patch('services.webserver.manager._has_sudo', return_value=True), \
                patch('packages.core.utils.subprocess.run') as mock_run:
            mock_run.return_value = CompletedProcess(args=[], returncode=0, stdout='user_ok', stderr='')
            resp_user_exec_en = user_client.post('/user/terminal/exec/', {'command': 'echo user_ok'})
            self.assertEqual(resp_user_exec_en.status_code, 200)
            user_data = resp_user_exec_en.json()
            self.assertIn('user_ok', user_data.get('stdout', ''))
            run_cmd = mock_run.call_args.args[0]
            self.assertEqual(run_cmd[:4], ['sudo', '-n', '-u', 'client_test'])

    def test_create_account_role_restrictions(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        # Isolate from the host OS: the username-conflict probe consults the real
        # system, so stub it and redirect all writable paths to a temp dir.
        with tempfile.TemporaryDirectory() as iso_tmp:
            root = Path(iso_tmp)
            with patch.dict(os.environ, {
                'W3PANEL_USERS_DIR': str(root / 'users'),
                'W3PANEL_VHOST_DIR': str(root / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(root / 'pools'),
            }), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.webserver.check_hosting_username_conflict', return_value=None):
                self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
                # Attempting to select role='admin' on /users/create/ is ignored and forced to 'user'
                resp = self.client.post('/users/create/', {
                    'username': 'attempted_admin',
                    'password': 'Pass123!',
                    'role': 'admin'
                })
                self.assertEqual(resp.status_code, 302)
                created = User.objects.get(username='attempted_admin')
                self.assertEqual(created.role, 'user')

                # Attempting to select role='reseller' on /users/create/ is ignored and forced to 'user'
                resp_reseller = self.client.post('/users/create/', {
                    'username': 'attempted_reseller',
                    'password': 'Pass123!',
                    'role': 'reseller'
                })
                self.assertEqual(resp_reseller.status_code, 302)
                reseller_created = User.objects.get(username='attempted_reseller')
                self.assertEqual(reseller_created.role, 'user')

    def test_administrator_dedicated_create(self):
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        resp = self.client.post('/administrators/', {
            'username': 'new_sysadmin',
            'email': 'sysadmin@test.local',
            'password': 'Pass123!'
        })
        self.assertEqual(resp.status_code, 302)
        new_admin = User.objects.get(username='new_sysadmin')
        self.assertEqual(new_admin.role, 'admin')

        # Standard user cannot create or view administrators
        u_client = Client()
        u_client.post('/user/login/', {'username': 'client_test', 'password': 'Pass123!'})
        resp_u = u_client.post('/administrators/', {
            'username': 'hacked_admin',
            'password': 'Pass123!'
        })
        self.assertEqual(resp_u.status_code, 302)
        self.assertFalse(User.objects.filter(username='hacked_admin').exists())

    def test_vhosts_redirects_to_accounts(self):
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        resp = self.client.get('/services/vhosts/')
        self.assertEqual(resp.status_code, 302)
        self.assertRedirects(resp, '/users/')

        resp_websites = self.client.get('/websites/')
        self.assertEqual(resp_websites.status_code, 302)
        self.assertRedirects(resp_websites, '/users/')

        # Verify /features/ redirects to /plans/ and Feature Manager is removed from sidebar
        resp_features = self.client.get('/features/')
        self.assertEqual(resp_features.status_code, 302)
        self.assertRedirects(resp_features, '/plans/')

        resp_plans = self.client.get('/plans/')
        self.assertEqual(resp_plans.status_code, 200)
        self.assertNotContains(resp_plans, 'Feature Manager')

        # Verify Service Manager page displays installed core services without panel daemons
        from unittest.mock import patch, MagicMock
        with patch('apps.admin.views._find_bin', side_effect=lambda *cmds: '/usr/sbin/nginx' if 'nginx' in cmds else None), \
             patch('apps.admin.views.subprocess.run', return_value=MagicMock(returncode=0, stdout='active\n', stderr='')):
            resp_svc = self.client.get('/services/')
            self.assertEqual(resp_svc.status_code, 200)
            self.assertContains(resp_svc, 'Service Manager')
            self.assertContains(resp_svc, 'Nginx Web Server')
            self.assertNotContains(resp_svc, 'W3Host Manager (Port 2087)')
            self.assertNotContains(resp_svc, 'W3Client Portal (Port 2083)')

    def test_initial_setup_wizard_view_and_post(self):
        from packages.core.models import SystemSetting
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})
        
        # 1. Test GET /wizards/
        resp_get = self.client.get('/wizards/')
        self.assertEqual(resp_get.status_code, 200)
        self.assertContains(resp_get, 'Initial Server Setup Wizard')
        self.assertContains(resp_get, 'Web Server Selection')
        self.assertNotContains(resp_get, 'Podman Container Runtime')
        self.assertNotContains(resp_get, 'enable_podman')

        # 2. Test POST /wizards/
        resp_post = self.client.post('/wizards/', {
            'server_hostname': 'cloud.example.org',
            'server_ip': '203.0.113.10',
            'primary_ns': 'ns1.example.org',
            'secondary_ns': 'ns2.example.org',
            'admin_email': 'ops@example.org',
            'webserver_choice': 'nginx',
            'default_php': '8.3',
            'enable_mariadb': '1',
            'tune_mariadb': '1',
            'enable_postgresql': '0',
            'enable_mail': '1',
            'spam_filter': 'rspamd',
            'enable_dkim': '1',
            'enable_ftp': '1',
            'enable_ufw': '1',
        })
        self.assertEqual(resp_post.status_code, 302)
        self.assertRedirects(resp_post, '/settings/')

        # Verify values persisted in SystemSetting
        self.assertEqual(SystemSetting.get('server_hostname'), 'cloud.example.org')
        self.assertEqual(SystemSetting.get('server_ip'), '203.0.113.10')
        self.assertEqual(SystemSetting.get('primary_ns'), 'ns1.example.org')
        self.assertEqual(SystemSetting.get('secondary_ns'), 'ns2.example.org')
        self.assertEqual(SystemSetting.get('admin_email'), 'ops@example.org')
        self.assertEqual(SystemSetting.get('initial_setup_completed'), 'true')

        # 3. Test GET /settings/ displays updated data and wizard banner
        resp_settings = self.client.get('/settings/')
        self.assertEqual(resp_settings.status_code, 200)
        self.assertContains(resp_settings, 'cloud.example.org')
        self.assertContains(resp_settings, '203.0.113.10')
        self.assertContains(resp_settings, 'Completed')

        # 4. Test GET /wizards/ shows Baseline Setup Active
        resp_wizards = self.client.get('/wizards/')
        self.assertEqual(resp_wizards.status_code, 200)
        self.assertContains(resp_wizards, 'Baseline Setup Active')

    def test_admin_cron_management(self):
        from packages.core.models import CronJob
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        # 1. Seed tenant cron job
        job = CronJob.objects.create(
            owner=self.user,
            command='/usr/bin/php /home/client_test/public_html/cron.php',
            schedule='*/15 * * * *',
            description='WP Cron Task',
            is_active=True
        )

        # 2. Test GET /services/cron/ (Default: tab=user, user=all)
        resp_all = self.client.get('/services/cron/')
        self.assertEqual(resp_all.status_code, 200)
        self.assertContains(resp_all, 'Server Scheduled Tasks & Crontabs')
        self.assertContains(resp_all, 'All Accounts (System & Tenants)')
        self.assertContains(resp_all, 'root (Server Administrator)')
        self.assertContains(resp_all, 'System Crontabs')
        self.assertContains(resp_all, 'Maintenance Intervals')
        self.assertContains(resp_all, 'WP Cron Task')
        # Admin should NOT be listed as a tenant account in the dropdown
        self.assertNotContains(resp_all, 'admin_test (admin)')

        # 3. Test filter by root or admin (shows live root crontab card, suppresses tenant table)
        resp_root = self.client.get('/services/cron/?user=root')
        self.assertEqual(resp_root.status_code, 200)
        self.assertContains(resp_root, 'crontab -l -u root')
        self.assertNotContains(resp_root, 'All Tenant User Scheduled Tasks')

        # 4. Test filter by specific tenant user
        resp_user = self.client.get('/services/cron/?user=client_test')
        self.assertEqual(resp_user.status_code, 200)
        self.assertContains(resp_user, 'WP Cron Task')

        # 4. Test toggle status (pause)
        resp_toggle = self.client.post('/services/cron/', {
            'action': 'toggle_status',
            'job_id': job.id,
        })
        self.assertEqual(resp_toggle.status_code, 302)
        job.refresh_from_db()
        self.assertFalse(job.is_active)

        # 5. Test create cron job for tenant
        resp_create = self.client.post('/services/cron/', {
            'action': 'create_cron',
            'target_user': 'client_test',
            'schedule': '0 2 * * *',
            'command': '/usr/bin/python3 /home/client_test/backup.py',
            'description': 'Daily Tenant Backup',
        })
        self.assertEqual(resp_create.status_code, 302)
        new_job = CronJob.objects.filter(owner=self.user, command__contains='backup.py').first()
        self.assertIsNotNone(new_job)
        self.assertEqual(new_job.schedule, '0 2 * * *')
        self.assertEqual(new_job.description, 'Daily Tenant Backup')

        # 6. Test delete tenant cron job
        resp_delete = self.client.post('/services/cron/', {
            'action': 'delete',
            'job_id': new_job.id,
        })
        self.assertEqual(resp_delete.status_code, 302)
        self.assertFalse(CronJob.objects.filter(id=new_job.id).exists())

        # 7. Test system and maintenance interval tabs
        resp_sys = self.client.get('/services/cron/?tab=system')
        self.assertEqual(resp_sys.status_code, 200)
        self.assertContains(resp_sys, 'Parsed System Daemon Crontabs')

        resp_int = self.client.get('/services/cron/?tab=maintenance')
        self.assertEqual(resp_int.status_code, 200)
        self.assertContains(resp_int, 'Hourly Tasks (/etc/cron.hourly/)')

    def test_multiphp_manager(self):
        from packages.core.models import Website, SystemSetting
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        # Seed website
        site = Website.objects.create(
            owner=self.user,
            domain='multiphp.local',
            doc_root='/tmp/w3panel_test/multiphp.local',
            php_version='8.3'
        )

        # 1. Test GET /settings/php/ (Manager tab)
        resp_mgr = self.client.get('/settings/php/')
        self.assertEqual(resp_mgr.status_code, 200)
        self.assertContains(resp_mgr, 'MultiPHP Manager')
        self.assertContains(resp_mgr, 'System Default PHP')
        self.assertNotContains(resp_mgr, 'Installed PHP Runtimes')
        self.assertContains(resp_mgr, 'Per-Domain PHP Version Assignment')
        self.assertContains(resp_mgr, 'multiphp.local')
        # Ensure DiamondWish is renamed to Enterprise Performance Profile
        self.assertNotContains(resp_mgr, 'DiamondWish')
        self.assertContains(resp_mgr, 'Enterprise High-Concurrency Performance Profile')

        # 2. Test GET /php/ shortcut route
        resp_short = self.client.get('/php/')
        self.assertEqual(resp_short.status_code, 200)
        self.assertContains(resp_short, 'MultiPHP Manager')

        # 3. Test POST set_default_php rejection of uninstalled version
        from apps.admin.views import get_installed_php_versions
        installed_list = [p['version'] for p in get_installed_php_versions() if p['installed']]
        valid_ver = installed_list[0] if installed_list else '8.3'

        resp_bad_def = self.client.post('/settings/php/', {
            'action': 'set_default_php',
            'default_php': '99.9',
        })
        self.assertEqual(resp_bad_def.status_code, 302)
        self.assertNotEqual(SystemSetting.get('default_php'), '99.9')

        # Test POST set_default_php with installed version
        resp_def = self.client.post('/settings/php/', {
            'action': 'set_default_php',
            'default_php': valid_ver,
        })
        self.assertEqual(resp_def.status_code, 302)
        self.assertEqual(SystemSetting.get('default_php'), valid_ver)

        # 4. Test POST set_domain_php rejection of uninstalled version
        resp_bad_dom = self.client.post('/settings/php/', {
            'action': 'set_domain_php',
            'website_id': site.id,
            'php_version': '99.9',
        })
        self.assertEqual(resp_bad_dom.status_code, 302)
        site.refresh_from_db()
        self.assertNotEqual(site.php_version, '99.9')

        # Test POST set_domain_php with installed version
        resp_dom = self.client.post('/settings/php/', {
            'action': 'set_domain_php',
            'website_id': site.id,
            'php_version': valid_ver,
        })
        self.assertEqual(resp_dom.status_code, 302)
        site.refresh_from_db()
        self.assertEqual(site.php_version, valid_ver)

        # 5. Test POST save_ini (Basic Mode)
        resp_ini = self.client.post('/settings/php/', {
            'action': 'save_ini',
            'php_version': '8.3',
            'memory_limit': '512M',
            'upload_max_filesize': '128M',
            'post_max_size': '128M',
            'max_execution_time': '300',
            'max_input_time': '120',
            'display_errors': 'Off',
        })
        self.assertEqual(resp_ini.status_code, 302)
        self.assertEqual(SystemSetting.get('php_8.3_memory_limit'), '512M')
        self.assertEqual(SystemSetting.get('php_8.3_upload_max_filesize'), '128M')

        # 6. Test GET Editor Mode (Whole Raw php.ini viewer)
        resp_editor = self.client.get('/settings/php/?tab=ini&mode=editor&php_version=8.3&target=fpm')
        self.assertEqual(resp_editor.status_code, 200)
        self.assertContains(resp_editor, 'Editor Mode (Raw php.ini)')
        self.assertContains(resp_editor, 'Runtime Target:')
        self.assertContains(resp_editor, 'name="ini_content"')
        self.assertContains(resp_editor, 'Save php.ini')

        # 7. Test POST save_raw_ini
        custom_raw = "; Custom W3Panel php.ini\nmemory_limit = 768M\nupload_max_filesize = 99M\n"
        resp_save_raw = self.client.post('/settings/php/', {
            'action': 'save_raw_ini',
            'php_version': '8.3',
            'ini_target': 'fpm',
            'ini_content': custom_raw,
        })
        self.assertEqual(resp_save_raw.status_code, 302)
        self.assertEqual(SystemSetting.get('php_8.3_memory_limit'), '768M')

    def test_w3packager_provisioner(self):
        """Test W3Packager software provisioner."""
        from packages.core.models import SystemSetting
        self.client.post('/login/', {'username': 'admin_test', 'password': 'Pass123!'})

        # 1. Test GET /software/w3packager/
        resp = self.client.get('/software/w3packager/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'W3Packager')
        self.assertContains(resp, 'PHP Runtimes')
        self.assertContains(resp, 'PHP Extensions')
        self.assertContains(resp, 'Web &amp; Proxy Modules')
        self.assertContains(resp, 'CLI Tools &amp; Extra Runtimes')
        self.assertIn('os_info', resp.context)
        self.assertTrue(len(resp.context['runtimes']) >= 1)

        # Verify only OS-supported PHP extensions are in catalog (e.g. swoole is excluded if not in OS repos)
        ext_names = [e['name'] for e in resp.context['extensions']]
        self.assertIn('redis', ext_names)
        self.assertIn('opcache', ext_names)

        # 2. Test GET shortcut /w3packager/
        resp_short = self.client.get('/w3packager/')
        self.assertEqual(resp_short.status_code, 200)
        self.assertContains(resp_short, 'W3Packager')

        # 3. Test POST install_runtime
        resp_inst = self.client.post('/software/w3packager/', {
            'action': 'install_runtime',
            'php_version': '8.4',
        })
        self.assertEqual(resp_inst.status_code, 302)

        # 4. Test POST uninstall_runtime rejection of default version
        resp_uninst_def = self.client.post('/software/w3packager/', {
            'action': 'uninstall_runtime',
            'php_version': '8.3',
        })
        self.assertEqual(resp_uninst_def.status_code, 302)

        # 5. Test POST install_extension
        resp_ext = self.client.post('/software/w3packager/', {
            'action': 'install_extension',
            'php_version': '8.3',
            'extension': 'redis',
        })
        self.assertEqual(resp_ext.status_code, 302)

        # 6. Test POST install_component (composer / nodejs)
        resp_comp = self.client.post('/software/w3packager/', {
            'action': 'install_component',
            'component': 'composer',
        })
        self.assertEqual(resp_comp.status_code, 302)

        # 7. Test POST enable_ppa and disable_ppa in W3Packager
        resp_en_ppa = self.client.post('/software/w3packager/', {
            'action': 'enable_ppa',
        })
        self.assertEqual(resp_en_ppa.status_code, 302)
        self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'true')

        resp_dis_ppa = self.client.post('/software/w3packager/', {
            'action': 'disable_ppa',
        })
        self.assertEqual(resp_dis_ppa.status_code, 302)
        self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'false')

        # 8. Verify admin_settings does not expose or alter sury_repo_enabled
        SystemSetting.set('sury_repo_enabled', 'true')
        resp_set_get = self.client.get('/settings/')
        self.assertEqual(resp_set_get.status_code, 200)
        self.assertNotContains(resp_set_get, 'enable_sury_repo')
        from unittest.mock import patch as _patch, MagicMock as _MagicMock
        with _patch('apps.admin.views._apply_system_hostname', return_value=(True, '')):
            resp_set_sury = self.client.post('/settings/', {
                'panel_name': 'W3Panel',
                'server_hostname': 'test.host.com',
                'default_php': '8.3',
                'api_rate_limit': '60',
            })
        self.assertEqual(resp_set_sury.status_code, 302)
        self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'true')

        # 9. Verify wizard_dashboard does not expose or alter sury_repo_enabled
        resp_wiz_get = self.client.get('/wizards/')
        self.assertEqual(resp_wiz_get.status_code, 200)
        self.assertNotContains(resp_wiz_get, 'enable_sury_repo')
        with _patch('apps.admin.views._run_apt_transaction', return_value=(True, 'ok')), \
             _patch('apps.admin.views._run_privileged', return_value=_MagicMock(returncode=0, stdout='', stderr='')), \
             _patch('apps.admin.views.subprocess.run', return_value=_MagicMock(returncode=0, stdout='', stderr='')):
            resp_wiz = self.client.post('/wizards/', {
                'server_hostname': 'test.host.com',
                'webserver_choice': 'nginx',
                'default_php': '8.3',
            })
            self.assertEqual(resp_wiz.status_code, 302)
            self.assertEqual(SystemSetting.get('sury_repo_enabled'), 'true')

            # 10. Test stack batch provision action & custom profile saving
            resp_prov = self.client.post('/software/w3packager/', {
                'action': 'provision',
                'selected_runtimes': ['8.3'],
                'selected_extensions': ['php8.3-opcache', 'php8.3-curl'],
                'selected_web': ['nginx'],
                'selected_cli': ['composer'],
                'save_profile_name': 'My Custom Agency Profile',
            })
            self.assertEqual(resp_prov.status_code, 302)
        import json
        saved_profiles = json.loads(SystemSetting.get('w3packager_saved_profiles', '[]'))
        self.assertTrue(any(p.get('name') == 'My Custom Agency Profile' for p in saved_profiles))

        # 11. Test delete_profile
        custom_id = [p['id'] for p in saved_profiles if p.get('name') == 'My Custom Agency Profile'][0]
        resp_del_prof = self.client.post('/software/w3packager/', {
            'action': 'delete_profile',
            'profile_id': custom_id,
        })
        self.assertEqual(resp_del_prof.status_code, 302)
        saved_profiles_after = json.loads(SystemSetting.get('w3packager_saved_profiles', '[]'))
        self.assertFalse(any(p.get('id') == custom_id for p in saved_profiles_after))

    def test_custom_admin_username_install_and_delete_guard(self):
        """Installer allows custom ADMIN_USER (not 'admin') and panel protects non-'admin' primary admin."""
        import os
        import stat
        import subprocess
        import tempfile
        from pathlib import Path
        from django.test import Client
        from packages.core.models import User, SystemSetting

        SystemSetting.set('initial_setup_completed', 'true')
        sysop = User.objects.create_user('sysop', 'sysop@localhost', 'SysPass123!', role='admin')

        c = Client()
        c.post('/login/', {'username': 'sysop', 'password': 'SysPass123!'}, SERVER_PORT='2087')

        # Cannot delete or suspend self or last active admin even when username != 'admin'
        del_resp = c.post(f'/users/{sysop.id}/delete/', {}, SERVER_PORT='2087')
        self.assertEqual(del_resp.status_code, 302)
        self.assertTrue(User.objects.filter(id=sysop.id).exists())

        susp_resp = c.post(f'/users/{sysop.id}/toggle-status/', {}, SERVER_PORT='2087')
        self.assertEqual(susp_resp.status_code, 302)
        self.assertTrue(User.objects.get(id=sysop.id).is_active)

        admins_page = c.get('/administrators/', SERVER_PORT='2087').content.decode('utf-8')
        self.assertIn('sysop', admins_page)
        self.assertIn('Current', admins_page)
        self.assertNotIn('rename_admin', admins_page)

        # Verify install.sh prompt/validation block + create admin block handle custom ADMIN_USER & reject 'admin'
        install_src = (Path(__file__).resolve().parents[1] / 'install.sh').read_text(encoding='utf-8')
        p_start = install_src.index('# ── Host admin username ──')
        p_end = install_src.index('# ── System packages ──')
        c_start = install_src.index('# ── Create admin user ──')
        c_end = install_src.index('# ── Self-signed SSL ──')
        self.assertLess(p_start, p_end)
        self.assertLess(p_end, c_start)
        block = install_src[p_start:p_end] + '\n' + install_src[c_start:c_end]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / 'bin'
            bin_dir.mkdir()
            (bin_dir / 'chown').write_text('#!/usr/bin/env bash\nexit 0\n')
            (bin_dir / 'chown').chmod(0o755)
            out_log = tmp_path / 'creds_captured.txt'
            sudo_stub = bin_dir / 'sudo'
            sudo_stub.write_text(
                "#!/usr/bin/env bash\n"
                "for a in \"$@\"; do\n"
                "  if [[ \"$a\" == W3PANEL_INIT_CREDS=* ]]; then cp \"${a#W3PANEL_INIT_CREDS=}\" "
                f"\"{out_log}\"; fi\n"
                "done\n"
                "cat >/dev/null\n"
            )
            sudo_stub.chmod(0o755)

            wrapper = (
                "info() { :; }\nwarn() { :; }\ndie() { echo \"$*\" >&2; exit 1; }\n"
                f"PANEL_USER=w3panel\nPKG_MGR=apt-get\nVENV_DIR={tmp_path}\nNONINTERACTIVE=1\n"
                f"{block}\n"
            )
            clean_env = {'PATH': f"{bin_dir}:/usr/bin:/bin", 'HOME': str(tmp_path), 'ADMIN_USER': 'customop', 'ADMIN_PASS': 'Secret!23'}
            res_ok = subprocess.run(['bash', '-c', wrapper], env=clean_env, capture_output=True, text=True, timeout=10)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertEqual(out_log.read_text(encoding='utf-8').splitlines()[:2], ['customop', 'Secret!23'])

            default_env = {'PATH': f"{bin_dir}:/usr/bin:/bin", 'HOME': str(tmp_path)}
            res_def = subprocess.run(['bash', '-c', wrapper], env=default_env, capture_output=True, text=True, timeout=10)
            self.assertEqual(res_def.returncode, 0, res_def.stderr)
            self.assertEqual(out_log.read_text(encoding='utf-8').splitlines()[:2], ['w3host', '123'])

            bad_env = {'PATH': f"{bin_dir}:/usr/bin:/bin", 'HOME': str(tmp_path), 'ADMIN_USER': 'admin', 'ADMIN_PASS': '123'}
            res_bad = subprocess.run(['bash', '-c', wrapper], env=bad_env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(res_bad.returncode, 0)

            # Prompt must wait for explicit user input (no -t timeout)
            self.assertNotIn(' -t ', install_src[p_start:p_end])
            import pty
            tty_wrapper = (
                "info() { :; }\nwarn() { echo \"WARN:$*\"; }\ndie() { echo \"$*\" >&2; exit 1; }\n"
                f"PANEL_USER=w3panel\nPKG_MGR=apt-get\nVENV_DIR={tmp_path}\n"
                f"{install_src[p_start:p_end]}\n"
                "echo \"SELECTED:$ADMIN_USER\"\n"
            )
            master_fd, slave_fd = pty.openpty()
            try:
                proc = subprocess.Popen(
                    ['bash', '-c', tty_wrapper],
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    start_new_session=True,
                    env={'PATH': f"{bin_dir}:/usr/bin:/bin", 'HOME': str(tmp_path)},
                )
                os.close(slave_fd)
                os.write(master_fd, b'admin\nmyop\n')
                out_chunks = []
                while True:
                    try:
                        chunk = os.read(master_fd, 1024)
                        if not chunk:
                            break
                        out_chunks.append(chunk.decode('utf-8', errors='replace'))
                    except OSError:
                        break
                proc.wait(timeout=10)
                tty_out = ''.join(out_chunks)
                self.assertEqual(proc.returncode, 0, tty_out)
                self.assertIn('SELECTED:myop', tty_out)
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass




