"""Backlog feature-parity tests: client DNS zone export, admin FTP provisioning,
and real disk metering."""
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import Client, TestCase

from packages.core.models import Database, FTPAccount, Package, SystemSetting, User, Website


class ClientDnsZoneExportTests(TestCase):
    """Client DNS edits must reach the DNS backend like the admin editor does."""

    def setUp(self):
        Package.objects.create(name='Dns Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user')

    def _login(self):
        client = Client()
        resp = client.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': '2083'}

    def test_add_and_delete_record_export_zone_file(self):
        c, extra = self._login()
        site = Website.objects.create(owner=self.tenant, domain='zonedns.example.com', doc_root='/tmp/x')
        with tempfile.TemporaryDirectory() as zonedir, \
                patch.dict(os.environ, {'W3PANEL_DNS_DIR': zonedir}):
            resp = c.post(
                f'/user/dns/?domain_id={site.id}',
                {'action': 'add_record', 'record_type': 'A', 'name': 'www', 'value': '1.2.3.4'},
                **extra,
            )
            self.assertEqual(resp.status_code, 302)
            zone = Path(zonedir, 'zonedns.example.com.zone')
            self.assertTrue(zone.exists(), 'client DNS add_record did not export a zone file')
            content = zone.read_text()
            self.assertIn('www', content)
            self.assertIn('1.2.3.4', content)

            # Deleting the record must re-export the zone without it
            rec_id = site.dns_records.first().id
            resp = c.post(f'/user/dns/{rec_id}/delete/', {}, **extra)
            self.assertEqual(resp.status_code, 302)
            self.assertTrue(zone.exists())
            self.assertNotIn('1.2.3.4', zone.read_text())


class AdminFtpProvisioningTests(TestCase):
    """Admin FTP page must provision/delete real Pure-FTPd users like the client app."""

    def setUp(self):
        self.pkg = Package.objects.create(name='Ftp Plan', disk_limit_mb=1000, bandwidth_limit_gb=10, ftp_limit=5)
        self.admin = User.objects.create_user('secadmin', 'secadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user', package=self.pkg)
        SystemSetting.set('initial_setup_completed', 'true')

    def _login(self):
        client = Client()
        resp = client.post('/login/', {'username': 'secadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': '2087'}

    def test_create_provisions_real_user_and_delete_removes_it(self):
        c, extra = self._login()
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}), \
                patch('services.ftp.create_ftp_user', return_value={'success': True}) as mock_create:
            resp = c.post('/services/ftp/', {
                'action': 'create', 'owner_username': 'sectenant',
                'username': 'deploy', 'directory': 'public_html',
            }, **extra)
            self.assertEqual(resp.status_code, 302)
            mock_create.assert_called_once()
            args = mock_create.call_args.args
            self.assertEqual(args[0], 'sectenant_deploy')
            self.assertTrue(str(args[2]).startswith(str(Path(users_dir, 'sectenant'))), args[2])
            acct = FTPAccount.objects.get(username='sectenant_deploy')
            self.assertEqual(acct.owner, self.tenant)
            self.assertIn('public_html', acct.directory)

        # Directory traversal must be rejected without any provisioning call
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}), \
                patch('services.ftp.create_ftp_user') as mock_create2:
            c.post('/services/ftp/', {
                'action': 'create', 'owner_username': 'sectenant',
                'username': 'evil', 'directory': '../../etc',
            }, **extra)
            mock_create2.assert_not_called()
            self.assertFalse(FTPAccount.objects.filter(username='sectenant_evil').exists())

        # Delete removes the system user and the DB row
        with patch('services.ftp.delete_ftp_user', return_value={'success': True}) as mock_del:
            resp = c.post('/services/ftp/', {'action': 'delete', 'ftp_id': acct.id}, **extra)
            self.assertEqual(resp.status_code, 302)
            mock_del.assert_called_once_with('sectenant_deploy')
            self.assertFalse(FTPAccount.objects.filter(pk=acct.pk).exists())


class MeteringTests(TestCase):
    """Real disk/bandwidth metering replaces the fabricated dashboard numbers."""

    def setUp(self):
        self.pkg = Package.objects.create(name='Meter Plan', disk_limit_mb=5000, bandwidth_limit_gb=50)
        self.tenant = User.objects.create_user('sectenant', 'sectenant@local.test', 'Pass123!', role='user', package=self.pkg)

    def _login(self):
        client = Client()
        resp = client.post('/user/login/', {'username': 'sectenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': '2083'}

    def test_disk_usage_is_real_not_fabricated(self):
        from services.metering import get_tenant_disk_usage_mb
        # No home directory, no databases, no mailboxes -> 0 (the old code faked +45 MB)
        self.assertEqual(get_tenant_disk_usage_mb('nosuchuser'), 0.0)

    def test_disk_usage_counts_home_files_and_databases(self):
        from services.metering import get_tenant_disk_usage_mb
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}):
            home = Path(users_dir, 'sectenant', 'public_html')
            home.mkdir(parents=True)
            (home / 'big.bin').write_bytes(b'x' * (2 * 1024 * 1024))
            from packages.core.models import Database
            Database.objects.create(owner=self.tenant, name='sectenant_app', size_mb=5.0)
            self.assertGreaterEqual(get_tenant_disk_usage_mb('sectenant'), 7.0)

    def test_bandwidth_sums_access_log_bytes(self):
        from services.webserver.manager import get_domain_bandwidth_mb
        with tempfile.TemporaryDirectory() as logdir, \
                patch.dict(os.environ, {'W3PANEL_LOG_DIR': logdir}):
            (Path(logdir, 'a.example.com_access.log')).write_text(
                '1.2.3.4 - - [19/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1000\n'
                '1.2.3.4 - - [19/Dec/2026:10:01:00 +0000] "GET /x HTTP/1.1" 200 2000\n'
                '1.2.3.4 - - [19/Dec/2026:10:02:00 +0000] "GET /y HTTP/1.1" 304 -\n')
            self.assertAlmostEqual(get_domain_bandwidth_mb('a.example.com'), 3000 / 1048576.0, places=6)

    def test_dashboard_shows_real_usage_and_bandwidth(self):
        c, extra = self._login()
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}):
            home = Path(users_dir, 'sectenant')
            home.mkdir()
            (home / 'f.bin').write_bytes(b'x' * (3 * 1024 * 1024))
            resp = c.get('/user/dashboard/', **extra)
            self.assertGreaterEqual(resp.context['disk_used_mb'], 3.0)
            self.assertIn('bandwidth_used_gb', resp.context)
            self.assertIn('bandwidth_percent', resp.context)

    def test_database_creation_blocked_over_disk_quota(self):
        self.pkg.disk_limit_mb = 1
        self.pkg.save(update_fields=['disk_limit_mb'])
        c, extra = self._login()
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}), \
                patch('services.database.manager.create_database') as mock_create_db:
            home = Path(users_dir, 'sectenant')
            home.mkdir()
            (home / 'f.bin').write_bytes(b'x' * (2 * 1024 * 1024))
            c.post('/user/databases/', {'action': 'create_database', 'name': 'app', 'db_type': 'mariadb'}, **extra)
            mock_create_db.assert_not_called()
            self.assertEqual(Database.objects.filter(owner=self.tenant).count(), 0)


class PaginationAndPerfTests(TestCase):
    """Listings paginate instead of rendering unbounded rows; expensive
    status probes and mailbox disk usage are TTL-cached."""

    def setUp(self):
        from packages.core.utils import reset_status_cache
        reset_status_cache()
        self.pkg = Package.objects.create(name='Pag Plan', disk_limit_mb=1000, bandwidth_limit_gb=10)
        self.admin = User.objects.create_user('pagadmin', 'pagadmin@local.test', 'Pass123!', role='admin')
        self.tenant = User.objects.create_user('pagtenant', 'pagtenant@local.test', 'Pass123!', role='user', package=self.pkg)
        SystemSetting.set('initial_setup_completed', 'true')

    def _admin_login(self):
        client = Client()
        resp = client.post('/login/', {'username': 'pagadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': '2087'}

    def _user_login(self):
        client = Client()
        resp = client.post('/user/login/', {'username': 'pagtenant', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 302)
        return client, {'SERVER_PORT': '2083'}

    def _make_users(self, n=30):
        for i in range(n):
            User.objects.create_user(f'paguser{i:02d}', f'paguser{i:02d}@local.test', 'Pass123!')

    def test_admin_users_paginated(self):
        self._make_users(30)
        c, extra = self._admin_login()
        # setUp tenant + 30 created = 31 users; page 1 holds the first 25
        resp = c.get('/users/', **extra)
        self.assertEqual(len(resp.context['page_obj'].object_list), 25)
        names_page1 = [u.username for u in resp.context['users']]
        self.assertIn('paguser23', names_page1)
        self.assertNotIn('paguser29', names_page1)
        self.assertNotIn('paguser24', names_page1)
        resp2 = c.get('/users/?page=2', **extra)
        self.assertEqual(resp2.context['page_obj'].number, 2)
        names_page2 = [u.username for u in resp2.context['users']]
        self.assertIn('paguser29', names_page2)

    def test_user_websites_paginated(self):
        for i in range(30):
            Website.objects.create(owner=self.tenant, domain=f'site{i:02d}.example.com', doc_root=f'/tmp/s{i}')
        c, extra = self._user_login()
        resp = c.get('/user/websites/', **extra)
        self.assertEqual(len(resp.context['page_obj'].object_list), 25)
        domains_page1 = [w.domain for w in resp.context['websites']]
        self.assertIn('site00.example.com', domains_page1)
        self.assertNotIn('site29.example.com', domains_page1)
        resp2 = c.get('/user/websites/?page=2', **extra)
        domains_page2 = [w.domain for w in resp2.context['websites']]
        self.assertIn('site29.example.com', domains_page2)

    def test_admin_backups_paginated(self):
        from packages.core.models import Backup
        for i in range(30):
            Backup.objects.create(owner=self.tenant, name=f'bk{i:02d}.tar.gz', backup_type='account')
        c, extra = self._admin_login()
        # newest-first ordering: page 1 holds the 25 most recent
        resp = c.get('/backups/', **extra)
        self.assertEqual(len(resp.context['page_obj'].object_list), 25)
        names_page1 = [b.name for b in resp.context['backups']]
        self.assertIn('bk29.tar.gz', names_page1)
        self.assertNotIn('bk04.tar.gz', names_page1)
        resp2 = c.get('/backups/?page=2', **extra)
        names_page2 = [b.name for b in resp2.context['backups']]
        self.assertIn('bk04.tar.gz', names_page2)
        self.assertNotIn('bk29.tar.gz', names_page2)

    def test_sidebar_status_checks_are_cached(self):
        calls = {'n': 0}

        def fake_installed(ws=None):
            calls['n'] += 1
            return True

        c, extra = self._user_login()
        with patch('services.webserver.is_webserver_installed', side_effect=fake_installed):
            c.get('/user/dashboard/', **extra)
            c.get('/user/dashboard/', **extra)
        self.assertEqual(calls['n'], 1)

    def test_mailbox_disk_usage_is_cached(self):
        from packages.core.models import Mailbox
        Mailbox.objects.create(owner=self.tenant, email='box@pagtenant.local', domain='pagtenant.local')
        calls = {'n': 0}

        def fake_usage(email):
            calls['n'] += 1
            return 2.5

        c, extra = self._user_login()
        with patch('services.mail.get_mailbox_disk_usage', side_effect=fake_usage):
            c.get('/user/emails/', **extra)
            c.get('/user/emails/', **extra)
        self.assertEqual(calls['n'], 1)

    def test_filemanager_listing_is_capped(self):
        c, extra = self._user_login()
        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_USERS_DIR': users_dir}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)):
            base = Path(users_dir, 'pagtenant')
            base.mkdir()
            for i in range(1050):
                (base / f'f{i:04d}.txt').write_text('x')
            resp = c.get('/filemanager/', **extra)
            self.assertEqual(resp.status_code, 200)
            # Listing is capped at 1000 entries regardless of directory size
            self.assertEqual(len(resp.context['items']), 1000)
