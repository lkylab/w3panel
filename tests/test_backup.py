"""Isolated tests for W3Panel Backup, Restore, Destinations & Schedules."""

import io
import json
import os
import tarfile
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.utils import timezone

from packages.core.models import (
    Backup,
    BackupDestination,
    BackupSchedule,
    DNSRecord,
    Database,
    EmailForwarder,
    Mailbox,
    SystemSetting,
    User,
    Website,
)
from services.backup import (
    create_backup,
    delete_backup,
    inspect_backup_archive,
    is_safe_local_backup_dir,
    restore_backup,
    run_due_backup_schedules,
    sync_backup_cron,
    test_sftp_destination,
)


class BackupEngineTests(TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.env_patcher = patch.dict(os.environ, {
            'W3PANEL_BACKUP_DIR': str(self.root / 'backups'),
            'W3PANEL_USERS_BASE_DIR': str(self.root / 'home'),
            'W3PANEL_SSL_DIR': str(self.root / 'ssl'),
            'W3PANEL_VMAIL_BASE': str(self.root / 'vmail'),
            'W3PANEL_POSTFIX_DIR': str(self.root / 'postfix'),
            'W3PANEL_DOVECOT_DIR': str(self.root / 'dovecot'),
            'W3PANEL_DNS_DIR': str(self.root / 'dns'),
            'W3PANEL_CRON_DIR': str(self.root / 'cron.d'),
            'W3PANEL_NGINX_SITES_DIR': str(self.root / 'nginx-avail'),
            'W3PANEL_NGINX_ENABLED_DIR': str(self.root / 'nginx-enabled'),
            'W3PANEL_PHP_POOL_DIR': str(self.root / 'php-pools'),
        })
        self.env_patcher.start()
        self.sudo_patcher = patch('services.webserver.manager._has_sudo', return_value=False)
        self.sudo_patcher.start()

        for sub in ('nginx-avail', 'nginx-enabled', 'php-pools', 'postfix', 'dovecot'):
            (self.root / sub).mkdir(parents=True, exist_ok=True)

        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('webserver_choice', 'nginx')

        self.admin = User.objects.create_user('bkadmin', 'admin@example.test', 'Pass123!', role='admin')
        self.user_a = User.objects.create_user('alice', 'alice@example.test', 'Pass123!', role='user')
        self.user_b = User.objects.create_user('bob', 'bob@example.test', 'Pass123!', role='user')

        self.doc_root_a = self.root / 'home' / 'alice' / 'alice.example.com' / 'public_html'
        self.doc_root_a.mkdir(parents=True, exist_ok=True)
        (self.doc_root_a / 'index.html').write_text('<h1>Alice Site</h1>')
        # Plant a symlink pointing outside doc_root to ensure backup skips symlinks
        secret_file = self.root / 'host_secret.txt'
        secret_file.write_text('TOP_SECRET')
        (self.doc_root_a / 'leak_link.txt').symlink_to(secret_file)

        self.site_a = Website.objects.create(
            owner=self.user_a,
            domain='alice.example.com',
            doc_root=str(self.doc_root_a),
            php_version='8.3',
            framework='static',
            ssl_enabled=True,
        )
        self.db_maria = Database.objects.create(
            owner=self.user_a, name='alice_wp', db_type='mariadb', db_user='alice_wp'
        )
        self.db_pg = Database.objects.create(
            owner=self.user_a, name='alice_pg', db_type='postgresql', db_user='alice_pg'
        )
        self.mbox = Mailbox.objects.create(
            owner=self.user_a, email='info@alice.example.com', domain='alice.example.com', quota_mb=512
        )
        maildir = self.root / 'vmail' / 'alice.example.com' / 'info' / 'cur'
        maildir.mkdir(parents=True, exist_ok=True)
        (maildir / 'msg1.eml').write_text('Subject: Hello\n\nBody')

        self.fwd = EmailForwarder.objects.create(
            owner=self.user_a, source='sales@alice.example.com',
            destination='info@alice.example.com', domain='alice.example.com',
        )
        DNSRecord.objects.create(
            domain=self.site_a, record_type='A', name='@', value='203.0.113.10', ttl=3600
        )
        ssl_dir = self.root / 'ssl'
        ssl_dir.mkdir(parents=True, exist_ok=True)
        (ssl_dir / 'alice.example.com.crt').write_text('CERT-DATA')
        (ssl_dir / 'alice.example.com.key').write_text('KEY-DATA')

    def tearDown(self):
        self.sudo_patcher.stop()
        self.env_patcher.stop()
        self._tmp.cleanup()

    def _mock_dump_run(self, cmd, **kwargs):
        stdout = kwargs.get('stdout')
        if stdout is not None:
            stdout.write(b'-- SQL DUMP OK\nCREATE TABLE t1 (id INT);\n')
        return MagicMock(returncode=0, stdout=b'', stderr=b'')

    def test_create_and_inspect_full_backup_skips_symlinks(self):
        with patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            bk = create_backup(user=self.user_a, website=self.site_a)

        self.assertTrue(Path(bk.file_path).is_file())
        self.assertGreater(bk.size_bytes, 0)
        self.assertEqual(bk.backup_type, 'website')

        manifest = inspect_backup_archive(Path(bk.file_path))
        self.assertEqual(manifest['format'], 'w3panel-backup-v1')
        self.assertEqual(manifest['owner'], 'alice')
        self.assertEqual([w['domain'] for w in manifest['websites']], ['alice.example.com'])
        self.assertEqual(len(manifest['databases']), 2)
        self.assertEqual(manifest['mailboxes'][0]['email'], 'info@alice.example.com')
        self.assertEqual(len(manifest['ssl_certs']), 1)
        self.assertEqual(len(manifest['dns_records']), 1)

        with tarfile.open(bk.file_path, 'r:gz') as tar:
            names = tar.getnames()
            self.assertIn('files/alice.example.com/index.html', names)
            self.assertNotIn('files/alice.example.com/leak_link.txt', names)

    def test_inspect_rejects_path_traversal_and_symlinks(self):
        bad_traversal = self.root / 'bad_traversal.tar.gz'
        with tarfile.open(bad_traversal, 'w:gz') as tar:
            ti = tarfile.TarInfo('../evil.txt')
            payload = b'bad'
            ti.size = len(payload)
            tar.addfile(ti, io.BytesIO(payload))

        with self.assertRaises(ValueError):
            inspect_backup_archive(bad_traversal)

        bad_absolute = self.root / 'bad_absolute.tar.gz'
        with tarfile.open(bad_absolute, 'w:gz') as tar:
            ti = tarfile.TarInfo('/etc/passwd')
            payload = b'bad'
            ti.size = len(payload)
            tar.addfile(ti, io.BytesIO(payload))

        with self.assertRaises(ValueError):
            inspect_backup_archive(bad_absolute)

        bad_symlink = self.root / 'bad_symlink.tar.gz'
        with tarfile.open(bad_symlink, 'w:gz') as tar:
            ti = tarfile.TarInfo('files/evil_link')
            ti.type = tarfile.SYMTYPE
            ti.linkname = '/etc/passwd'
            tar.addfile(ti)

        with self.assertRaises(ValueError):
            inspect_backup_archive(bad_symlink)

    def test_granular_restore_and_cross_tenant_isolation(self):
        with patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            bk = create_backup(user=self.user_a, website=self.site_a)

        # Wipe files, DBs, maildir, SSL, DNS to verify selective restore
        (self.doc_root_a / 'index.html').write_text('WIPED')
        mail_msg = self.root / 'vmail' / 'alice.example.com' / 'info' / 'cur' / 'msg1.eml'
        mail_msg.unlink()
        (self.root / 'ssl' / 'alice.example.com.crt').unlink()
        DNSRecord.objects.filter(domain=self.site_a).delete()

        # Cross-tenant restore into user_b MUST fail before mutating anything
        with self.assertRaises(PermissionError):
            restore_backup(Path(bk.file_path), target_owner=self.user_b)
        self.assertEqual((self.doc_root_a / 'index.html').read_text(), 'WIPED')

        # Partial restore: files ONLY -> maildir & SSL/DNS remain absent
        with patch('services.webserver.manager.reload_webserver', return_value=True):
            summary = restore_backup(
                Path(bk.file_path),
                target_owner=self.user_a,
                restore_files=True,
                restore_databases=False,
                restore_emails=False,
                restore_ssl_dns=False,
            )
        self.assertEqual(summary['websites_restored'], 1)
        self.assertEqual((self.doc_root_a / 'index.html').read_text(), '<h1>Alice Site</h1>')
        self.assertFalse(mail_msg.exists())
        self.assertFalse((self.root / 'ssl' / 'alice.example.com.crt').exists())

        # Full component restore -> DB import via stdin + maildir + SSL + DNS restored
        recorded_cmds = []

        def fake_subproc(cmd, **kwargs):
            recorded_cmds.append(cmd)
            return MagicMock(returncode=0, stdout=b'', stderr=b'')

        with patch('services.backup.manager.subprocess.run', side_effect=fake_subproc), \
             patch('services.database.manager.subprocess.run', side_effect=fake_subproc), \
             patch('services.webserver.manager.reload_webserver', return_value=True):
            full_summary = restore_backup(
                Path(bk.file_path),
                target_owner=self.user_a,
                restore_files=True,
                restore_databases=True,
                restore_emails=True,
                restore_ssl_dns=True,
            )
        self.assertEqual(full_summary['databases_restored'], 2)
        self.assertEqual(full_summary['mailboxes_restored'], 1)
        self.assertEqual(full_summary['ssl_restored'], 1)
        self.assertEqual(full_summary['dns_restored'], 1)
        self.assertTrue(mail_msg.exists())
        self.assertEqual((self.root / 'ssl' / 'alice.example.com.crt').read_text(), 'CERT-DATA')
        self.assertTrue(DNSRecord.objects.filter(domain=self.site_a, value='203.0.113.10').exists())

    def test_safe_local_paths_and_sftp_no_cli_secrets(self):
        self.assertFalse(is_safe_local_backup_dir('/etc/backups')[0])
        self.assertFalse(is_safe_local_backup_dir('relative/path')[0])
        self.assertFalse(is_safe_local_backup_dir('/var/tmp/../etc')[0])
        self.assertTrue(is_safe_local_backup_dir('/mnt/offsite/backups')[0])

        dest = BackupDestination.objects.create(
            owner=self.user_a,
            name='Remote SFTP',
            dest_type='sftp',
            sftp_host='sftp.example.com',
            sftp_port=2222,
            sftp_user='bkpuser',
            sftp_password='SuperSecretPassword!',
            sftp_path='/remote/bk',
        )

        captured = {}

        def fake_sftp_run(cmd, **kwargs):
            captured['cmd'] = cmd
            captured['env'] = kwargs.get('env', {})
            return MagicMock(returncode=0, stdout='/remote/bk', stderr='')

        with patch('services.backup.manager.shutil.which', return_value='/usr/bin/sshpass'), \
             patch('services.backup.manager.subprocess.run', side_effect=fake_sftp_run):
            res = test_sftp_destination(dest)

        self.assertTrue(res['success'])
        self.assertNotIn('SuperSecretPassword!', ' '.join(captured['cmd']))
        self.assertEqual(captured['env'].get('SSHPASS'), 'SuperSecretPassword!')

    def test_scheduled_backups_cron_sync_and_retention(self):
        dest_dir = self.root / 'backups' / 'alice'
        dest_dir.mkdir(parents=True, exist_ok=True)
        old_file = dest_dir / 'old.tar.gz'
        old_file.write_bytes(b'old')
        old_bk = Backup.objects.create(
            owner=self.user_a, website=self.site_a, name='old.tar.gz', file_path=str(old_file), size_bytes=3
        )
        Backup.objects.filter(id=old_bk.id).update(created_at=timezone.now() - timedelta(days=10))

        BackupSchedule.objects.create(
            owner=self.user_a,
            website=self.site_a,
            name='Daily Site',
            frequency='daily',
            retention_days=7,
            is_active=True,
        )
        self.assertTrue(sync_backup_cron())
        cron_file = self.root / 'cron.d' / 'w3panel-backups'
        self.assertTrue(cron_file.exists())
        self.assertIn('run_backup_schedules', cron_file.read_text())

        with patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            res = run_due_backup_schedules()

        self.assertEqual(res['executed'], 1)
        self.assertEqual(res['pruned'], 1)
        self.assertFalse(Backup.objects.filter(id=old_bk.id).exists())
        self.assertFalse(old_file.exists())

    def test_admin_and_client_views_end_to_end(self):
        admin_client = Client()
        resp = admin_client.post('/login/', {'username': 'bkadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 302)

        with patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            r_create = admin_client.post('/backups/', {
                'owner_id': str(self.user_a.id),
                'website_id': str(self.site_a.id),
                'include_files': 'on',
                'include_databases': 'on',
                'include_emails': 'on',
                'include_ssl_dns': 'on',
            }, SERVER_PORT='2087')
        self.assertEqual(r_create.status_code, 302)
        bk = Backup.objects.filter(owner=self.user_a).first()
        self.assertIsNotNone(bk)

        r_page = admin_client.get('/backups/', SERVER_PORT='2087')
        self.assertEqual(r_page.status_code, 200)
        self.assertContains(r_page, bk.name)

        r_dl = admin_client.get(f'/backups/{bk.id}/download/', SERVER_PORT='2087')
        self.assertEqual(r_dl.status_code, 200)
        content = b''.join(r_dl.streaming_content)
        self.assertGreater(len(content), 50)

        r_dest_bad = admin_client.post('/backups/destinations/', {
            'action': 'create', 'name': 'EtcDest', 'dest_type': 'local', 'local_path': '/etc/backups',
        }, SERVER_PORT='2087', follow=True)
        self.assertEqual(r_dest_bad.status_code, 200)
        self.assertFalse(BackupDestination.objects.filter(name='EtcDest').exists())

        self.assertEqual(admin_client.get('/backups/destinations/', SERVER_PORT='2087').status_code, 200)
        self.assertEqual(admin_client.get('/backups/schedules/', SERVER_PORT='2087').status_code, 200)
        r_insp = admin_client.get(f'/backups/inspect/?backup_id={bk.id}', SERVER_PORT='2087')
        self.assertEqual(r_insp.status_code, 200)
        self.assertTrue(r_insp.json().get('success'))

        # Client portal test (port 2083, user_a & isolation against user_b)
        user_client = Client()
        r_ulogin = user_client.post('/user/login/', {'username': 'alice', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(r_ulogin.status_code, 302)

        r_upage = user_client.get('/user/backups/', SERVER_PORT='2083')
        self.assertEqual(r_upage.status_code, 200)
        self.assertContains(r_upage, bk.name)
        self.assertEqual(user_client.get('/user/backups/destinations/', SERVER_PORT='2083').status_code, 200)
        self.assertEqual(user_client.get('/user/backups/schedules/', SERVER_PORT='2083').status_code, 200)

        # User cannot configure local filesystem destination
        user_client.post('/user/backups/destinations/', {
            'action': 'create', 'name': 'HackLocal', 'dest_type': 'local', 'local_path': '/tmp/x',
        }, SERVER_PORT='2083')
        self.assertFalse(BackupDestination.objects.filter(name='HackLocal').exists())

        # User SFTP destination + schedule creation
        r_udest = user_client.post('/user/backups/destinations/', {
            'action': 'create',
            'name': 'AliceSFTP',
            'dest_type': 'sftp',
            'sftp_host': 'sftp.alice.test',
            'sftp_port': '22',
            'sftp_user': 'alicebk',
            'sftp_password': 'HiddenSecretValue',
            'sftp_path': '/bk',
        }, SERVER_PORT='2083', follow=True)
        self.assertEqual(r_udest.status_code, 200)
        self.assertContains(r_udest, 'AliceSFTP')
        self.assertNotContains(r_udest, 'HiddenSecretValue')

        r_usched = user_client.post('/user/backups/schedules/', {
            'action': 'create',
            'name': 'AliceDaily',
            'website_id': str(self.site_a.id),
            'frequency': 'daily',
            'retention_days': '14',
            'include_files': 'on',
        }, SERVER_PORT='2083', follow=True)
        self.assertEqual(r_usched.status_code, 200)
        self.assertContains(r_usched, 'AliceDaily')

        # Upload & restore via client portal
        archive_bytes = Path(bk.file_path).read_bytes()
        (self.doc_root_a / 'index.html').write_text('CHANGED')
        uploaded = SimpleUploadedFile('restore.tar.gz', archive_bytes, content_type='application/gzip')
        with patch('services.webserver.manager.reload_webserver', return_value=True), \
             patch('services.backup.manager.subprocess.run', side_effect=lambda *a, **kw: MagicMock(returncode=0, stdout=b'', stderr=b'')), \
             patch('services.database.manager.subprocess.run', side_effect=lambda *a, **kw: MagicMock(returncode=0, stdout=b'', stderr=b'')):
            r_up_res = user_client.post('/user/backups/upload-restore/', {
                'archive': uploaded,
                'restore_files': 'on',
            }, SERVER_PORT='2083')
        self.assertEqual(r_up_res.status_code, 302)
        self.assertEqual((self.doc_root_a / 'index.html').read_text(), '<h1>Alice Site</h1>')

        # Other user cannot download or delete Alice's backup
        bob_client = Client()
        bob_client.post('/user/login/', {'username': 'bob', 'password': 'Pass123!'}, SERVER_PORT='2083')
        self.assertEqual(bob_client.get(f'/user/backups/{bk.id}/download/', SERVER_PORT='2083').status_code, 404)
        self.assertEqual(bob_client.post(f'/user/backups/{bk.id}/delete/', SERVER_PORT='2083').status_code, 404)

        delete_backup(bk)
        self.assertFalse(Backup.objects.filter(id=bk.id).exists())
