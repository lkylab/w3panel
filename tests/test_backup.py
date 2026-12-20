"""Isolated tests for W3Panel Backup, Restore, Destinations & Schedules."""

import bz2
import hashlib
import io
import json
import os
import re
import sys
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
    materialize_backup_file,
    restore_backup,
    run_due_backup_schedules,
    sync_backup_cron,
    test_s3_destination,
    test_sftp_destination,
    validate_s3_destination,
)
from services.backup.manager import (
    _restic_binary,
    _restic_repo_config,
    _restic_repo_location,
    _s3_client,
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

    def _fake_restic_run(self, args, destination, user, timeout=900):
        command = args[0]
        if command == 'cat':
            return 1, '', 'repository not found'
        if command == 'init':
            return 0, 'initialized', ''
        if command == 'backup':
            summary = json.dumps({
                'message_type': 'summary',
                'snapshot_id': 'abcdef1234567890',
                'data_added': 1234,
            })
            return 0, summary, ''
        if command == 'restore':
            target_idx = args.index('--target') + 1
            target_root = Path(args[target_idx])
            includes = [args[i + 1] for i, v in enumerate(args) if v == '--include' and i + 1 < len(args)]
            meta_dir = target_root / (str(self.root).lstrip('/')) / 'backups' / '.restic-stage' / 'alice' / 'alice.example.com'
            meta_dir.mkdir(parents=True, exist_ok=True)
            manifest = {
                'format': 'w3panel-backup-v1',
                'owner': 'alice',
                'scope': 'website',
                'websites': [{'domain': 'alice.example.com', 'doc_root': str(self.doc_root_a)}],
                'includes': {'files': True, 'databases': False, 'emails': False, 'ssl_dns': False},
                'restic_paths': {
                    'meta_stage': str(self.root / 'backups' / '.restic-stage' / 'alice' / 'alice.example.com'),
                    'sites': {'alice.example.com': str(self.doc_root_a)},
                    'maildirs': {},
                },
            }
            (meta_dir / 'w3panel_backup.json').write_text(json.dumps(manifest))
            if not includes or any(str(self.doc_root_a) in inc for inc in includes):
                restored_doc = target_root / str(self.doc_root_a).lstrip('/')
                restored_doc.mkdir(parents=True, exist_ok=True)
                (restored_doc / 'index.html').write_text('<h1>Alice Site</h1>')
            return 0, 'restored', ''
        if command == 'forget':
            return 0, '', ''
        return 0, '', ''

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

    def test_s3_destination_validation_and_in_process_credentials(self):
        dest = BackupDestination.objects.create(
            owner=self.user_a, name='AWS S3', dest_type='s3',
            s3_bucket='w3panel-backups', s3_region='eu-west-1',
            s3_access_key='AKIAEXAMPLE', s3_secret_key='SecretKeyValue',
            s3_prefix='panel',
        )
        ok, err = validate_s3_destination(dest)
        self.assertTrue(ok, err)

        dest.s3_bucket = '../escape'
        self.assertFalse(validate_s3_destination(dest)[0])
        dest.s3_bucket = 'w3panel-backups'
        dest.s3_secret_key = ''
        self.assertFalse(validate_s3_destination(dest)[0])
        dest.s3_secret_key = 'SecretKeyValue'
        dest.s3_endpoint = 'file:///etc/passwd'
        self.assertFalse(validate_s3_destination(dest)[0])
        dest.s3_endpoint = ''

        compatible = BackupDestination.objects.create(
            owner=self.user_a, name='MinIO', dest_type='s3_compatible',
            s3_bucket='backups', s3_endpoint='https://minio.example.test',
        )
        self.assertFalse(validate_s3_destination(compatible)[0])
        compatible.s3_access_key = 'MINIOKEY'
        compatible.s3_secret_key = 'MiniOSecret'
        self.assertTrue(validate_s3_destination(compatible)[0])

        fake_boto3 = MagicMock()
        fake_config = MagicMock()
        with patch.dict(sys.modules, {
            'boto3': fake_boto3,
            'botocore': MagicMock(),
            'botocore.config': fake_config,
        }):
            _s3_client(dest)
        kwargs = fake_boto3.client.call_args.kwargs
        self.assertEqual(kwargs['aws_access_key_id'], 'AKIAEXAMPLE')
        self.assertEqual(kwargs['aws_secret_access_key'], 'SecretKeyValue')
        self.assertEqual(kwargs['region_name'], 'eu-west-1')
        self.assertNotIn('endpoint_url', kwargs)
        self.assertEqual(fake_config.Config.call_args.kwargs['signature_version'], 's3v4')

        # Blank credentials fall back to boto3's default chain (IAM role / env).
        fake_boto3.reset_mock()
        dest.s3_access_key = ''
        dest.s3_secret_key = ''
        with patch.dict(sys.modules, {
            'boto3': fake_boto3,
            'botocore': MagicMock(),
            'botocore.config': fake_config,
        }):
            _s3_client(dest)
        kwargs = fake_boto3.client.call_args.kwargs
        self.assertNotIn('aws_access_key_id', kwargs)
        self.assertNotIn('aws_secret_access_key', kwargs)

    def test_s3_backup_lifecycle_with_mocked_client(self):
        dest = BackupDestination.objects.create(
            owner=self.user_a, name='S3 Remote', dest_type='s3',
            s3_bucket='w3panel-backups', s3_region='us-east-1',
            s3_access_key='AKIAEXAMPLE', s3_secret_key='SecretKeyValue',
            s3_prefix='panel/alice',
        )
        client = MagicMock()
        stored = {}

        def fake_upload(src, bucket, key):
            stored['bytes'] = Path(src).read_bytes()
            stored['key'] = key

        def fake_download(bucket, key, dst):
            Path(dst).write_bytes(stored['bytes'])

        client.upload_file.side_effect = fake_upload
        client.download_file.side_effect = fake_download

        with patch('services.backup.manager._s3_client', return_value=client):
            res = test_s3_destination(dest)
        self.assertTrue(res['success'])
        client.head_bucket.assert_called_once_with(Bucket='w3panel-backups')
        self.assertEqual(dest.last_status, 'OK')
        dest.refresh_from_db()
        self.assertEqual(dest.last_status, 'OK')

        with patch('services.backup.manager._s3_client', return_value=client), \
             patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            bk = create_backup(user=self.user_a, website=self.site_a, destination=dest)

        self.assertEqual(bk.file_path, '')
        self.assertEqual(bk.remote_path, 'panel/alice/' + bk.name)
        self.assertEqual(stored['key'], bk.remote_path)
        self.assertGreater(len(stored['bytes']), 50)
        client.upload_file.assert_called_once()

        with patch('services.backup.manager._s3_client', return_value=client), \
             tempfile.TemporaryDirectory() as tmp_dir:
            local = materialize_backup_file(bk, Path(tmp_dir))
            manifest = inspect_backup_archive(local)
        self.assertEqual(manifest['format'], 'w3panel-backup-v1')
        client.download_file.assert_called_once_with('w3panel-backups', bk.remote_path, str(local))

        client.delete_object.reset_mock()
        with patch('services.backup.manager._s3_client', return_value=client):
            self.assertTrue(delete_backup(bk))
        client.delete_object.assert_called_once_with(Bucket='w3panel-backups', Key=bk.remote_path)
        self.assertFalse(Backup.objects.filter(id=bk.id).exists())

    def test_admin_and_user_s3_destination_views(self):
        admin_client = Client()
        admin_client.post('/login/', {'username': 'bkadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        admin_client.post('/backups/destinations/', {
            'action': 'create', 'name': 'Admin S3', 'dest_type': 's3_compatible',
            's3_bucket': 'admin-backups', 's3_region': 'us-east-1',
            's3_endpoint': 'https://minio.example.test',
            's3_access_key': 'ADMINKEY', 's3_secret_key': 'AdminSecret',
            's3_prefix': 'admin',
        }, SERVER_PORT='2087')
        dest = BackupDestination.objects.get(name='Admin S3')
        self.assertEqual(dest.dest_type, 's3_compatible')
        page = admin_client.get('/backups/destinations/', SERVER_PORT='2087')
        self.assertNotContains(page, 'AdminSecret')

        with patch('services.backup.manager._s3_client', return_value=MagicMock()):
            r_test = admin_client.post('/backups/destinations/', {
                'action': 'test', 'destination_id': str(dest.id),
            }, SERVER_PORT='2087', follow=True)
        self.assertContains(r_test, 'S3 connection successful')

        user_client = Client()
        user_client.post('/user/login/', {'username': 'alice', 'password': 'Pass123!'}, SERVER_PORT='2083')
        user_client.post('/user/backups/destinations/', {
            'action': 'create', 'name': 'BadS3', 'dest_type': 's3',
            's3_bucket': 'somebucket', 's3_access_key': 'ONLYKEY',
        }, SERVER_PORT='2083')
        self.assertFalse(BackupDestination.objects.filter(name='BadS3').exists())

        user_client.post('/user/backups/destinations/', {
            'action': 'create', 'name': 'AliceS3', 'dest_type': 's3',
            's3_bucket': 'alice-backups', 's3_region': 'us-east-1',
            's3_access_key': 'USERKEY', 's3_secret_key': 'UserS3Secret',
            's3_prefix': 'alice',
        }, SERVER_PORT='2083')
        user_dest = BackupDestination.objects.get(name='AliceS3')
        self.assertEqual(user_dest.owner_id, self.user_a.id)
        page = user_client.get('/user/backups/destinations/', SERVER_PORT='2083')
        self.assertNotContains(page, 'UserS3Secret')
        self.assertContains(page, 'AliceS3')

        with patch('services.backup.manager._s3_client', return_value=MagicMock()):
            r_test = user_client.post('/user/backups/destinations/', {
                'action': 'test', 'destination_id': str(user_dest.id),
            }, SERVER_PORT='2083', follow=True)
        self.assertContains(r_test, 'S3 connection successful')

    def test_incremental_backup_to_s3_with_mocked_restic(self):
        dest = BackupDestination.objects.create(
            owner=self.user_a, name='Restic S3', dest_type='s3',
            s3_bucket='restic-backups', s3_region='us-east-1',
            s3_access_key='AK', s3_secret_key='SK', s3_prefix='w3panel',
        )
        calls = []

        def fake_run(args, destination, user, timeout=900):
            calls.append(list(args))
            return self._fake_restic_run(args, destination, user, timeout)

        with patch('services.backup.manager._run_restic', side_effect=fake_run), \
             patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            bk = create_backup(
                user=self.user_a, website=self.site_a, destination=dest, backup_mode='incremental'
            )

        self.assertEqual(bk.engine, 'restic')
        self.assertEqual(bk.backup_mode, 'incremental')
        self.assertEqual(bk.restic_snapshot, 'abcdef1234567890')
        self.assertEqual(bk.file_path, '')
        self.assertEqual(bk.size_bytes, 1234)
        repo, _ = _restic_repo_location(dest, self.user_a)
        self.assertEqual(repo, 's3:s3.us-east-1.amazonaws.com/restic-backups/w3panel/w3panel-restic')
        self.assertEqual(bk.restic_repo, repo)
        self.assertTrue(any(c[0] == 'init' for c in calls))
        backup_call = next(c for c in calls if c[0] == 'backup')
        self.assertIn('--group-by', backup_call)
        self.assertIn('host', backup_call)
        self.assertIn(str(self.doc_root_a), backup_call)

        from services.backup import manifest_from_backup_record, restore_backup_record
        manifest = manifest_from_backup_record(bk)
        self.assertEqual(manifest['backup_mode'], 'incremental')
        self.assertEqual(manifest['owner'], 'alice')
        self.assertEqual(manifest['restic_paths']['sites']['alice.example.com'], str(self.doc_root_a))

        # Direct component restore from Restic without tar round-trip
        (self.doc_root_a / 'index.html').write_text('WIPED')
        with patch('services.backup.manager._run_restic', side_effect=fake_run), \
             patch('services.webserver.manager.reload_webserver', return_value=True):
            res_summary = restore_backup_record(
                bk, target_owner=self.user_a, restore_files=True,
                restore_databases=False, restore_emails=False, restore_ssl_dns=False,
            )
        self.assertEqual(res_summary['websites_restored'], 1)
        self.assertEqual((self.doc_root_a / 'index.html').read_text(), '<h1>Alice Site</h1>')

        with patch('services.backup.manager._run_restic', side_effect=fake_run), \
             tempfile.TemporaryDirectory() as tmp_dir:
            local = materialize_backup_file(bk, Path(tmp_dir))
            restored = inspect_backup_archive(local)
        self.assertEqual(restored['owner'], 'alice')
        self.assertTrue(any(c[0] == 'restore' for c in calls))

        with patch('services.backup.manager._run_restic', side_effect=fake_run):
            self.assertTrue(delete_backup(bk))
        self.assertTrue(any(c[0] == 'forget' and '--prune' in c for c in calls))
        self.assertFalse(Backup.objects.filter(id=bk.id).exists())

    def test_restic_repo_urls_and_0600_password_file(self):
        sftp_dest = BackupDestination.objects.create(
            owner=self.user_a, name='Restic SFTP', dest_type='sftp',
            sftp_host='sftp.example.com', sftp_port=2222, sftp_user='bkuser',
            sftp_password='SftpSecret', sftp_path='/srv/restic',
            restic_password='CustomResticPassphrase!',
        )
        repo, _ = _restic_repo_location(sftp_dest, self.user_a)
        self.assertEqual(repo, 'sftp://bkuser@sftp.example.com:2222//srv/restic/w3panel-restic')

        with patch('services.backup.manager.shutil.which', return_value='/usr/bin/sshpass'):
            cfg = _restic_repo_config(sftp_dest, self.user_a)
        try:
            self.assertEqual(cfg['env'].get('SSHPASS'), 'SftpSecret')
            sftp_cmd_opt = next(o for o in cfg['options'] if str(o).startswith('sftp.command='))
            self.assertIn('sshpass -e ssh -p 2222', sftp_cmd_opt)
            self.assertIn('bkuser@sftp.example.com', sftp_cmd_opt)
            self.assertIn('-s sftp', sftp_cmd_opt)
            pw_file = Path(cfg['env']['RESTIC_PASSWORD_FILE'])
            self.assertTrue(pw_file.is_file())
            self.assertEqual(pw_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(pw_file.read_text().strip(), 'CustomResticPassphrase!')
        finally:
            for p in cfg['cleanup']:
                p.unlink(missing_ok=True)

        # Auto-generated repo key persists independently of SECRET_KEY changes
        compatible = BackupDestination.objects.create(
            owner=self.user_a, name='Restic MinIO', dest_type='s3_compatible',
            s3_bucket='bk', s3_endpoint='https://minio.example.test',
            s3_access_key='MINIOKEY', s3_secret_key='MiniOSecret', s3_region='us-east-1',
            s3_prefix='srv1',
        )
        repo, _ = _restic_repo_location(compatible, self.user_a)
        self.assertEqual(repo, 's3:https://minio.example.test/bk/srv1/w3panel-restic')
        cfg = _restic_repo_config(compatible, self.user_a)
        try:
            first_pw = Path(cfg['env']['RESTIC_PASSWORD_FILE']).read_text().strip()
            self.assertTrue(len(first_pw) >= 20)
            self.assertEqual(cfg['env'].get('AWS_ACCESS_KEY_ID'), 'MINIOKEY')
            self.assertEqual(cfg['env'].get('AWS_SECRET_ACCESS_KEY'), 'MiniOSecret')
            self.assertEqual(cfg['env'].get('AWS_DEFAULT_REGION'), 'us-east-1')
            self.assertIn('s3.bucket-lookup=path', cfg['options'])
        finally:
            for p in cfg['cleanup']:
                p.unlink(missing_ok=True)

        with self.settings(SECRET_KEY='completely-different-secret-key'):
            cfg2 = _restic_repo_config(compatible, self.user_a)
            try:
                self.assertEqual(Path(cfg2['env']['RESTIC_PASSWORD_FILE']).read_text().strip(), first_pw)
            finally:
                for p in cfg2['cleanup']:
                    p.unlink(missing_ok=True)

    def test_batched_restic_retention_pruning_and_mode_isolation(self):
        dest = BackupDestination.objects.create(
            owner=self.user_a, name='BatchS3', dest_type='s3',
            s3_bucket='restic-backups', s3_region='us-east-1',
            s3_access_key='AK', s3_secret_key='SK',
        )
        old_inc1 = Backup.objects.create(
            owner=self.user_a, website=self.site_a, destination=dest,
            name='inc1', backup_mode='incremental', engine='restic', restic_snapshot='snap0001',
        )
        old_inc2 = Backup.objects.create(
            owner=self.user_a, website=self.site_a, destination=dest,
            name='inc2', backup_mode='incremental', engine='restic', restic_snapshot='snap0002',
        )
        old_full = Backup.objects.create(
            owner=self.user_a, website=self.site_a, destination=dest,
            name='full_old.tar.gz', backup_mode='full', engine='tar',
        )
        cutoff_dt = timezone.now() - timedelta(days=10)
        Backup.objects.filter(id__in=[old_inc1.id, old_inc2.id, old_full.id]).update(created_at=cutoff_dt)

        sched = BackupSchedule.objects.create(
            owner=self.user_a, website=self.site_a, destination=dest,
            name='IncSched', frequency='daily', backup_mode='incremental', retention_days=7,
        )

        calls = []

        def track_restic(args, d, u, timeout=900):
            calls.append(list(args))
            return self._fake_restic_run(args, d, u, timeout)

        with patch('services.backup.manager._run_restic', side_effect=track_restic), \
             patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            res = run_due_backup_schedules(force=True, schedule_id=sched.id)

        self.assertEqual(res['executed'], 1)
        self.assertEqual(res['pruned'], 2)
        forget_calls = [c for c in calls if c[0] == 'forget']
        self.assertEqual(len(forget_calls), 1)
        self.assertIn('snap0001', forget_calls[0])
        self.assertIn('snap0002', forget_calls[0])
        self.assertIn('--prune', forget_calls[0])
        # Full-mode backup must NOT be pruned by an incremental schedule
        self.assertTrue(Backup.objects.filter(id=old_full.id).exists())

    def test_backup_mode_in_manual_and_scheduled_views(self):
        dest = BackupDestination.objects.create(
            owner=self.user_a, name='Restic Dest', dest_type='s3',
            s3_bucket='restic-backups', s3_region='us-east-1',
            s3_access_key='AK', s3_secret_key='SK',
        )
        admin_client = Client()
        admin_client.post('/login/', {'username': 'bkadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        with patch('services.backup.manager._run_restic', side_effect=self._fake_restic_run), \
             patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            admin_client.post('/backups/', {
                'owner_id': str(self.user_a.id),
                'website_id': str(self.site_a.id),
                'destination_id': str(dest.id),
                'backup_mode': 'incremental',
                'include_files': 'on',
            }, SERVER_PORT='2087')
        manual = Backup.objects.get(owner=self.user_a, backup_mode='incremental')
        self.assertEqual(manual.engine, 'restic')

        user_client = Client()
        user_client.post('/user/login/', {'username': 'alice', 'password': 'Pass123!'}, SERVER_PORT='2083')
        user_client.post('/user/backups/schedules/', {
            'action': 'create',
            'name': 'Hourly Incremental',
            'destination_id': str(dest.id),
            'frequency': 'daily',
            'backup_mode': 'incremental',
            'retention_days': '7',
        }, SERVER_PORT='2083')
        sched = BackupSchedule.objects.get(name='Hourly Incremental')
        self.assertEqual(sched.backup_mode, 'incremental')

        with patch('services.backup.manager._run_restic', side_effect=self._fake_restic_run), \
             patch('services.backup.manager.subprocess.run', side_effect=self._mock_dump_run):
            res = run_due_backup_schedules(force=True, schedule_id=sched.id)
        self.assertEqual(res['executed'], 1)
        self.assertTrue(Backup.objects.filter(
            owner=self.user_a, backup_mode='incremental', engine='restic'
        ).exclude(id=manual.id).exists())

    def _fake_restic_download(self, payload: bytes, checksum: str):
        sums = f'{checksum}  restic_0.20.0_linux_amd64.bz2\n'.encode()

        class FakeResponse:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.data

        def fake_urlopen(req, timeout=None):
            if req.full_url.endswith('SHA256SUMS'):
                return FakeResponse(sums)
            if req.full_url.endswith('.bz2'):
                return FakeResponse(payload)
            raise AssertionError(f'Unexpected URL: {req.full_url}')

        return fake_urlopen

    def test_restic_auto_install_downloads_verified_binary(self):
        binary_bytes = b'\x7fELFrestic-test-binary'
        payload = bz2.compress(binary_bytes)
        fake_urlopen = self._fake_restic_download(payload, hashlib.sha256(payload).hexdigest())
        install_dir = self.root / 'restic-bin'

        with patch.dict(os.environ, {'W3PANEL_RESTIC_DIR': str(install_dir)}), \
             patch('services.backup.manager.shutil.which', return_value=None), \
             patch('services.backup.manager.platform.machine', return_value='x86_64'), \
             patch('services.backup.manager.urlopen', side_effect=fake_urlopen):
            path = _restic_binary()

        self.assertEqual(path, str(install_dir / 'restic'))
        installed = Path(path)
        self.assertTrue(installed.is_file())
        self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
        self.assertEqual(installed.read_bytes(), binary_bytes)

    def test_restic_auto_install_rejects_checksum_mismatch(self):
        payload = bz2.compress(b'\x7fELFbad-binary')
        fake_urlopen = self._fake_restic_download(payload, '0' * 64)
        install_dir = self.root / 'restic-bad'

        with patch.dict(os.environ, {'W3PANEL_RESTIC_DIR': str(install_dir)}), \
             patch('services.backup.manager.shutil.which', return_value=None), \
             patch('services.backup.manager.platform.machine', return_value='x86_64'), \
             patch('services.backup.manager.urlopen', side_effect=fake_urlopen):
            with self.assertRaises(RuntimeError) as ctx:
                _restic_binary()

        self.assertIn('checksum mismatch', str(ctx.exception))
        self.assertFalse((install_dir / 'restic').exists())


class BackupRestoreToggleUITests(TestCase):
    """Backup & Restore page must show exactly one form at a time (mode switch)."""

    def setUp(self):
        SystemSetting.set('initial_setup_completed', 'true')
        self.admin = User.objects.create_user('toggleadmin', 'admin@example.test', 'Pass123!', role='admin')
        self.user_a = User.objects.create_user('togglesuer', 'alice@example.test', 'Pass123!', role='user')

    def _assert_single_form_ui(self, html: str):
        # Mode switch exists with both options
        self.assertIn('mode = \'backup\'', html)
        self.assertIn('mode = \'restore\'', html)
        self.assertIn("Create Backup", html)
        self.assertIn("Restore from Archive", html)
        # Both forms render but are Alpine-gated: only one visible at a time
        backup_panel = re.search(r'<div x-show="mode === \'backup\'"[^>]*>', html)
        restore_panel = re.search(r'<div x-show="mode === \'restore\'"[^>]*>', html)
        self.assertIsNotNone(backup_panel, 'backup form panel missing')
        self.assertIsNotNone(restore_panel, 'restore form panel missing')
        for panel in (backup_panel.group(0), restore_panel.group(0)):
            self.assertIn('x-cloak', panel, 'form panel must start hidden until Alpine picks a mode')
        # The old two-card side-by-side layout must be gone
        self.assertNotIn('grid grid-cols-1 lg:grid-cols-2 gap-6', html)

    def test_admin_backups_page_uses_mode_switch(self):
        client = Client()
        client.post('/login/', {'username': 'toggleadmin', 'password': 'Pass123!'}, SERVER_PORT='2087')
        resp = client.get('/backups/', SERVER_PORT='2087')
        self.assertEqual(resp.status_code, 200)
        self._assert_single_form_ui(resp.content.decode('utf-8'))

    def test_user_backups_page_uses_mode_switch(self):
        client = Client()
        client.post('/user/login/', {'username': 'togglesuer', 'password': 'Pass123!'}, SERVER_PORT='2083')
        resp = client.get('/user/backups/', SERVER_PORT='2083')
        self.assertEqual(resp.status_code, 200)
        self._assert_single_form_ui(resp.content.decode('utf-8'))
