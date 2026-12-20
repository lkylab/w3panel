"""Isolated tests for the native w3panel CLI backend (w3cli)."""
import io
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase

from packages.core.models import (
    APIToken,
    Backup,
    CronJob,
    DNSRecord,
    Database,
    DatabaseUser,
    EmailCatchAll,
    EmailForwarder,
    FTPAccount,
    Mailbox,
    Package,
    SystemSetting,
    User,
    Website,
)


def _run(*args, **kwargs):
    out = io.StringIO()
    call_command('w3cli', *args, stdout=out, **kwargs)
    return out.getvalue()


class W3CliTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create_user('cliadmin', 'a@local.test', 'Pass123!', role='admin')

    def test_info_and_settings(self):
        out = _run('info')
        self.assertIn('users:', out)
        self.assertIn('sites:', out)
        _run('setting', 'set', 'cli_test_key', 'hello')
        self.assertEqual(_run('setting', 'get', 'cli_test_key').strip(), 'hello')
        self.assertIn('cli_test_key=hello', _run('setting', 'list'))

    def test_package_and_user_lifecycle(self):
        _run('package', 'create', 'Starter', '--sites', '5', '--dbs', '3')
        self.assertIn('Starter', _run('package', 'list'))

        with tempfile.TemporaryDirectory() as users_dir, \
                patch.dict(os.environ, {'W3PANEL_PASSWORD': 'UserPass123!'}), \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)), \
                patch('pwd.getpwnam', side_effect=KeyError), \
                patch('grp.getgrnam', side_effect=KeyError), \
                patch('services.webserver.sync_system_user_shell', return_value=True) as m_sh, \
                patch('services.webserver.sync_system_user_password', return_value=True) as m_pw, \
                patch('services.webserver.sync_system_user_status', return_value=True) as m_st, \
                patch('services.webserver.create_vhost') as m_vh, \
                patch('packages.core.management.commands.w3cli.cleanup_tenant_resources') as m_clean:
            _run('user', 'create', 'clitenant', '--email', 't@local.test',
                 '--package', 'Starter', '--shell', '--domain', 'cli.example.com')
            m_sh.assert_called_with('clitenant', True)
            m_pw.assert_called_with('clitenant', 'UserPass123!')
            m_vh.assert_called_once()
            self.assertIn('clitenant', _run('user', 'list'))

            _run('user', 'shell', 'clitenant', 'off')
            m_sh.assert_called_with('clitenant', False)

            _run('user', 'suspend', 'clitenant')
            m_st.assert_called_with('clitenant', False)
            _run('user', 'unsuspend', 'clitenant')
            m_st.assert_called_with('clitenant', True)

            _run('user', 'passwd', 'clitenant')
            u = User.objects.get(username='clitenant')
            u.is_2fa_enabled = True
            u.otp_secret = 'ABCDEF'
            u.save()
            _run('user', 'disable-2fa', 'clitenant')
            u.refresh_from_db()
            self.assertFalse(u.is_2fa_enabled)

            _run('user', 'fix-home', 'clitenant')

            with patch('sys.stdin.isatty', return_value=False):
                with self.assertRaises(CommandError):
                    _run('user', 'delete', 'clitenant')  # requires --yes non-interactively
            _run('user', 'delete', 'clitenant', '--yes')
            m_clean.assert_called_once()
            self.assertFalse(User.objects.filter(username='clitenant').exists())

        _run('package', 'delete', 'Starter')
        self.assertNotIn('Starter', _run('package', 'list'))

    def test_site_webserver_and_dns(self):
        u = User.objects.create_user('sitetenant', 's@local.test', 'Pass123!', role='user')
        with tempfile.TemporaryDirectory() as users_dir, \
                patch('services.webserver.manager._get_users_base_dir', return_value=Path(users_dir)), \
                patch('services.webserver.create_vhost') as m_vh, \
                patch('services.webserver.create_user_php_pool') as m_pool, \
                patch('services.webserver.reload_webserver') as m_rel, \
                patch('services.ssl.issue_certificate', return_value={'success': True}) as m_ssl, \
                patch('services.webserver.switch_webserver', return_value={'success': True}) as m_sw, \
                patch('services.dns.export_zone_file', return_value={'success': True}) as m_exp, \
                patch('packages.core.management.commands.w3cli.cleanup_website_resources') as m_clean:
            _run('site', 'create', 'app.example.com', '--user', 'sitetenant', '--php', '8.3')
            self.assertIn('app.example.com', _run('site', 'list', '--user', 'sitetenant'))
            _run('site', 'suspend', 'app.example.com')
            self.assertFalse(Website.objects.get(domain='app.example.com').is_active)
            _run('site', 'unsuspend', 'app.example.com')
            self.assertTrue(Website.objects.get(domain='app.example.com').is_active)
            _run('site', 'php', 'app.example.com', '8.4')
            m_pool.assert_called_with(username='sitetenant', php_version='8.4')
            _run('site', 'ssl', 'app.example.com')
            m_ssl.assert_called_once()
            _run('site', 'reload')
            m_rel.assert_called()

            _run('webserver', 'status')
            _run('webserver', 'switch', 'nginx')
            m_sw.assert_called_once()

            _run('dns', 'add', 'app.example.com', 'TXT', '@', 'v=spf1 ~all')
            rec = DNSRecord.objects.get(domain__domain='app.example.com', record_type='TXT')
            self.assertIn('v=spf1', _run('dns', 'list', 'app.example.com'))
            _run('dns', 'export', 'app.example.com')
            _run('dns', 'delete', 'app.example.com', str(rec.id))
            self.assertEqual(m_exp.call_count, 3)

            _run('site', 'delete', 'app.example.com', '--yes')
            m_clean.assert_called_once()
            self.assertFalse(Website.objects.filter(domain='app.example.com').exists())

    def test_db_mail_ftp_cron_backup_token(self):
        u = User.objects.create_user('svctenant', 'sv@local.test', 'Pass123!', role='user')
        env = {
            'W3PANEL_DB_PASSWORD': 'DbPass123!',
            'W3PANEL_MAIL_PASSWORD': 'MailPass123!',
            'W3PANEL_FTP_PASSWORD': 'FtpPass123!',
        }
        with patch.dict(os.environ, env), \
                patch('services.database.create_database', return_value={'success': True}), \
                patch('services.database.delete_database', return_value={'success': True}), \
                patch('services.database.create_database_user', return_value={'success': True}), \
                patch('services.database.delete_database_user', return_value={'success': True}), \
                patch('services.mail.create_mailbox', return_value={'success': True}), \
                patch('services.mail.remove_mailbox_sieve'), \
                patch('services.mail.delete_mailbox', return_value={'success': True}), \
                patch('services.mail.create_mail_alias', return_value={'success': True}), \
                patch('services.mail.delete_mail_alias', return_value={'success': True}), \
                patch('services.mail.set_domain_catchall', return_value={'success': True}), \
                patch('services.mail.delete_domain_catchall', return_value={'success': True}), \
                patch('services.ftp.create_ftp_user', return_value={'success': True}), \
                patch('services.ftp.delete_ftp_user', return_value={'success': True}), \
                patch('services.cron.sync_cron_jobs', return_value={'success': True}), \
                patch('services.backup.create_user_backup', return_value={'success': True}), \
                patch('services.backup.delete_backup', return_value=True), \
                patch('services.backup.run_due_backup_schedules', return_value={'executed': 1, 'failed': 0, 'pruned': 0}):
            _run('db', 'create', 'svc_db', '--user', 'svctenant', '--db-user', 'svc_u')
            self.assertIn('svc_db', _run('db', 'list'))
            _run('db', 'create-user', 'svc_u2', '--user', 'svctenant')
            self.assertIn('svc_u2', _run('db', 'users'))
            _run('db', 'delete-user', 'svc_u2', '--user', 'svctenant', '--yes')
            _run('db', 'delete', 'svc_db', '--user', 'svctenant', '--yes')

            _run('mail', 'create', 'hi@svc.test', '--user', 'svctenant')
            self.assertIn('hi@svc.test', _run('mail', 'list'))
            _run('mail', 'forwarder-add', 'f@svc.test', 'dest@other.test', '--user', 'svctenant')
            self.assertIn('f@svc.test', _run('mail', 'forwarder-list'))
            _run('mail', 'catchall-set', 'svc.test', 'discard', '--user', 'svctenant')
            self.assertIn('svc.test', _run('mail', 'catchall-list'))
            _run('mail', 'catchall-delete', 'svc.test')
            _run('mail', 'forwarder-delete', 'f@svc.test')
            _run('mail', 'delete', 'hi@svc.test', '--yes')

            _run('ftp', 'create', 'ftp_svc', '--user', 'svctenant', '--dir', '/public_html')
            self.assertIn('ftp_svc', _run('ftp', 'list'))
            _run('ftp', 'delete', 'ftp_svc', '--yes')

            _run('cron', 'add', '--user', 'svctenant', '--schedule', '0 * * * *', '--command', 'echo ok')
            job = CronJob.objects.get(owner=u)
            self.assertIn('echo ok', _run('cron', 'list'))
            _run('cron', 'sync', 'svctenant')
            _run('cron', 'delete', str(job.id))

            _run('backup', 'create', 'svctenant')
            bk = Backup.objects.create(owner=u, name='b1', backup_type='full', status='completed')
            self.assertIn('b1', _run('backup', 'list'))
            self.assertIn('executed=1', _run('backup', 'run-schedules', '--force'))
            _run('backup', 'delete', str(bk.id), '--yes')

            raw = _run('token', 'create', 'cli-tok', '--user', 'svctenant').strip()
            self.assertEqual(len(raw), 64)
            tok = APIToken.objects.get(user=u, name='cli-tok')
            self.assertIn('cli-tok', _run('token', 'list'))
            _run('token', 'delete', str(tok.id))
