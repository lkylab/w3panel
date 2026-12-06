"""
W3Panel v2 — Modular Panel Migrators & Full cPanel Migration Plugin Tests
"""
import gzip
import io
import json
import os
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase

from packages.core.models import (
    CronJob,
    Database,
    DNSRecord,
    FTPAccount,
    Mailbox,
    Package,
    SystemSetting,
    User,
    Website,
)


def _add_tar_bytes(tar: tarfile.TarFile, arcname: str, data: bytes):
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _build_cpanel_tarball(dest_path: Path, username: str = 'testacct') -> Path:
    root = f'cpmove-{username}'
    with tarfile.open(dest_path, 'w:gz') as tar:
        _add_tar_bytes(
            tar,
            f'{root}/cp/{username}',
            (
                f'USER={username}\n'
                f'CONTACTEMAIL=owner@example.com\n'
                f'DNS=example.com\n'
                f'IP=198.51.100.5\n'
                f'PLAN=AgencyPlan\n'
                f'OWNER=root\n'
                f'BWLIMIT=53687091200\n'
                f'MAXSQL=10\n'
                f'MAXPOP=25\n'
                f'MAXFTP=5\n'
            ).encode(),
        )
        _add_tar_bytes(tar, f'{root}/quota', b'2147483648\n')
        _add_tar_bytes(tar, f'{root}/passwd', f'{username}:x:1001:1001::/home/{username}:/bin/bash\n'.encode())
        _add_tar_bytes(
            tar,
            f'{root}/userdata/main',
            (
                '---\n'
                'main_domain: example.com\n'
                'addon_domains:\n'
                '  addon.net: addon.example.com\n'
                'parked_domains:\n'
                '  - alias.example.org\n'
                'sub_domains:\n'
                '  - blog.example.com\n'
                '  - addon.example.com\n'
            ).encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/userdata/example.com',
            (
                '---\n'
                f'documentroot: /home/{username}/public_html\n'
                f'homedir: /home/{username}\n'
                'ip: 198.51.100.5\n'
                'phpversion: ea-php82\n'
            ).encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/userdata/addon.net',
            (
                '---\n'
                f'documentroot: /home/{username}/public_html/addon.net\n'
                f'homedir: /home/{username}\n'
                'phpversion: ea-php83\n'
            ).encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/userdata/blog.example.com',
            (
                '---\n'
                f'documentroot: /home/{username}/public_html/blog\n'
                f'homedir: /home/{username}\n'
                'phpversion: ea-php81\n'
            ).encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/homedir/public_html/wp-config.php',
            (
                "<?php\n"
                f"define('DB_NAME', '{username}_wp');\n"
                f"define('DB_USER', '{username}_wpuser');\n"
                "define('DB_PASSWORD', 'WpSecretPass99!');\n"
                "define('DB_HOST', 'localhost');\n"
            ).encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/homedir/public_html/configuration.php',
            f"<?php $log_path = '/home/{username}/public_html/logs'; ?>\n".encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/homedir/public_html/.htaccess',
            (
                "RewriteEngine On\n"
                "RewriteCond %{HTTPS} off\n"
                "RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]\n"
                "Redirect 301 /legacy /modern\n"
                "php_value memory_limit 512M\n"
            ).encode(),
        )
        _add_tar_bytes(tar, f'{root}/homedir/public_html/addon.net/index.php', b'<?php echo "addon"; ?>')
        _add_tar_bytes(tar, f'{root}/homedir/public_html/blog/index.html', b'<h1>Blog</h1>')

        # Unsafe traversal entry that must be ignored
        _add_tar_bytes(tar, '../../../etc/evil_pwned', b'bad')

        # MariaDB dump + PostgreSQL dump + grants
        _add_tar_bytes(tar, f'{root}/mysql/{username}_wp.sql', b'CREATE TABLE wp_options (id INT);\n')
        _add_tar_bytes(tar, f'{root}/psql/{username}_pg.sql', b'CREATE TABLE items (id INT);\n')
        _add_tar_bytes(
            tar,
            f'{root}/mysql.sql',
            f"GRANT ALL PRIVILEGES ON `{username}_wp`.* TO '{username}_wpuser'@'localhost' IDENTIFIED BY PASSWORD '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9';\n".encode(),
        )

        # Mailboxes + shadow + quota + Maildir + forwarders
        _add_tar_bytes(
            tar,
            f'{root}/homedir/etc/example.com/passwd',
            f'info:x:500:500::/home/{username}/mail/example.com/info:/bin/false\n'.encode(),
        )
        _add_tar_bytes(tar, f'{root}/homedir/etc/example.com/shadow', b'info:$6$testsalt$hashvalue:19000:0:99999:7:::\n')
        _add_tar_bytes(tar, f'{root}/homedir/etc/example.com/quota', b'info:262144000\n')
        _add_tar_bytes(tar, f'{root}/homedir/mail/example.com/info/cur/msg1', b'Subject: Hello\n\nTest email')
        _add_tar_bytes(tar, f'{root}/va/example.com', b'sales@example.com: john@example.com, jane@example.com\n')

        # BIND DNS zone
        _add_tar_bytes(
            tar,
            f'{root}/dnszones/example.com.db',
            (
                '; cPanel zone file\n'
                '$TTL 14400\n'
                'example.com. 86400 IN SOA ns1.example.com. admin.example.com. (\n'
                '    2026010101 ; serial\n'
                '    3600 ; refresh\n'
                '    1800 ; retry\n'
                '    1209600 ; expire\n'
                '    86400 ) ; minimum\n'
                'example.com. 14400 IN A 198.51.100.5\n'
                'www 14400 IN CNAME example.com.\n'
                'example.com. 14400 IN MX 10 mail.example.com.\n'
                'example.com. 14400 IN TXT "v=spf1 +a +mx " "~all"\n'
            ).encode(),
        )

        # FTP + Cron + SSL
        _add_tar_bytes(
            tar,
            f'{root}/proftpdpasswd',
            f'deploy@example.com:$1$hash:500:500::/home/{username}/public_html/addon.net:/bin/ftpsh\n'.encode(),
        )
        _add_tar_bytes(
            tar,
            f'{root}/cron/{username}',
            f'MAILTO=""\n*/5 * * * * /usr/bin/php /home/{username}/public_html/wp-cron.php\n'.encode(),
        )
        _add_tar_bytes(tar, f'{root}/sslcerts/example.com.crt', b'-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n')
        _add_tar_bytes(tar, f'{root}/sslkeys/example.com.key', b'-----BEGIN PRIVATE KEY-----\nFAKEKEY\n-----END PRIVATE KEY-----\n')

    return dest_path


class CpanelMigrationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user('mig_admin', 'mig@local.test', 'Pass123!', role='admin')
        self.user_acct = User.objects.create_user('mig_user', 'user@local.test', 'Pass123!', role='user')
        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('server_ip', '203.0.113.10')
        SystemSetting.set('default_php', '8.3')
        SystemSetting.set('webserver_choice', 'nginx')
        self.client.post('/login/', {'username': 'mig_admin', 'password': 'Pass123!'})

    def test_migrator_catalog_install_uninstall_and_role_check(self):
        resp = self.client.get('/migration/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'cPanel / WHM')
        self.assertContains(resp, 'CyberPanel (OpenLiteSpeed / LiteSpeed)')
        self.assertContains(resp, 'Install Migrator')

        resp_uninstalled = self.client.get('/migration/cpanel/')
        self.assertRedirects(resp_uninstalled, '/migration/', fetch_redirect_response=False)

        resp_planned = self.client.post('/migration/', {'action': 'install', 'migrator_id': 'plesk'})
        self.assertEqual(resp_planned.status_code, 302)
        from services.migrators import is_migrator_installed
        self.assertFalse(is_migrator_installed('plesk'))

        with patch('services.migrators._ensure_apt_packages', return_value=[]):
            resp_inst = self.client.post('/migration/', {'action': 'install', 'migrator_id': 'cpanel'})
        self.assertEqual(resp_inst.status_code, 302)
        self.assertTrue(is_migrator_installed('cpanel'))

        resp_panel = self.client.get('/migration/cpanel/')
        self.assertEqual(resp_panel.status_code, 200)
        self.assertContains(resp_panel, 'cPanel / WHM Migration')
        self.assertContains(resp_panel, 'Live WHM / SSH Server')

        resp_uninst = self.client.post('/migration/', {'action': 'uninstall', 'migrator_id': 'cpanel'})
        self.assertEqual(resp_uninst.status_code, 302)
        self.assertFalse(is_migrator_installed('cpanel'))

        u_client = Client()
        u_client.post('/user/login/', {'username': 'mig_user', 'password': 'Pass123!'})
        u_resp = u_client.get('/migration/')
        self.assertRedirects(u_resp, '/user/dashboard/', fetch_redirect_response=False)

    def test_cpanel_inspect_and_full_migration(self):
        with patch('services.migrators._ensure_apt_packages', return_value=[]):
            self.client.post('/migration/', {'action': 'install', 'migrator_id': 'cpanel'})

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            archive_path = _build_cpanel_tarball(tmp / 'cpmove-testacct.tar.gz', username='testacct')

            users_dir = tmp / 'users'
            vhosts_dir = tmp / 'vhosts'
            pools_dir = tmp / 'pools'
            ssl_dir = tmp / 'ssl'
            dns_dir = tmp / 'dns'
            dkim_dir = tmp / 'opendkim'
            vmail_dir = tmp / 'vmail'
            dovecot_dir = tmp / 'dovecot'
            postfix_dir = tmp / 'postfix'
            staging_dir = tmp / 'staging'
            staging_dir.mkdir(parents=True, exist_ok=True)

            env_patch = {
                'W3PANEL_USERS_DIR': str(users_dir),
                'W3PANEL_VHOST_DIR': str(vhosts_dir),
                'W3PANEL_PHP_POOL_DIR': str(pools_dir),
                'W3PANEL_SSL_DIR': str(ssl_dir),
                'W3PANEL_DNS_DIR': str(dns_dir),
                'W3PANEL_OPENDKIM_DIR': str(dkim_dir),
                'W3PANEL_DOVECOT_DIR': str(dovecot_dir),
                'W3PANEL_POSTFIX_DIR': str(postfix_dir),
            }

            sub_mock = MagicMock()
            sub_mock.return_value.returncode = 0
            sub_mock.return_value.stdout = ''
            sub_mock.return_value.stderr = ''

            with patch.dict(os.environ, env_patch), \
                 patch('services.migrators.get_staging_dir', return_value=staging_dir), \
                 patch('services.mail.manager.VMAIL_BASE', vmail_dir), \
                 patch('services.mail.manager.DOVECOT_DIR', dovecot_dir), \
                 patch('services.mail.manager.POSTFIX_DIR', postfix_dir), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('subprocess.run', sub_mock), \
                 patch('subprocess.Popen') as mock_ftp_popen:
                mock_ftp_popen.return_value.communicate.return_value = ('', '')

                uploaded = SimpleUploadedFile('cpmove-testacct.tar.gz', archive_path.read_bytes(), content_type='application/gzip')
                inspect_resp = self.client.post('/migration/cpanel/inspect/', {'archive_file': uploaded})
                self.assertEqual(inspect_resp.status_code, 200)
                inspect_data = inspect_resp.json()
                self.assertTrue(inspect_data['success'])
                self.assertTrue(inspect_data['source_token'])

                manifest = inspect_data['manifest']
                self.assertEqual(manifest['username'], 'testacct')
                self.assertEqual(manifest['email'], 'owner@example.com')
                self.assertTrue(manifest['shell_enabled'])
                self.assertEqual(manifest['plan_name'], 'AgencyPlan')
                self.assertEqual(manifest['quota_mb'], 2048)

                dom_map = {d['domain']: d for d in manifest['domains']}
                self.assertEqual(set(dom_map.keys()), {'example.com', 'addon.net', 'blog.example.com'})
                self.assertEqual(dom_map['example.com']['framework'], 'wordpress')
                self.assertEqual(dom_map['example.com']['php_version'], '8.2')
                self.assertTrue(dom_map['example.com']['has_ssl'])
                self.assertEqual(manifest['parked_domains'], ['alias.example.org'])
                self.assertEqual(len(manifest['databases']), 2)
                db_types = {d['name']: d['db_type'] for d in manifest['databases']}
                self.assertEqual(db_types, {'testacct_wp': 'mariadb', 'testacct_pg': 'postgresql'})
                self.assertEqual(len(manifest['mailboxes']), 1)
                self.assertTrue(manifest['mailboxes'][0]['has_shadow_hash'])
                self.assertEqual(len(manifest['mail_forwarders']), 1)
                self.assertEqual(len(manifest['dns_zones']), 1)
                self.assertEqual(manifest['dns_zones'][0]['records_count'], 4)
                self.assertEqual(len(manifest['ftp_accounts']), 1)
                self.assertEqual(len(manifest['cron_jobs']), 1)
                self.assertFalse((tmp / 'evil_pwned').exists())

                exec_resp = self.client.post('/migration/cpanel/execute/', {
                    'source_token': inspect_data['source_token'],
                    'target_username': 'testacct',
                    'email': 'owner@example.com',
                    'import_websites': '1',
                    'import_databases': '1',
                    'import_mailboxes': '1',
                    'import_dns': '1',
                    'update_dns_ip': '1',
                    'import_ftp': '1',
                    'import_cron': '1',
                    'import_ssl': '1',
                })
                self.assertEqual(exec_resp.status_code, 200)
                body = b''.join(exec_resp.streaming_content).decode()
                self.assertIn('"status": "complete"', body)
                self.assertFalse((staging_dir / inspect_data['source_token']).exists())

            user = User.objects.get(username='testacct')
            self.assertEqual(user.email, 'owner@example.com')
            self.assertTrue(user.shell_enabled)
            pkg = Package.objects.get(name='AgencyPlan')
            self.assertEqual(user.package_id, pkg.id)
            self.assertEqual(pkg.disk_limit_mb, 2048)

            wp_site = Website.objects.get(domain='example.com')
            self.assertEqual(wp_site.framework, 'wordpress')
            self.assertEqual(wp_site.php_version, '8.2')
            self.assertTrue(wp_site.ssl_enabled)

            # Parked domains + .htaccess rules + .user.ini + path rewriting
            vhost_conf = (vhosts_dir / 'example.com.conf').read_text()
            self.assertIn('alias.example.org', vhost_conf)
            self.assertIn('return 301 https://$host$request_uri;', vhost_conf)
            self.assertIn('location = /legacy', vhost_conf)
            self.assertIn('return 301 /modern;', vhost_conf)

            doc_root = Path(wp_site.doc_root)
            self.assertTrue((doc_root / 'wp-config.php').is_file())
            self.assertIn('memory_limit = 512M', (doc_root / '.user.ini').read_text())
            self.assertIn(str(doc_root), (doc_root / 'configuration.php').read_text())

            # Databases (MariaDB + PostgreSQL)
            self.assertEqual(Database.objects.get(owner=user, name='testacct_wp').db_type, 'mariadb')
            self.assertEqual(Database.objects.get(owner=user, name='testacct_pg').db_type, 'postgresql')

            # Mailbox shadow hash + Maildir + forwarders
            mbox = Mailbox.objects.get(owner=user, email='info@example.com')
            self.assertEqual(mbox.quota_mb, 250)
            self.assertTrue((vmail_dir / 'example.com' / 'info' / 'cur' / 'msg1').is_file())
            self.assertIn('info@example.com:{CRYPT}$6$testsalt$hashvalue', (dovecot_dir / 'users').read_text())
            self.assertIn('sales@example.com john@example.com, jane@example.com', (postfix_dir / 'virtual').read_text())

            # DNS, FTP, Cron
            a_rec = DNSRecord.objects.get(domain=wp_site, record_type='A', name='@')
            self.assertEqual(a_rec.value, '203.0.113.10')
            self.assertTrue(FTPAccount.objects.filter(owner=user, username='deploy@example.com').exists())
            cj = CronJob.objects.get(owner=user)
            self.assertIn('/testacct/public_html/wp-cron.php', cj.command)

    def test_remote_whm_and_ssh_migration(self):
        with patch('services.migrators._ensure_apt_packages', return_value=[]):
            self.client.post('/migration/', {'action': 'install', 'migrator_id': 'cpanel'})

        # 1. Test WHM API account listing
        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            'metadata': {'result': 1},
            'data': {
                'acct': [
                    {'user': 'remuser', 'domain': 'remote.example.com', 'email': 'rem@example.com', 'plan': 'Pro', 'ip': '198.51.100.9', 'diskused': '500M', 'disklimit': '5000M', 'suspended': 0}
                ]
            },
        }
        with patch('requests.get', return_value=mock_resp) as mock_get:
            acct_resp = self.client.post('/migration/cpanel/remote/accounts/', {
                'host': 'cpanel.remote.test',
                'whm_port': '2087',
                'whm_user': 'root',
                'whm_token': 'TOKEN123',
            })
            self.assertEqual(acct_resp.status_code, 200)
            data = acct_resp.json()
            self.assertTrue(data['success'])
            self.assertEqual(data['accounts'][0]['user'], 'remuser')
            mock_get.assert_called_once()

        # 2. Test SSH pkgacct + SCP transfer + migration
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            staging_dir = tmp / 'staging'
            staging_dir.mkdir(parents=True, exist_ok=True)
            sample_tar = _build_cpanel_tarball(tmp / 'sample.tar.gz', username='remuser')

            def _fake_subprocess_run(cmd, *args, **kwargs):
                res = MagicMock()
                res.returncode = 0
                res.stdout = ''
                res.stderr = ''
                if isinstance(cmd, list) and cmd and cmd[0] in ('scp', 'sshpass') and any('scp' in str(c) for c in cmd):
                    # Copy sample_tar to local destination path (last arg)
                    dest = Path(cmd[-1])
                    dest.write_bytes(sample_tar.read_bytes())
                return res

            env_patch = {
                'W3PANEL_USERS_DIR': str(tmp / 'users'),
                'W3PANEL_VHOST_DIR': str(tmp / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                'W3PANEL_OPENDKIM_DIR': str(tmp / 'opendkim'),
                'W3PANEL_DOVECOT_DIR': str(tmp / 'dovecot'),
                'W3PANEL_POSTFIX_DIR': str(tmp / 'postfix'),
            }

            with patch.dict(os.environ, env_patch), \
                 patch('services.migrators.get_staging_dir', return_value=staging_dir), \
                 patch('services.mail.manager.VMAIL_BASE', tmp / 'vmail'), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('shutil.which', return_value='/usr/bin/sshpass'), \
                 patch('subprocess.run', side_effect=_fake_subprocess_run), \
                 patch('subprocess.Popen') as mock_popen:
                mock_popen.return_value.communicate.return_value = ('', '')
                rem_exec = self.client.post('/migration/cpanel/remote/execute/', {
                    'host': 'cpanel.remote.test',
                    'ssh_port': '22',
                    'ssh_user': 'root',
                    'ssh_auth_mode': 'password',
                    'ssh_password': 'secret',
                    'usernames': ['remuser'],
                })
                self.assertEqual(rem_exec.status_code, 200)
                body = b''.join(rem_exec.streaming_content).decode()
                self.assertIn('"status": "complete"', body)

            self.assertTrue(User.objects.filter(username='remuser').exists())
            self.assertTrue(Website.objects.filter(domain='example.com').exists())
            self.assertFalse((staging_dir / 'remote_cpmove-remuser.tar.gz').exists())

    def test_cpanel_migration_uses_apache_and_openlitespeed_without_nginx_rules(self):
        from services.migrators.cpanel import migrate_cpanel_archive

        for idx, (engine, ext) in enumerate([('apache', '.apache.conf'), ('openlitespeed', '.ols.conf')]):
            SystemSetting.set('webserver_choice', engine)
            Website.objects.all().delete()
            DNSRecord.objects.all().delete()
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                tar_path = _build_cpanel_tarball(tmp / 'site.tar.gz', username=f'wsmig{idx}')
                vhosts_dir = tmp / 'vhosts'
                ols_conf = tmp / 'ols_conf'
                ols_vhosts = ols_conf / 'vhosts'
                ols_conf.mkdir(parents=True, exist_ok=True)
                (ols_conf / 'httpd_config.conf').write_text('serverName w3test\n')
                env_patch = {
                    'W3PANEL_USERS_DIR': str(tmp / 'users'),
                    'W3PANEL_VHOST_DIR': str(vhosts_dir),
                    'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                    'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                    'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                    'W3PANEL_OLS_CONF_DIR': str(ols_conf),
                    'W3PANEL_OLS_VHOSTS_DIR': str(ols_vhosts),
                    'W3PANEL_APACHE_SITES_DIR': str(tmp / 'apache_avail'),
                    'W3PANEL_APACHE_ENABLED_DIR': str(tmp / 'apache_enabled'),
                }
                sub_mock = MagicMock()
                sub_mock.return_value.returncode = 0
                sub_mock.return_value.stdout = ''
                sub_mock.return_value.stderr = ''
                with patch.dict(os.environ, env_patch), \
                     patch('services.webserver.manager._has_sudo', return_value=False), \
                     patch('subprocess.run', sub_mock):
                    result = migrate_cpanel_archive(tar_path, options={
                        'import_websites': True,
                        'import_databases': False,
                        'import_mailboxes': False,
                        'import_dns': False,
                        'import_ftp': False,
                        'import_cron': False,
                        'import_ssl': True,
                    })

                vhost_text = (vhosts_dir / f'example.com{ext}').read_text()
                self.assertNotIn('location = /legacy', vhost_text)
                self.assertNotIn('return 301', vhost_text)
                if engine == 'apache':
                    self.assertIn('AllowOverride All', vhost_text)
                else:
                    self.assertIn('autoLoadHtaccess        1', vhost_text)
                doc_root = Path(Website.objects.get(domain='example.com').doc_root)
                self.assertIn('memory_limit = 512M', (doc_root / '.user.ini').read_text())
                self.assertFalse(any('Nginx vhost' in w for w in result['warnings']))


def _build_cyberpanel_tarball(
    dest_path: Path,
    domain: str = 'cyberexample.com',
    whole_dir: bool = True,
    legacy_nested: bool = False,
) -> Path:
    root = f'backup-{domain}-04.10.2026_12-00-00'
    meta_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<metaFile>\n'
        '  <VERSION>2.3</VERSION>\n'
        '  <BUILD>5</BUILD>\n'
        f'  <BackupWholeDir>{"1" if whole_dir else "0"}</BackupWholeDir>\n'
        f'  <masterDomain>{domain}</masterDomain>\n'
        '  <phpSelection>PHP 8.2</phpSelection>\n'
        '  <externalApp>cyber5512</externalApp>\n'
        '  <userName>cyberowner</userName>\n'
        '  <email>owner@cyberexample.com</email>\n'
        '  <initWebsitesLimit>5</initWebsitesLimit>\n'
        '  <ChildDomains>\n'
        '    <domain>\n'
        f'      <domain>shop.{domain}</domain>\n'
        '      <phpSelection>PHP 8.3</phpSelection>\n'
        f'      <path>/home/{domain}/shop.{domain}</path>\n'
        '      <state>1</state>\n'
        '    </domain>\n'
        '    <domain>\n'
        f'      <domain>paused.{domain}</domain>\n'
        '      <phpSelection>PHP 8.1</phpSelection>\n'
        f'      <path>/home/{domain}/paused.{domain}</path>\n'
        '      <state>0</state>\n'
        '    </domain>\n'
        '  </ChildDomains>\n'
        '  <Aliases>\n'
        f'    <alias>alias.{domain}</alias>\n'
        '  </Aliases>\n'
        '  <Databases>\n'
        '    <database>\n'
        '      <dbName>cyber_wp</dbName>\n'
        '      <databaseUsers>\n'
        '        <dbUser>cyber_wpuser</dbUser>\n'
        '        <dbHost>localhost</dbHost>\n'
        '        <password>*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9</password>\n'
        '      </databaseUsers>\n'
        '      <databaseUsers>\n'
        '        <dbUser>cyber_ro</dbUser>\n'
        '        <dbHost>localhost</dbHost>\n'
        '        <password>*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9</password>\n'
        '      </databaseUsers>\n'
        '    </database>\n'
        '  </Databases>\n'
        '  <dnsrecords>\n'
        '    <dnsrecord>\n'
        '      <type>A</type>\n'
        f'      <name>{domain}.</name>\n'
        '      <content>198.51.100.77</content>\n'
        '      <priority>0</priority>\n'
        '    </dnsrecord>\n'
        '    <dnsrecord>\n'
        '      <type>MX</type>\n'
        f'      <name>{domain}</name>\n'
        f'      <content>mail.{domain}.</content>\n'
        '      <priority>10</priority>\n'
        '    </dnsrecord>\n'
        '    <dnsrecord>\n'
        '      <type>TXT</type>\n'
        f'      <name>_dmarc.{domain}</name>\n'
        '      <content>"v=DMARC1; p=none"</content>\n'
        '      <priority>0</priority>\n'
        '    </dnsrecord>\n'
        '  </dnsrecords>\n'
        '  <emails>\n'
        '    <emailAccount>\n'
        f'      <email>hello@{domain}</email>\n'
        '      <password>{CRYPT}$6$testsalt$cyberhash</password>\n'
        '    </emailAccount>\n'
        '  </emails>\n'
        '</metaFile>\n'
    ).encode()

    with tarfile.open(dest_path, 'w:gz') as tar:
        _add_tar_bytes(tar, f'{root}/meta.xml', meta_xml)
        doc_prefix = f'{root}/public_html/public_html' if whole_dir else f'{root}/public_html'

        if legacy_nested:
            inner_buf = io.BytesIO()
            with tarfile.open(fileobj=inner_buf, mode='w:gz') as inner_tar:
                _add_tar_bytes(inner_tar, 'public_html/index.php', b'<?php echo "legacy"; ?>')
            _add_tar_bytes(tar, f'{root}/public_html.tar.gz', inner_buf.getvalue())

            mail_buf = io.BytesIO()
            with tarfile.open(fileobj=mail_buf, mode='w:gz') as mail_tar:
                _add_tar_bytes(mail_tar, 'hello/cur/msg1', b'Subject: Legacy\n\nHi')
            _add_tar_bytes(tar, f'{root}/{domain}.tar.gz', mail_buf.getvalue())
        else:
            _add_tar_bytes(
                tar,
                f'{doc_prefix}/wp-config.php',
                (
                    "<?php\n"
                    "define('DB_NAME', 'cyber_wp');\n"
                    "define('DB_USER', 'cyber_wpuser');\n"
                    "define('DB_PASSWORD', 'CyberWpSecret99!');\n"
                    f"$custom_path = '/home/{domain}/public_html/uploads';\n"
                ).encode(),
            )
            _add_tar_bytes(
                tar,
                f'{doc_prefix}/.htaccess',
                (
                    "RewriteEngine On\n"
                    "RewriteCond %{HTTPS} off\n"
                    "RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]\n"
                    "Redirect 301 /old-path /new-path\n"
                    "php_value upload_max_filesize 128M\n"
                ).encode(),
            )
            _add_tar_bytes(tar, f'{root}/public_html/shop.{domain}/index.php', b'<?php echo "shop"; ?>')
            _add_tar_bytes(tar, f'{root}/public_html/paused.{domain}/index.html', b'Paused')
            _add_tar_bytes(tar, f'{root}/vmail/hello/cur/msg1', b'Subject: CyberPanel\n\nWelcome')

        # OpenLiteSpeed vhost.conf
        _add_tar_bytes(
            tar,
            f'{root}/vhost.conf',
            (
                'docRoot $VH_ROOT/public_html\n'
                'phpIniOverride {\n'
                '  php_value memory_limit 256M\n'
                '}\n'
                'rewrite {\n'
                '  enable 1\n'
                '  autoLoadHtaccess 1\n'
                '}\n'
            ).encode(),
        )
        # SQL dump (gzipped at archive root)
        sql_gz = io.BytesIO()
        with gzip.GzipFile(fileobj=sql_gz, mode='wb') as gz:
            gz.write(b'CREATE TABLE wp_posts (id INT);\n')
        _add_tar_bytes(tar, f'{root}/cyber_wp.sql.gz', sql_gz.getvalue())

        # SSL certs
        _add_tar_bytes(tar, f'{root}/{domain}.fullchain.pem', b'-----BEGIN CERTIFICATE-----\nCYBERCERT\n-----END CERTIFICATE-----\n')
        _add_tar_bytes(tar, f'{root}/{domain}.privkey.pem', b'-----BEGIN PRIVATE KEY-----\nCYBERKEY\n-----END PRIVATE KEY-----\n')

        # Unsafe traversal entry that must be skipped
        _add_tar_bytes(tar, '../../../etc/evil_cyber', b'bad')

    return dest_path


class CyberPanelMigrationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_user('cyb_admin', 'cyb@local.test', 'Pass123!', role='admin')
        SystemSetting.set('initial_setup_completed', 'true')
        SystemSetting.set('server_ip', '203.0.113.20')
        SystemSetting.set('default_php', '8.3')
        SystemSetting.set('webserver_choice', 'openlitespeed')
        self.client.post('/login/', {'username': 'cyb_admin', 'password': 'Pass123!'})

    def test_cyberpanel_install_ui_and_uninstall(self):
        from services.migrators import is_migrator_installed
        with patch('services.migrators._ensure_apt_packages', return_value=[]):
            resp = self.client.post('/migration/', {'action': 'install', 'migrator_id': 'cyberpanel'})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(is_migrator_installed('cyberpanel'))

        ui_resp = self.client.get('/migration/cyberpanel/')
        self.assertEqual(ui_resp.status_code, 200)
        self.assertContains(ui_resp, 'CyberPanel (OpenLiteSpeed / LiteSpeed)')
        self.assertContains(ui_resp, 'Fetch CyberPanel Websites')

        self.client.post('/migration/', {'action': 'uninstall', 'migrator_id': 'cyberpanel'})
        self.assertFalse(is_migrator_installed('cyberpanel'))

    def test_inspect_and_migrate_cyberpanel_archive_on_openlitespeed(self):
        from services.migrators.cyberpanel import inspect_cyberpanel_archive, migrate_cyberpanel_archive

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            tar_path = _build_cyberpanel_tarball(tmp / 'backup-cyberexample.com.tar.gz', domain='cyberexample.com')

            manifest = inspect_cyberpanel_archive(tar_path)
            self.assertEqual(manifest['panel'], 'cyberpanel')
            self.assertEqual(manifest['username'], 'cyberowner')
            self.assertEqual(manifest['domains'][0]['domain'], 'cyberexample.com')
            self.assertEqual(manifest['domains'][0]['framework'], 'wordpress')
            self.assertEqual(manifest['domains'][0]['php_version'], '8.2')
            self.assertEqual([d['domain'] for d in manifest['domains']], [
                'cyberexample.com',
                'shop.cyberexample.com',
                'paused.cyberexample.com',
            ])
            self.assertEqual(manifest['domains'][2]['suspended'], True)
            self.assertEqual(manifest['parked_domains'], ['alias.cyberexample.com'])
            self.assertEqual(manifest['databases'][0]['name'], 'cyber_wp')
            self.assertEqual([u['db_user'] for u in manifest['databases'][0]['all_users']], ['cyber_wpuser', 'cyber_ro'])
            self.assertEqual(manifest['mailboxes'][0]['email'], 'hello@cyberexample.com')
            self.assertTrue(manifest['mailboxes'][0]['has_maildir'])
            self.assertEqual(manifest['ssl_certs'], ['cyberexample.com'])
            self.assertEqual(len(manifest['dns_records']), 3)

            ols_conf = tmp / 'ols_conf'
            ols_vhosts = ols_conf / 'vhosts'
            ols_conf.mkdir(parents=True, exist_ok=True)
            (ols_conf / 'httpd_config.conf').write_text('serverName w3test\n')
            env_patch = {
                'W3PANEL_USERS_DIR': str(tmp / 'users'),
                'W3PANEL_VHOST_DIR': str(tmp / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                'W3PANEL_OLS_CONF_DIR': str(ols_conf),
                'W3PANEL_OLS_VHOSTS_DIR': str(ols_vhosts),
                'W3PANEL_DOVECOT_DIR': str(tmp / 'dovecot'),
                'W3PANEL_POSTFIX_DIR': str(tmp / 'postfix'),
                'W3PANEL_VMAIL_BASE': str(tmp / 'vmail'),
            }
            sub_mock = MagicMock()
            sub_mock.return_value.returncode = 0
            sub_mock.return_value.stdout = ''
            sub_mock.return_value.stderr = ''
            with patch.dict(os.environ, env_patch), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.mail.manager._has_sudo', return_value=False), \
                 patch('subprocess.run', sub_mock):
                summary = migrate_cyberpanel_archive(tar_path)

            self.assertEqual(summary['username'], 'cyberowner')
            self.assertEqual(len(summary['websites']), 3)
            self.assertEqual(summary['ssl_certs'], ['cyberexample.com'])
            self.assertFalse(Path('/etc/evil_cyber').exists())

            owner_user = User.objects.get(username='cyberowner')
            self.assertEqual(owner_user.role, 'user')

            main_site = Website.objects.get(domain='cyberexample.com')
            self.assertTrue(main_site.is_active)
            self.assertTrue(main_site.ssl_enabled)
            paused_site = Website.objects.get(domain='paused.cyberexample.com')
            self.assertFalse(paused_site.is_active)

            # Check hardcoded path rewrite & .user.ini from both .htaccess + vhost.conf phpIniOverride
            doc_root = Path(main_site.doc_root)
            wp_cfg = (doc_root / 'wp-config.php').read_text()
            self.assertIn(f'{doc_root}/uploads', wp_cfg)
            ini_text = (doc_root / '.user.ini').read_text()
            self.assertIn('upload_max_filesize = 128M', ini_text)
            self.assertIn('memory_limit = 256M', ini_text)

            # OLS vhost keeps native .htaccess support and includes alias
            ols_vhost_text = (ols_vhosts / 'cyberexample.com' / 'vhconf.conf').read_text()
            self.assertIn('autoLoadHtaccess        1', ols_vhost_text)
            httpd_text = (ols_conf / 'httpd_config.conf').read_text()
            self.assertIn('alias.cyberexample.com', httpd_text)

            # DB matched app password
            self.assertTrue(Database.objects.filter(name='cyber_wp', owner=owner_user).exists())
            self.assertTrue(summary['databases'][0]['matched_app_config'])

            # Maildir copied & Dovecot hash preserved
            self.assertTrue(Mailbox.objects.filter(email='hello@cyberexample.com').exists())
            dovecot_users = (tmp / 'dovecot' / 'users').read_text()
            self.assertIn('{CRYPT}$6$testsalt$cyberhash', dovecot_users)
            self.assertTrue((tmp / 'vmail' / 'cyberexample.com' / 'hello' / 'cur' / 'msg1').is_file())

            # DNS A record remapped to server_ip & MX trailing dot stripped
            a_rec = DNSRecord.objects.get(domain=main_site, record_type='A')
            self.assertEqual(a_rec.value, '203.0.113.20')
            mx_rec = DNSRecord.objects.get(domain=main_site, record_type='MX')
            self.assertEqual(mx_rec.value, 'mail.cyberexample.com')
            self.assertEqual(mx_rec.priority, 10)
            txt_rec = DNSRecord.objects.get(domain=main_site, record_type='TXT')
            self.assertEqual(txt_rec.name, '_dmarc')

    def test_legacy_nested_cyberpanel_backup_and_xxe_rejection(self):
        from services.migrators.cyberpanel import inspect_cyberpanel_archive, migrate_cyberpanel_archive, _safe_parse_xml

        with self.assertRaises(ValueError):
            _safe_parse_xml('<!DOCTYPE foo [<!ENTITY xxe "bad">]><metaFile><masterDomain>a.com</masterDomain></metaFile>')

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            tar_path = _build_cyberpanel_tarball(
                tmp / 'legacy-cyber.tar.gz',
                domain='legacysite.org',
                whole_dir=False,
                legacy_nested=True,
            )
            manifest = inspect_cyberpanel_archive(tar_path)
            self.assertTrue(manifest['domains'][0]['uses_nested_tar'])
            self.assertTrue(manifest['mailboxes'][0]['has_maildir'])

            env_patch = {
                'W3PANEL_USERS_DIR': str(tmp / 'users'),
                'W3PANEL_VHOST_DIR': str(tmp / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                'W3PANEL_DOVECOT_DIR': str(tmp / 'dovecot'),
                'W3PANEL_POSTFIX_DIR': str(tmp / 'postfix'),
                'W3PANEL_VMAIL_BASE': str(tmp / 'vmail'),
            }
            SystemSetting.set('webserver_choice', 'nginx')
            sub_mock = MagicMock()
            sub_mock.return_value.returncode = 0
            sub_mock.return_value.stdout = ''
            sub_mock.return_value.stderr = ''
            with patch.dict(os.environ, env_patch), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.mail.manager._has_sudo', return_value=False), \
                 patch('subprocess.run', sub_mock):
                summary = migrate_cyberpanel_archive(tar_path)

            self.assertEqual(summary['websites'][0]['files'], 1)
            self.assertEqual(summary['mailboxes'][0]['messages_copied'], 1)
            self.assertTrue((tmp / 'vmail' / 'legacysite.org' / 'hello' / 'cur' / 'msg1').is_file())

    def test_cyberpanel_remote_list_and_ssh_migrate(self):
        from services.migrators.cyberpanel import list_remote_accounts, iter_migrate_remote

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            remote_tar = _build_cyberpanel_tarball(tmp / 'remote-cyber.tar.gz', domain='remotecyber.net')

            env_patch = {
                'W3PANEL_USERS_DIR': str(tmp / 'users'),
                'W3PANEL_VHOST_DIR': str(tmp / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                'W3PANEL_DOVECOT_DIR': str(tmp / 'dovecot'),
                'W3PANEL_POSTFIX_DIR': str(tmp / 'postfix'),
                'W3PANEL_VMAIL_BASE': str(tmp / 'vmail'),
                'W3PANEL_MIGRATION_STAGING_DIR': str(tmp / 'staging'),
            }

            def fake_subproc(cmd, *args, **kwargs):
                res = MagicMock()
                res.returncode = 0
                res.stderr = ''
                cmd_str = ' '.join(str(x) for x in cmd)
                if 'listWebsitesJson' in cmd_str:
                    res.stdout = json.dumps([
                        {
                            'domain': 'remotecyber.net',
                            'adminEmail': 'admin@remotecyber.net',
                            'ipAddress': '203.0.113.99',
                            'admin': 'admin',
                            'package': 'Default',
                            'state': 'Active',
                        }
                    ])
                elif 'createBackup' in cmd_str:
                    res.stdout = '/home/remotecyber.net/backup/backup-remotecyber.net-04.10.2026_12-00-00.tar.gz\n'
                elif cmd and os.path.basename(str(cmd[0])) == 'scp':
                    import shutil as _shutil
                    _shutil.copy2(remote_tar, cmd[-1])
                    res.stdout = ''
                else:
                    res.stdout = ''
                return res

            conn = {
                'host': '203.0.113.99',
                'ssh_port': '22',
                'ssh_user': 'root',
                'ssh_auth_mode': 'key',
                'ssh_key': '-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END OPENSSH PRIVATE KEY-----\n',
            }
            with patch.dict(os.environ, env_patch), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.mail.manager._has_sudo', return_value=False), \
                 patch('subprocess.run', side_effect=fake_subproc):
                sites = list_remote_accounts(conn)
                self.assertEqual(len(sites), 1)
                self.assertEqual(sites[0]['domain'], 'remotecyber.net')

                events = list(iter_migrate_remote(conn, ['remotecyber.net']))
                self.assertTrue(events[-1].get('complete'))
                self.assertTrue(Website.objects.filter(domain='remotecyber.net').exists())

    def test_cyberpanel_remote_non_root_sudo_user(self):
        from services.migrators.cyberpanel import list_remote_accounts, iter_migrate_remote

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            remote_tar = _build_cyberpanel_tarball(tmp / 'sudo-cyber.tar.gz', domain='sudocyber.org')

            env_patch = {
                'W3PANEL_USERS_DIR': str(tmp / 'users'),
                'W3PANEL_VHOST_DIR': str(tmp / 'vhosts'),
                'W3PANEL_PHP_POOL_DIR': str(tmp / 'pools'),
                'W3PANEL_SSL_DIR': str(tmp / 'ssl'),
                'W3PANEL_DNS_DIR': str(tmp / 'dns'),
                'W3PANEL_DOVECOT_DIR': str(tmp / 'dovecot'),
                'W3PANEL_POSTFIX_DIR': str(tmp / 'postfix'),
                'W3PANEL_VMAIL_BASE': str(tmp / 'vmail'),
                'W3PANEL_MIGRATION_STAGING_DIR': str(tmp / 'staging'),
            }
            observed = []

            def fake_subproc(cmd, *args, **kwargs):
                observed.append((list(cmd), kwargs.get('input')))
                res = MagicMock()
                res.returncode = 0
                res.stderr = ''
                cmd_str = ' '.join(str(x) for x in cmd)
                if 'listWebsitesJson' in cmd_str:
                    self.assertIn('sudo -S', cmd_str)
                    self.assertEqual(kwargs.get('input'), 'SudoSecret!\n')
                    res.stdout = json.dumps([{'domain': 'sudocyber.org', 'adminEmail': 'a@sudocyber.org', 'admin': 'admin', 'package': 'Default', 'state': 'Active'}])
                elif 'createBackup' in cmd_str:
                    self.assertIn('sudo -S', cmd_str)
                    self.assertIn('chown ubuntu:', cmd_str)
                    self.assertEqual(kwargs.get('input'), 'SudoSecret!\n')
                    res.stdout = '/tmp/w3p-cp-sudocyber.org-12345.tar.gz\n'
                elif cmd and os.path.basename(str(cmd[0])) == 'scp':
                    import shutil as _shutil
                    self.assertIn('ubuntu@203.0.113.88:/tmp/w3p-cp-sudocyber.org-12345.tar.gz', cmd_str)
                    _shutil.copy2(remote_tar, cmd[-1])
                    res.stdout = ''
                else:
                    res.stdout = ''
                return res

            conn = {
                'host': '203.0.113.88',
                'ssh_port': '22',
                'ssh_user': 'ubuntu',
                'ssh_auth_mode': 'key',
                'ssh_key': '-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END OPENSSH PRIVATE KEY-----\n',
                'sudo_password': 'SudoSecret!',
            }
            with patch.dict(os.environ, env_patch), \
                 patch('services.webserver.manager._has_sudo', return_value=False), \
                 patch('services.database.manager._has_sudo', return_value=False), \
                 patch('services.mail.manager._has_sudo', return_value=False), \
                 patch('subprocess.run', side_effect=fake_subproc):
                sites = list_remote_accounts(conn)
                self.assertEqual(sites[0]['domain'], 'sudocyber.org')
                events = list(iter_migrate_remote(conn, ['sudocyber.org']))
                self.assertTrue(events[-1].get('complete'))
                self.assertTrue(Website.objects.filter(domain='sudocyber.org').exists())
                # Verify secret was never passed as a subprocess argument
                for cmd_args, _ in observed:
                    self.assertNotIn('SudoSecret!', ' '.join(str(x) for x in cmd_args))

    def test_apache_htaccess_php_value_commented_out(self):
        from services.migrators.common import comment_htaccess_php_directives
        cleaned, changed = comment_htaccess_php_directives(
            'RewriteEngine On\nphp_value memory_limit 256M\nphp_flag display_errors Off\nRedirect 301 /a /b\n'
        )
        self.assertTrue(changed)
        self.assertIn('# [migrated to .user.ini] php_value memory_limit 256M', cleaned)
        self.assertIn('# [migrated to .user.ini] php_flag display_errors Off', cleaned)
        self.assertIn('Redirect 301 /a /b', cleaned)

