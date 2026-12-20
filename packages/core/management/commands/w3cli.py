"""
W3Panel v2 — Native CLI Command Backend
Exposes panel operations directly without raw Django manage.py invocations.
"""
import getpass
import hashlib
import os
import re
import secrets
import sys

from django.core.management.base import BaseCommand, CommandError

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
from packages.core.tenant_cleanup import cleanup_tenant_resources, cleanup_website_resources

_USERNAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$')
_DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')


def _read_secret(env_var: str, use_stdin: bool, prompt: str) -> str:
    if use_stdin:
        return sys.stdin.readline().rstrip('\r\n')
    val = os.environ.get(env_var)
    if val is not None:
        return val
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    raise CommandError(f'Secret required: set {env_var} or pass --password-stdin.')


def _confirm(assume_yes: bool, prompt: str) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        raise CommandError('Refusing destructive action without --yes in non-interactive mode.')
    ans = input(f'{prompt} [y/N]: ').strip().lower()
    return ans in ('y', 'yes')


def _get_user(username: str) -> User:
    user = User.objects.filter(username=username).first()
    if not user:
        raise CommandError(f'User "{username}" not found.')
    return user


def _get_site(domain: str) -> Website:
    site = Website.objects.filter(domain=domain.lower()).first()
    if not site:
        raise CommandError(f'Website "{domain}" not found.')
    return site


class Command(BaseCommand):
    help = 'W3Panel v2 CLI backend'

    def create_parser(self, prog_name, subcommand, **kwargs):
        parser = super().create_parser(prog_name, subcommand, **kwargs)
        parser.prog = 'w3panel'
        return parser

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest='group', required=True)

        # info
        sub.add_parser('info', help='Show panel resource summary')

        # user
        p_user = sub.add_parser('user', help='Manage hosting accounts').add_subparsers(dest='action', required=True)
        p_user.add_parser('list')
        u_cr = p_user.add_parser('create')
        u_cr.add_argument('username')
        u_cr.add_argument('--email', default='')
        u_cr.add_argument('--password-stdin', action='store_true')
        u_cr.add_argument('--package', default='')
        u_cr.add_argument('--shell', action='store_true')
        u_cr.add_argument('--domain', default='')
        u_cr.add_argument('--framework', default='none', choices=[c[0] for c in Website.FRAMEWORK_CHOICES])
        u_cr.add_argument('--php', default='8.3')
        u_cr.add_argument('--port', type=int, default=3000)

        u_pw = p_user.add_parser('passwd')
        u_pw.add_argument('username')
        u_pw.add_argument('--password-stdin', action='store_true')

        u_sh = p_user.add_parser('shell')
        u_sh.add_argument('username')
        u_sh.add_argument('state', choices=['on', 'off'])

        u_sus = p_user.add_parser('suspend')
        u_sus.add_argument('username')
        u_unsus = p_user.add_parser('unsuspend')
        u_unsus.add_argument('username')

        u_del = p_user.add_parser('delete')
        u_del.add_argument('username')
        u_del.add_argument('--yes', action='store_true')

        u_fix = p_user.add_parser('fix-home')
        u_fix.add_argument('username')

        u_2fa = p_user.add_parser('disable-2fa')
        u_2fa.add_argument('username')

        # package
        p_pkg = sub.add_parser('package', help='Manage hosting packages').add_subparsers(dest='action', required=True)
        p_pkg.add_parser('list')
        pk_cr = p_pkg.add_parser('create')
        pk_cr.add_argument('name')
        pk_cr.add_argument('--description', default='')
        pk_cr.add_argument('--sites', type=int, default=-1)
        pk_cr.add_argument('--dbs', type=int, default=-1)
        pk_cr.add_argument('--emails', type=int, default=-1)
        pk_cr.add_argument('--ftp', type=int, default=-1)
        pk_cr.add_argument('--disk-mb', type=int, default=-1)
        pk_cr.add_argument('--bandwidth-gb', type=int, default=-1)
        pk_del = p_pkg.add_parser('delete')
        pk_del.add_argument('name')

        # site
        p_site = sub.add_parser('site', help='Manage websites').add_subparsers(dest='action', required=True)
        s_ls = p_site.add_parser('list')
        s_ls.add_argument('--user', default='')
        s_cr = p_site.add_parser('create')
        s_cr.add_argument('domain')
        s_cr.add_argument('--user', required=True)
        s_cr.add_argument('--framework', default='none', choices=[c[0] for c in Website.FRAMEWORK_CHOICES])
        s_cr.add_argument('--php', default='8.3')
        s_cr.add_argument('--port', type=int, default=3000)
        s_del = p_site.add_parser('delete')
        s_del.add_argument('domain')
        s_del.add_argument('--yes', action='store_true')
        s_sus = p_site.add_parser('suspend')
        s_sus.add_argument('domain')
        s_unsus = p_site.add_parser('unsuspend')
        s_unsus.add_argument('domain')
        s_php = p_site.add_parser('php')
        s_php.add_argument('domain')
        s_php.add_argument('version')
        s_ssl = p_site.add_parser('ssl')
        s_ssl.add_argument('domain')
        s_ssl.add_argument('--email', default='')
        p_site.add_parser('reload')

        # webserver
        p_ws = sub.add_parser('webserver', help='Manage active web server').add_subparsers(dest='action', required=True)
        p_ws.add_parser('status')
        ws_sw = p_ws.add_parser('switch')
        ws_sw.add_argument('engine', choices=['nginx', 'apache', 'openlitespeed'])
        p_ws.add_parser('reload')

        # db
        p_db = sub.add_parser('db', help='Manage databases and DB users').add_subparsers(dest='action', required=True)
        db_ls = p_db.add_parser('list')
        db_ls.add_argument('--user', default='')
        db_cr = p_db.add_parser('create')
        db_cr.add_argument('name')
        db_cr.add_argument('--user', required=True)
        db_cr.add_argument('--db-user', default='')
        db_cr.add_argument('--type', default='mariadb', choices=['mariadb', 'postgresql'])
        db_cr.add_argument('--password-stdin', action='store_true')
        db_del = p_db.add_parser('delete')
        db_del.add_argument('name')
        db_del.add_argument('--user', default='')
        db_del.add_argument('--yes', action='store_true')
        dbu_ls = p_db.add_parser('users')
        dbu_ls.add_argument('--user', default='')
        dbu_cr = p_db.add_parser('create-user')
        dbu_cr.add_argument('db_user')
        dbu_cr.add_argument('--user', required=True)
        dbu_cr.add_argument('--type', default='mariadb', choices=['mariadb', 'postgresql'])
        dbu_cr.add_argument('--password-stdin', action='store_true')
        dbu_del = p_db.add_parser('delete-user')
        dbu_del.add_argument('db_user')
        dbu_del.add_argument('--user', default='')
        dbu_del.add_argument('--type', default='mariadb', choices=['mariadb', 'postgresql'])
        dbu_del.add_argument('--yes', action='store_true')

        # dns
        p_dns = sub.add_parser('dns', help='Manage DNS records').add_subparsers(dest='action', required=True)
        dns_ls = p_dns.add_parser('list')
        dns_ls.add_argument('domain')
        dns_add = p_dns.add_parser('add')
        dns_add.add_argument('domain')
        dns_add.add_argument('record_type', choices=[c[0] for c in DNSRecord.RECORD_TYPE_CHOICES])
        dns_add.add_argument('name')
        dns_add.add_argument('value')
        dns_add.add_argument('--ttl', type=int, default=3600)
        dns_add.add_argument('--priority', type=int, default=None)
        dns_del = p_dns.add_parser('delete')
        dns_del.add_argument('domain')
        dns_del.add_argument('record_id', type=int)
        dns_exp = p_dns.add_parser('export')
        dns_exp.add_argument('domain')

        # mail
        p_mail = sub.add_parser('mail', help='Manage mail accounts, forwarders, catch-alls').add_subparsers(dest='action', required=True)
        m_ls = p_mail.add_parser('list')
        m_ls.add_argument('--user', default='')
        m_cr = p_mail.add_parser('create')
        m_cr.add_argument('email')
        m_cr.add_argument('--user', required=True)
        m_cr.add_argument('--quota-mb', type=int, default=1024)
        m_cr.add_argument('--password-stdin', action='store_true')
        m_del = p_mail.add_parser('delete')
        m_del.add_argument('email')
        m_del.add_argument('--yes', action='store_true')

        mf_ls = p_mail.add_parser('forwarder-list')
        mf_ls.add_argument('--user', default='')
        mf_add = p_mail.add_parser('forwarder-add')
        mf_add.add_argument('source')
        mf_add.add_argument('destination')
        mf_add.add_argument('--user', required=True)
        mf_del = p_mail.add_parser('forwarder-delete')
        mf_del.add_argument('source')

        mc_ls = p_mail.add_parser('catchall-list')
        mc_ls.add_argument('--user', default='')
        mc_set = p_mail.add_parser('catchall-set')
        mc_set.add_argument('domain')
        mc_set.add_argument('catchall_action', choices=['forward', 'discard', 'fail'])
        mc_set.add_argument('--destination', default='')
        mc_set.add_argument('--user', required=True)
        mc_del = p_mail.add_parser('catchall-delete')
        mc_del.add_argument('domain')

        # ftp
        p_ftp = sub.add_parser('ftp', help='Manage FTP accounts').add_subparsers(dest='action', required=True)
        f_ls = p_ftp.add_parser('list')
        f_ls.add_argument('--user', default='')
        f_cr = p_ftp.add_parser('create')
        f_cr.add_argument('ftp_user')
        f_cr.add_argument('--user', required=True)
        f_cr.add_argument('--dir', default='/')
        f_cr.add_argument('--password-stdin', action='store_true')
        f_del = p_ftp.add_parser('delete')
        f_del.add_argument('ftp_user')
        f_del.add_argument('--yes', action='store_true')

        # cron
        p_cron = sub.add_parser('cron', help='Manage cron jobs').add_subparsers(dest='action', required=True)
        c_ls = p_cron.add_parser('list')
        c_ls.add_argument('--user', default='')
        c_add = p_cron.add_parser('add')
        c_add.add_argument('--user', required=True)
        c_add.add_argument('--schedule', required=True)
        c_add.add_argument('--command', required=True)
        c_add.add_argument('--description', default='')
        c_del = p_cron.add_parser('delete')
        c_del.add_argument('job_id', type=int)
        c_sync = p_cron.add_parser('sync')
        c_sync.add_argument('username')

        # backup
        p_bk = sub.add_parser('backup', help='Manage backups').add_subparsers(dest='action', required=True)
        b_ls = p_bk.add_parser('list')
        b_ls.add_argument('--user', default='')
        b_cr = p_bk.add_parser('create')
        b_cr.add_argument('username')
        b_del = p_bk.add_parser('delete')
        b_del.add_argument('backup_id', type=int)
        b_del.add_argument('--yes', action='store_true')
        b_rs = p_bk.add_parser('run-schedules')
        b_rs.add_argument('--force', action='store_true')

        # token
        p_tok = sub.add_parser('token', help='Manage API tokens').add_subparsers(dest='action', required=True)
        t_ls = p_tok.add_parser('list')
        t_ls.add_argument('--user', default='')
        t_cr = p_tok.add_parser('create')
        t_cr.add_argument('name')
        t_cr.add_argument('--user', required=True)
        t_del = p_tok.add_parser('delete')
        t_del.add_argument('token_id', type=int)

        # setting
        p_set = sub.add_parser('setting', help='Manage panel settings').add_subparsers(dest='action', required=True)
        p_set.add_parser('list')
        st_get = p_set.add_parser('get')
        st_get.add_argument('key')
        st_set = p_set.add_parser('set')
        st_set.add_argument('key')
        st_set.add_argument('value')

    def handle(self, *args, **opts):
        group = opts['group']
        handler = getattr(self, f'_cmd_{group}', None)
        if not handler:
            raise CommandError(f'Unknown command group: {group}')
        handler(opts)

    def _write_table(self, headers, rows, empty_msg='No records found.'):
        if not rows:
            self.stdout.write(empty_msg)
            return
        str_rows = [[str(c) for c in row] for row in rows]
        widths = [
            max([len(h)] + [len(r[i]) for r in str_rows])
            for i, h in enumerate(headers)
        ]
        sep = '  '
        self.stdout.write(sep.join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip())
        self.stdout.write(sep.join('-' * widths[i] for i in range(len(headers))).rstrip())
        for r in str_rows:
            self.stdout.write(sep.join(r[i].ljust(widths[i]) for i in range(len(headers))).rstrip())

    def _cmd_info(self, opts):
        from services.webserver import get_active_webserver
        self.stdout.write(f"webserver: {get_active_webserver()}")
        self.stdout.write(f"users:     {User.objects.count()}")
        self.stdout.write(f"sites:     {Website.objects.count()}")
        self.stdout.write(f"databases: {Database.objects.count()}")
        self.stdout.write(f"mailboxes: {Mailbox.objects.count()}")
        self.stdout.write(f"ftp:       {FTPAccount.objects.count()}")
        self.stdout.write(f"backups:   {Backup.objects.count()}")

    def _cmd_user(self, opts):
        from services.webserver import (
            check_hosting_username_conflict,
            create_user_php_pool,
            create_vhost,
            get_doc_root,
            sync_system_user_password,
            sync_system_user_shell,
            sync_system_user_status,
        )
        act = opts['action']

        if act == 'list':
            rows = []
            for u in User.objects.select_related('package').order_by('username'):
                rows.append([
                    u.username,
                    u.role,
                    'active' if u.is_active else 'suspended',
                    'on' if u.shell_enabled else 'off',
                    u.package.name if u.package else '-',
                    u.email or '-',
                ])
            self._write_table(['USERNAME', 'ROLE', 'STATUS', 'SHELL', 'PACKAGE', 'EMAIL'], rows, 'No users found.')
            return

        if act == 'create':
            username = opts['username'].strip()
            if not _USERNAME_RE.match(username):
                raise CommandError('Invalid username format.')
            conflict = check_hosting_username_conflict(username)
            if conflict:
                raise CommandError(conflict)
            domain = (opts['domain'] or '').strip().lower()
            if domain:
                if not _DOMAIN_RE.match(domain):
                    raise CommandError(f'Invalid domain "{domain}".')
                if Website.objects.filter(domain=domain).exists():
                    raise CommandError(f'Domain "{domain}" already exists.')
            pkg = None
            if opts['package']:
                pkg = Package.objects.filter(name=opts['package']).first()
                if not pkg:
                    raise CommandError(f'Package "{opts["package"]}" not found.')
            password = _read_secret('W3PANEL_PASSWORD', opts['password_stdin'], f'Password for {username}: ')
            if not password:
                raise CommandError('Password cannot be empty.')

            user = User.objects.create_user(
                username=username, email=opts['email'].strip(), password=password,
                role='user', package=pkg, shell_enabled=opts['shell'],
            )
            sync_system_user_shell(user.username, opts['shell'])
            sync_system_user_password(user.username, password)

            if domain:
                doc_root = str(get_doc_root(user.username, domain, opts['framework']))
                server_ip = SystemSetting.get('server_ip', '127.0.0.1') or '127.0.0.1'
                site = Website.objects.create(
                    owner=user, domain=domain, doc_root=doc_root,
                    framework=opts['framework'], php_version=opts['php'], port=opts['port'],
                )
                DNSRecord.objects.create(domain=site, record_type='A', name='@', value=server_ip)
                DNSRecord.objects.create(domain=site, record_type='CNAME', name='www', value=domain)
                create_vhost(site)
            else:
                create_user_php_pool(username=user.username, php_version=opts['php'])

            self.stdout.write(f'Created user "{user.username}".')
            return

        if act == 'passwd':
            user = _get_user(opts['username'])
            password = _read_secret('W3PANEL_PASSWORD', opts['password_stdin'], f'New password for {user.username}: ')
            if not password:
                raise CommandError('Password cannot be empty.')
            user.set_password(password)
            user.save(update_fields=['password'])
            sync_system_user_password(user.username, password)
            self.stdout.write(f'Password updated for "{user.username}".')
            return

        if act == 'shell':
            user = _get_user(opts['username'])
            enabled = (opts['state'] == 'on')
            user.shell_enabled = enabled
            user.save(update_fields=['shell_enabled'])
            sync_system_user_shell(user.username, enabled)
            self.stdout.write(f'Shell {"enabled" if enabled else "disabled"} for "{user.username}".')
            return

        if act in ('suspend', 'unsuspend'):
            user = _get_user(opts['username'])
            active = (act == 'unsuspend')
            if not active and user.role == 'admin' and User.objects.filter(role='admin', is_active=True).exclude(id=user.id).count() == 0:
                raise CommandError('Cannot suspend the last active administrator.')
            user.is_active = active
            user.save(update_fields=['is_active'])
            sync_system_user_status(user.username, active)
            self.stdout.write(f'User "{user.username}" {"activated" if active else "suspended"}.')
            return

        if act == 'delete':
            user = _get_user(opts['username'])
            if user.role == 'admin' and User.objects.filter(role='admin', is_active=True).exclude(id=user.id).count() == 0:
                raise CommandError('Cannot delete the last active administrator.')
            if not _confirm(opts['yes'], f'Delete user "{user.username}" and all resources?'):
                return
            if user.role != 'admin':
                cleanup_tenant_resources(user)
            username = user.username
            user.delete()
            self.stdout.write(f'Deleted user "{username}".')
            return

        if act == 'fix-home':
            user = _get_user(opts['username'])
            ok = sync_system_user_shell(user.username, user.shell_enabled)
            if not ok:
                raise CommandError(f'Failed to provision/sync POSIX account for "{user.username}".')
            self.stdout.write(f'POSIX account and home directory synced for "{user.username}".')
            return

        if act == 'disable-2fa':
            user = _get_user(opts['username'])
            user.is_2fa_enabled = False
            user.otp_secret = ''
            user.save(update_fields=['is_2fa_enabled', 'otp_secret'])
            self.stdout.write(f'2FA disabled for "{user.username}".')

    def _cmd_package(self, opts):
        act = opts['action']
        if act == 'list':
            rows = [
                [p.name, p.websites_limit, p.databases_limit, p.email_limit, p.ftp_limit,
                 f"{p.disk_limit_mb} MB" if p.disk_limit_mb >= 0 else 'unlimited',
                 f"{p.bandwidth_limit_gb} GB" if p.bandwidth_limit_gb >= 0 else 'unlimited']
                for p in Package.objects.order_by('name')
            ]
            self._write_table(['NAME', 'SITES', 'DBS', 'MAIL', 'FTP', 'DISK', 'BANDWIDTH'], rows, 'No packages found.')
            return
        if act == 'create':
            pkg, created = Package.objects.get_or_create(
                name=opts['name'],
                defaults={
                    'description': opts['description'],
                    'websites_limit': opts['sites'],
                    'databases_limit': opts['dbs'],
                    'email_limit': opts['emails'],
                    'ftp_limit': opts['ftp'],
                    'disk_limit_mb': opts['disk_mb'],
                    'bandwidth_limit_gb': opts['bandwidth_gb'],
                },
            )
            if not created:
                raise CommandError(f'Package "{opts["name"]}" already exists.')
            self.stdout.write(f'Created package "{pkg.name}".')
            return
        if act == 'delete':
            deleted, _ = Package.objects.filter(name=opts['name']).delete()
            if not deleted:
                raise CommandError(f'Package "{opts["name"]}" not found.')
            self.stdout.write(f'Deleted package "{opts["name"]}".')

    def _cmd_site(self, opts):
        from services.ssl import issue_certificate
        from services.webserver import create_user_php_pool, create_vhost, get_doc_root, reload_webserver

        act = opts['action']
        if act == 'list':
            qs = Website.objects.select_related('owner').order_by('domain')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [
                [s.domain, s.owner.username, s.php_version, s.framework,
                 'active' if s.is_active else 'suspended', 'yes' if s.ssl_enabled else 'no']
                for s in qs
            ]
            self._write_table(['DOMAIN', 'OWNER', 'PHP', 'FRAMEWORK', 'STATUS', 'SSL'], rows, 'No websites found.')
            return
        if act == 'create':
            user = _get_user(opts['user'])
            domain = opts['domain'].strip().lower()
            if not _DOMAIN_RE.match(domain):
                raise CommandError(f'Invalid domain "{domain}".')
            if Website.objects.filter(domain=domain).exists():
                raise CommandError(f'Domain "{domain}" already exists.')
            doc_root = str(get_doc_root(user.username, domain, opts['framework']))
            server_ip = SystemSetting.get('server_ip', '127.0.0.1') or '127.0.0.1'
            site = Website.objects.create(
                owner=user, domain=domain, doc_root=doc_root,
                framework=opts['framework'], php_version=opts['php'], port=opts['port'],
            )
            DNSRecord.objects.create(domain=site, record_type='A', name='@', value=server_ip)
            DNSRecord.objects.create(domain=site, record_type='CNAME', name='www', value=domain)
            create_vhost(site)
            self.stdout.write(f'Created website "{domain}".')
            return
        if act == 'delete':
            site = _get_site(opts['domain'])
            if not _confirm(opts['yes'], f'Delete website "{site.domain}"?'):
                return
            cleanup_website_resources(site)
            domain = site.domain
            site.delete()
            self.stdout.write(f'Deleted website "{domain}".')
            return
        if act in ('suspend', 'unsuspend'):
            site = _get_site(opts['domain'])
            site.is_active = (act == 'unsuspend')
            site.save(update_fields=['is_active'])
            create_vhost(site)
            self.stdout.write(f'Website "{site.domain}" {"activated" if site.is_active else "suspended"}.')
            return
        if act == 'php':
            site = _get_site(opts['domain'])
            site.php_version = opts['version']
            site.save(update_fields=['php_version'])
            create_user_php_pool(username=site.owner.username, php_version=opts['version'])
            create_vhost(site)
            self.stdout.write(f'Set PHP {opts["version"]} for "{site.domain}".')
            return
        if act == 'ssl':
            site = _get_site(opts['domain'])
            res = issue_certificate(site, email=opts['email'] or site.owner.email)
            if not res.get('success'):
                raise CommandError(res.get('error', 'SSL issuance failed.'))
            self.stdout.write(f'Issued SSL certificate for "{site.domain}".')
            return
        if act == 'reload':
            reload_webserver()
            self.stdout.write('Web server reloaded.')

    def _cmd_webserver(self, opts):
        from services.webserver import (
            SUPPORTED_WEBSERVERS,
            get_active_webserver,
            is_webserver_installed,
            reload_webserver,
            switch_webserver,
        )
        act = opts['action']
        if act == 'status':
            active = get_active_webserver()
            self.stdout.write(f"active: {active}")
            for eng in SUPPORTED_WEBSERVERS:
                inst = 'installed' if is_webserver_installed(eng) else 'not installed'
                self.stdout.write(f"  {eng:<15} {inst}")
            return
        if act == 'switch':
            res = switch_webserver(opts['engine'], websites=list(Website.objects.select_related('owner').all()))
            if not res.get('success'):
                raise CommandError(res.get('error', 'Switch failed.'))
            self.stdout.write(f'Switched web server to "{opts["engine"]}".')
            return
        if act == 'reload':
            reload_webserver()
            self.stdout.write('Web server reloaded.')

    def _cmd_db(self, opts):
        from services.database import create_database, create_database_user, delete_database, delete_database_user
        act = opts['action']
        if act == 'list':
            qs = Database.objects.select_related('owner').order_by('name')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[d.name, d.db_type, d.db_user or '-', d.owner.username] for d in qs]
            self._write_table(['NAME', 'TYPE', 'DB USER', 'OWNER'], rows, 'No databases found.')
            return
        if act == 'create':
            owner = _get_user(opts['user'])
            db_user = opts['db_user'] or opts['name']
            pw = _read_secret('W3PANEL_DB_PASSWORD', opts['password_stdin'], f'Password for DB user {db_user}: ')
            res = create_database(opts['name'], db_user, db_pass=pw, db_type=opts['type'])
            if not res.get('success'):
                raise CommandError(res.get('error', 'Database creation failed.'))
            Database.objects.create(owner=owner, name=opts['name'], db_type=opts['type'], db_user=db_user)
            DatabaseUser.objects.get_or_create(owner=owner, username=db_user, db_type=opts['type'])
            self.stdout.write(f'Created database "{opts["name"]}".')
            return
        if act == 'delete':
            qs = Database.objects.filter(name=opts['name'])
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            db = qs.first()
            if not db:
                raise CommandError(f'Database "{opts["name"]}" not found.')
            if not _confirm(opts['yes'], f'Drop database "{db.name}"?'):
                return
            delete_database(db.name, db.db_user, db_type=db.db_type)
            db.delete()
            self.stdout.write(f'Deleted database "{db.name}".')
            return
        if act == 'users':
            qs = DatabaseUser.objects.select_related('owner').order_by('username')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[u.username, u.db_type, u.owner.username] for u in qs]
            self._write_table(['DB USER', 'TYPE', 'OWNER'], rows, 'No database users found.')
            return
        if act == 'create-user':
            owner = _get_user(opts['user'])
            pw = _read_secret('W3PANEL_DB_PASSWORD', opts['password_stdin'], f'Password for DB user {opts["db_user"]}: ')
            res = create_database_user(opts['db_user'], db_pass=pw, db_type=opts['type'])
            if not res.get('success'):
                raise CommandError(res.get('error', 'DB user creation failed.'))
            DatabaseUser.objects.get_or_create(owner=owner, username=opts['db_user'], db_type=opts['type'])
            self.stdout.write(f'Created DB user "{opts["db_user"]}".')
            return
        if act == 'delete-user':
            qs = DatabaseUser.objects.filter(username=opts['db_user'], db_type=opts['type'])
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            dbu = qs.first()
            if not dbu:
                raise CommandError(f'DB user "{opts["db_user"]}" not found.')
            if not _confirm(opts['yes'], f'Drop DB user "{dbu.username}"?'):
                return
            delete_database_user(dbu.username, db_type=dbu.db_type)
            dbu.delete()
            self.stdout.write(f'Deleted DB user "{dbu.username}".')

    def _cmd_dns(self, opts):
        from services.dns import export_zone_file
        act = opts['action']
        site = _get_site(opts['domain'])
        if act == 'list':
            rows = [
                [r.id, r.record_type, r.name, r.value, r.ttl, r.priority if r.priority is not None else '-']
                for r in site.dns_records.order_by('record_type', 'name')
            ]
            self._write_table(['ID', 'TYPE', 'NAME', 'VALUE', 'TTL', 'PRIO'], rows, 'No DNS records found.')
            return
        if act == 'add':
            rec = DNSRecord.objects.create(
                domain=site, record_type=opts['record_type'], name=opts['name'],
                value=opts['value'], ttl=opts['ttl'], priority=opts['priority'],
            )
            export_zone_file(site.domain, list(site.dns_records.all()))
            self.stdout.write(f'Added DNS record #{rec.id}.')
            return
        if act == 'delete':
            rec = site.dns_records.filter(id=opts['record_id']).first()
            if not rec:
                raise CommandError(f'DNS record #{opts["record_id"]} not found.')
            rec.delete()
            export_zone_file(site.domain, list(site.dns_records.all()))
            self.stdout.write(f'Deleted DNS record #{opts["record_id"]}.')
            return
        if act == 'export':
            export_zone_file(site.domain, list(site.dns_records.all()))
            self.stdout.write(f'Exported DNS zone for "{site.domain}".')

    def _cmd_mail(self, opts):
        from services.mail import (
            create_mail_alias,
            create_mailbox,
            delete_domain_catchall,
            delete_mail_alias,
            delete_mailbox,
            remove_mailbox_sieve,
            set_domain_catchall,
        )
        act = opts['action']
        if act == 'list':
            qs = Mailbox.objects.select_related('owner').order_by('email')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[m.email, f"{m.quota_mb} MB", m.owner.username] for m in qs]
            self._write_table(['EMAIL', 'QUOTA', 'OWNER'], rows, 'No mailboxes found.')
            return
        if act == 'create':
            owner = _get_user(opts['user'])
            email = opts['email'].strip().lower()
            if '@' not in email:
                raise CommandError('Invalid email address.')
            pw = _read_secret('W3PANEL_MAIL_PASSWORD', opts['password_stdin'], f'Password for {email}: ')
            res = create_mailbox(email, password=pw, quota_mb=opts['quota_mb'])
            if not res.get('success'):
                raise CommandError(res.get('error', 'Mailbox creation failed.'))
            Mailbox.objects.create(owner=owner, email=email, domain=email.split('@', 1)[1], quota_mb=opts['quota_mb'])
            self.stdout.write(f'Created mailbox "{email}".')
            return
        if act == 'delete':
            email = opts['email'].strip().lower()
            mb = Mailbox.objects.filter(email=email).first()
            if not mb:
                raise CommandError(f'Mailbox "{email}" not found.')
            if not _confirm(opts['yes'], f'Delete mailbox "{email}"?'):
                return
            remove_mailbox_sieve(email)
            delete_mailbox(email)
            mb.delete()
            self.stdout.write(f'Deleted mailbox "{email}".')
            return
        if act == 'forwarder-list':
            qs = EmailForwarder.objects.select_related('owner').order_by('source')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[f.source, f.destination, f.owner.username] for f in qs]
            self._write_table(['SOURCE', 'DESTINATION', 'OWNER'], rows, 'No forwarders found.')
            return
        if act == 'forwarder-add':
            owner = _get_user(opts['user'])
            src = opts['source'].strip().lower()
            dest = opts['destination'].strip()
            dests = [d.strip() for d in dest.split(',') if d.strip()]
            res = create_mail_alias(src, dests)
            if not res.get('success'):
                raise CommandError(res.get('error', 'Forwarder creation failed.'))
            EmailForwarder.objects.create(owner=owner, source=src, destination=dest, domain=src.split('@', 1)[1])
            self.stdout.write(f'Added forwarder "{src}" -> "{dest}".')
            return
        if act == 'forwarder-delete':
            src = opts['source'].strip().lower()
            fwd = EmailForwarder.objects.filter(source=src).first()
            if not fwd:
                raise CommandError(f'Forwarder "{src}" not found.')
            delete_mail_alias(src)
            fwd.delete()
            self.stdout.write(f'Deleted forwarder "{src}".')
            return
        if act == 'catchall-list':
            qs = EmailCatchAll.objects.select_related('owner').order_by('domain')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[c.domain, c.action, c.destination or '-', c.owner.username] for c in qs]
            self._write_table(['DOMAIN', 'ACTION', 'DESTINATION', 'OWNER'], rows, 'No catch-alls found.')
            return
        if act == 'catchall-set':
            owner = _get_user(opts['user'])
            domain = opts['domain'].strip().lower()
            res = set_domain_catchall(domain, opts['catchall_action'], opts['destination'])
            if not res.get('success'):
                raise CommandError(res.get('error', 'Catch-all update failed.'))
            EmailCatchAll.objects.update_or_create(
                domain=domain,
                defaults={'owner': owner, 'action': opts['catchall_action'], 'destination': opts['destination'], 'is_active': True},
            )
            self.stdout.write(f'Updated catch-all for "{domain}".')
            return
        if act == 'catchall-delete':
            domain = opts['domain'].strip().lower()
            ca = EmailCatchAll.objects.filter(domain=domain).first()
            if not ca:
                raise CommandError(f'Catch-all for "{domain}" not found.')
            delete_domain_catchall(domain)
            ca.delete()
            self.stdout.write(f'Deleted catch-all for "{domain}".')

    def _cmd_ftp(self, opts):
        from services.ftp import create_ftp_user, delete_ftp_user
        from services.webserver.manager import _get_users_base_dir
        act = opts['action']
        if act == 'list':
            qs = FTPAccount.objects.select_related('owner').order_by('username')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[f.username, f.directory, f.owner.username] for f in qs]
            self._write_table(['USERNAME', 'DIRECTORY', 'OWNER'], rows, 'No FTP accounts found.')
            return
        if act == 'create':
            owner = _get_user(opts['user'])
            pw = _read_secret('W3PANEL_FTP_PASSWORD', opts['password_stdin'], f'Password for FTP user {opts["ftp_user"]}: ')
            rel_dir = (opts['dir'] or '/').lstrip('/')
            target = str(_get_users_base_dir() / owner.username / rel_dir)
            res = create_ftp_user(opts['ftp_user'], pw, directory=target)
            if not res.get('success'):
                raise CommandError(res.get('error', 'FTP user creation failed.'))
            FTPAccount.objects.create(owner=owner, username=opts['ftp_user'], directory=opts['dir'])
            self.stdout.write(f'Created FTP user "{opts["ftp_user"]}".')
            return
        if act == 'delete':
            ftp = FTPAccount.objects.filter(username=opts['ftp_user']).first()
            if not ftp:
                raise CommandError(f'FTP user "{opts["ftp_user"]}" not found.')
            if not _confirm(opts['yes'], f'Delete FTP user "{ftp.username}"?'):
                return
            delete_ftp_user(ftp.username)
            ftp.delete()
            self.stdout.write(f'Deleted FTP user "{ftp.username}".')

    def _cmd_cron(self, opts):
        from services.cron import sync_cron_jobs
        from services.cron.manager import is_valid_cron_command, is_valid_cron_schedule
        act = opts['action']
        if act == 'list':
            qs = CronJob.objects.select_related('owner').order_by('owner__username', 'id')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [[j.id, j.owner.username, 'on' if j.is_active else 'off', j.schedule, j.command] for j in qs]
            self._write_table(['ID', 'OWNER', 'ACTIVE', 'SCHEDULE', 'COMMAND'], rows, 'No cron jobs found.')
            return
        if act == 'add':
            owner = _get_user(opts['user'])
            if not is_valid_cron_schedule(opts['schedule']):
                raise CommandError('Invalid cron schedule.')
            if not is_valid_cron_command(opts['command']):
                raise CommandError('Invalid cron command.')
            job = CronJob.objects.create(
                owner=owner, schedule=opts['schedule'], command=opts['command'],
                description=opts['description'], is_active=True,
            )
            sync_cron_jobs(owner.username, list(owner.cron_jobs.all()))
            self.stdout.write(f'Added cron job #{job.id}.')
            return
        if act == 'delete':
            job = CronJob.objects.select_related('owner').filter(id=opts['job_id']).first()
            if not job:
                raise CommandError(f'Cron job #{opts["job_id"]} not found.')
            owner = job.owner
            job.delete()
            sync_cron_jobs(owner.username, list(owner.cron_jobs.all()))
            self.stdout.write(f'Deleted cron job #{opts["job_id"]}.')
            return
        if act == 'sync':
            owner = _get_user(opts['username'])
            sync_cron_jobs(owner.username, list(owner.cron_jobs.all()))
            self.stdout.write(f'Synced cron jobs for "{owner.username}".')

    def _cmd_backup(self, opts):
        from services.backup import create_user_backup, delete_backup, run_due_backup_schedules
        act = opts['action']
        if act == 'list':
            qs = Backup.objects.select_related('owner').order_by('-created_at')
            if opts['user']:
                qs = qs.filter(owner__username=opts['user'])
            rows = [
                [b.id, b.owner.username, b.status, f"{round((b.size_bytes or 0) / (1024 * 1024), 2)} MB", b.name]
                for b in qs
            ]
            self._write_table(['ID', 'OWNER', 'STATUS', 'SIZE', 'NAME'], rows, 'No backups found.')
            return
        if act == 'create':
            owner = _get_user(opts['username'])
            res = create_user_backup(owner)
            if isinstance(res, dict) and not res.get('success', True):
                raise CommandError(res.get('error', 'Backup failed.'))
            self.stdout.write(f'Backup created for "{owner.username}".')
            return
        if act == 'delete':
            bk = Backup.objects.filter(id=opts['backup_id']).first()
            if not bk:
                raise CommandError(f'Backup #{opts["backup_id"]} not found.')
            if not _confirm(opts['yes'], f'Delete backup #{bk.id} ({bk.name})?'):
                return
            delete_backup(bk)
            self.stdout.write(f'Deleted backup #{opts["backup_id"]}.')
            return
        if act == 'run-schedules':
            res = run_due_backup_schedules(force=bool(opts.get('force')))
            self.stdout.write(f"executed={res['executed']} failed={res['failed']} pruned={res['pruned']}")

    def _cmd_token(self, opts):
        act = opts['action']
        if act == 'list':
            qs = APIToken.objects.select_related('user').order_by('id')
            if opts['user']:
                qs = qs.filter(user__username=opts['user'])
            rows = [[t.id, t.user.username, 'active' if t.is_active else 'revoked', t.name] for t in qs]
            self._write_table(['ID', 'USER', 'STATUS', 'NAME'], rows, 'No API tokens found.')
            return
        if act == 'create':
            user = _get_user(opts['user'])
            raw = secrets.token_hex(32)
            tok_hash = hashlib.sha256(raw.encode()).hexdigest()
            APIToken.objects.create(user=user, name=opts['name'], token_hash=tok_hash)
            self.stdout.write(raw)
            return
        if act == 'delete':
            deleted, _ = APIToken.objects.filter(id=opts['token_id']).delete()
            if not deleted:
                raise CommandError(f'Token #{opts["token_id"]} not found.')
            self.stdout.write(f'Deleted token #{opts["token_id"]}.')

    def _cmd_setting(self, opts):
        act = opts['action']
        if act == 'list':
            for s in SystemSetting.objects.order_by('key'):
                self.stdout.write(f"{s.key}={s.value}")
            return
        if act == 'get':
            self.stdout.write(SystemSetting.get(opts['key'], ''))
            return
        if act == 'set':
            SystemSetting.set(opts['key'], opts['value'])
            self.stdout.write(f"{opts['key']}={opts['value']}")
