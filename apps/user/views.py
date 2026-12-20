"""
W3Panel v2 — User Views
End-user management interface and services.
"""
import os
import re
import json
import shutil
import tempfile
import subprocess
import logging
from pathlib import Path
from django.http import JsonResponse, HttpResponse, HttpResponseForbidden, StreamingHttpResponse

logger = logging.getLogger('w3panel.user')
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from packages.core.models import (
    User, Website, Package, SystemSetting, AuditLog, Notification,
    Database, DatabaseUser, DatabasePrivilege,
    Mailbox, EmailForwarder, EmailAutoresponder, EmailCatchAll,
    DNSRecord, FTPAccount, CronJob, Backup, BackupDestination, BackupSchedule
)


def _user_sidebar_context(request, active_page=''):
    user = request.panel_user
    unread_count = Notification.objects.filter(user=user, is_read=False).count() if user else 0
    from packages.core.utils import cached_status
    from services.database import get_db_admin_tools_status
    db_tools = cached_status('db_admin_tools', get_db_admin_tools_status)
    items = [
        {'label': 'Tools', 'url': '/', 'icon': 'ti ti-layout-grid', 'active': 'dashboard'},
        {'label': 'Domains', 'url': '/websites/', 'icon': 'ti ti-world', 'active': 'websites'},
        {'label': 'Databases', 'url': '/databases/', 'icon': 'ti ti-database', 'active': 'databases'},
    ]
    if db_tools['phpmyadmin_available']:
        items.append({'label': 'phpMyAdmin', 'url': '/databases/launch/phpmyadmin/', 'icon': 'ti ti-table', 'active': 'phpmyadmin', 'external': True})
    if db_tools['pgadmin4_available']:
        items.append({'label': 'pgAdmin 4', 'url': '/databases/launch/pgadmin4/', 'icon': 'ti ti-brand-databricks', 'active': 'pgadmin4', 'external': True})
    from services.mail import is_mail_stack_installed
    items.append({'label': 'File Manager', 'url': '/filemanager/', 'icon': 'ti ti-folder', 'active': 'files', 'external': True})
    if cached_status('mail_stack', is_mail_stack_installed):
        items.extend([
            {'label': 'Email Accounts', 'url': '/emails/', 'icon': 'ti ti-mail', 'active': 'emails'},
            {'label': 'Webmail', 'url': '/webmail/', 'icon': 'ti ti-brand-chrome', 'active': 'webmail', 'external': True},
        ])
    items.extend([
        {'label': 'SSL / TLS', 'url': '/ssl/', 'icon': 'ti ti-lock', 'active': 'ssl'},
        {'label': 'PHP Version', 'url': '/php/', 'icon': 'ti ti-brand-php', 'active': 'php'},
        {'label': 'Zone Editor', 'url': '/dns/', 'icon': 'ti ti-dns', 'active': 'dns'},
        {'label': 'Cron Jobs', 'url': '/cron/', 'icon': 'ti ti-clock', 'active': 'cron'},
        {'label': 'Backup & Restore', 'url': '/backups/', 'icon': 'ti ti-database-export', 'active': 'backups'},
        {'label': 'Terminal', 'url': '/terminal/', 'icon': 'ti ti-terminal-2', 'active': 'terminal'},
        {'label': 'Account Settings', 'url': '/profile/', 'icon': 'ti ti-user-cog', 'active': 'profile'},
    ])
    from services.webserver import get_active_webserver, get_webserver_ui_meta, is_webserver_installed
    active_ws = get_active_webserver()
    webserver_meta = get_webserver_ui_meta(active_ws)
    return {
        'active_page': active_page,
        'unread_notifications_count': unread_count,
        'sidebar_user_items': items,
        'active_webserver': active_ws,
        'webserver_meta': webserver_meta,
        'is_webserver_ready': cached_status(f'ws_installed:{active_ws}', lambda: is_webserver_installed(active_ws)),
    }


def user_login(request):
    """User login page (W3Client Portal style)."""
    import time
    from packages.core.auth import authenticate_user, create_session, verify_2fa, register_otp_failure, clear_otp_attempts

    if request.method == 'POST':
        otp_code = request.POST.get('otp_code', '').strip()
        pending_uid = request.session.get('pending_user_2fa_uid')
        pending_exp = request.session.get('pending_user_2fa_exp', 0)

        if pending_uid and otp_code and time.time() <= pending_exp:
            user = User.objects.filter(pk=pending_uid, is_active=True).exclude(role='admin').first()
            if user and verify_2fa(user, otp_code):
                request.session.pop('pending_user_2fa_uid', None)
                request.session.pop('pending_user_2fa_exp', None)
                clear_otp_attempts(request)
                create_session(request, user)
                return redirect('user_dashboard')
            if register_otp_failure(request):
                # Too many invalid codes: close the pending window, force full re-login
                request.session.pop('pending_user_2fa_uid', None)
                request.session.pop('pending_user_2fa_exp', None)
                return render(request, 'login.html', {
                    'error': 'Too many invalid two-factor codes. Please sign in again.',
                    'panel_type': 'client',
                })
            return render(request, 'login.html', {
                'error': 'Invalid two-factor authentication code.',
                'username': user.username if user else '',
                'panel_type': 'client',
                'require_2fa': True,
            })

        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        try:
            user, is_2fa_required = authenticate_user(username, password, request.META.get('REMOTE_ADDR', ''))
            if user.role == 'admin':
                return render(request, 'login.html', {
                    'error': 'Invalid credentials.',
                    'username': username,
                    'panel_type': 'client',
                })

            if is_2fa_required:
                if not otp_code or not verify_2fa(user, otp_code):
                    request.session['pending_user_2fa_uid'] = user.pk
                    request.session['pending_user_2fa_exp'] = time.time() + 300
                    request.session['pending_2fa_attempts'] = 0
                    err = 'Invalid two-factor authentication code.' if otp_code else ''
                    return render(request, 'login.html', {
                        'error': err,
                        'username': username,
                        'panel_type': 'client',
                        'require_2fa': True,
                    })

            request.session.pop('pending_user_2fa_uid', None)
            request.session.pop('pending_user_2fa_exp', None)
            clear_otp_attempts(request)
            create_session(request, user)
            return redirect('user_dashboard')
        except ValueError as e:
            return render(request, 'login.html', {'error': str(e), 'username': username, 'panel_type': 'client'})

    return render(request, 'login.html', {'panel_type': 'client'})


def user_logout(request):
    """User logout."""
    from packages.core.auth import destroy_session
    destroy_session(request)
    return redirect('user_login')


def user_dashboard(request):
    """Client-style user dashboard with categorized tool groups and statistics."""
    user = request.panel_user
    if not user:
        return redirect('user_login')

    from services.metering import get_domain_bandwidth_mb, get_tenant_disk_usage_mb

    websites = Website.objects.filter(owner=user, is_active=True)
    databases = Database.objects.filter(owner=user)
    mariadb_databases = databases.filter(db_type='mariadb')
    postgres_databases = databases.filter(db_type='postgresql')
    
    pkg = user.package if user.package else None
    limits = {
        'websites': pkg.websites_limit if pkg else 5,
        'databases': pkg.databases_limit if pkg else 5,
        'disk': pkg.disk_limit_mb if pkg else 10240,
        'bandwidth': pkg.bandwidth_limit_gb if pkg else 100,
        'email': pkg.email_limit if pkg else 10,
    }
    
    disk_used_mb = get_tenant_disk_usage_mb(user.username)
    bandwidth_used_mb = sum(get_domain_bandwidth_mb(w.domain) for w in websites)
    bandwidth_used_gb = bandwidth_used_mb / 1024.0
    bandwidth_percent = min(100, (bandwidth_used_gb / limits['bandwidth']) * 100) if limits['bandwidth'] > 0 else 0
    
    websites_count = websites.count()
    databases_count = databases.count()
    mariadb_count = mariadb_databases.count()
    postgres_count = postgres_databases.count()
    mailboxes_count = Mailbox.objects.filter(owner=user).count()
    
    websites_percent = min(100, (websites_count / limits['websites']) * 100) if limits['websites'] > 0 else 0
    databases_percent = min(100, (databases_count / limits['databases']) * 100) if limits['databases'] > 0 else 0
    disk_percent = min(100, (disk_used_mb / limits['disk']) * 100) if limits['disk'] > 0 else 0
    email_percent = min(100, (mailboxes_count / limits['email']) * 100) if limits['email'] > 0 else 0

    first_site = websites.first()
    primary_domain = first_site.domain if first_site else 'None'

    from services.database import get_db_admin_tools_status
    db_tools = get_db_admin_tools_status()
    db_tools['phpmyadmin_url'] = '/databases/launch/phpmyadmin/' if db_tools['phpmyadmin_available'] else ''
    db_tools['pgadmin4_url'] = '/databases/launch/pgadmin4/' if db_tools['pgadmin4_available'] else ''

    server_ip = SystemSetting.get('server_ip', '') or ''
    default_php = SystemSetting.get('default_php', '8.3') or '8.3'
    user_php = first_site.php_version if (first_site and getattr(first_site, 'php_version', None)) else default_php

    return render(request, 'user/dashboard.html', {
        **_user_sidebar_context(request, 'dashboard'),
        'websites': websites,
        'databases': databases,
        'mariadb_databases': mariadb_databases,
        'postgres_databases': postgres_databases,
        'websites_count': websites_count,
        'databases_count': databases_count,
        'mariadb_count': mariadb_count,
        'postgres_count': postgres_count,
        'mailboxes_count': mailboxes_count,
        'limits': limits,
        'websites_percent': round(websites_percent, 1),
        'databases_percent': round(databases_percent, 1),
        'email_percent': round(email_percent, 1),
        'disk_used_mb': round(disk_used_mb, 1),
        'disk_percent': round(disk_percent, 1),
        'bandwidth_used_gb': round(bandwidth_used_gb, 2),
        'bandwidth_percent': round(bandwidth_percent, 1),
        'server_ip': server_ip,
        'user_php': user_php,
        'primary_domain': primary_domain,
        'db_tools': db_tools,
    })


def _get_filemanager_path(user, doc_root: str, fallback_domain: str) -> str:
    """Resolve File Manager ?path= relative to the tenant home directory."""
    if not doc_root or not user:
        return fallback_domain
    from services.webserver.manager import _get_users_base_dir
    user_base_resolved = (_get_users_base_dir() / user.username).resolve()
    try:
        rel = Path(doc_root).resolve().relative_to(user_base_resolved)
        return str(rel).strip('/') or fallback_domain
    except ValueError:
        return fallback_domain


def user_websites(request):
    """User websites list."""
    from packages.core.utils import paginate_qs
    user = request.panel_user
    websites = list(Website.objects.filter(owner=user).order_by('domain'))

    canonical_by_root = {}
    for s in websites:
        if f"/{s.domain}/" in (s.doc_root or '') or (s.doc_root or '').endswith(f"/{s.domain}"):
            canonical_by_root[s.doc_root] = s.domain

    for s in websites:
        s.alias_target_domain = ''
        if s.doc_root in canonical_by_root and canonical_by_root[s.doc_root] != s.domain:
            s.alias_target_domain = canonical_by_root[s.doc_root]
        s.filemanager_path = _get_filemanager_path(user, s.doc_root, s.domain)

    page_obj, querystring = paginate_qs(request, websites)
    sidebar_ctx = _user_sidebar_context(request, 'websites')
    return render(request, 'user/websites.html', {
        **sidebar_ctx,
        'websites': page_obj.object_list,
        'page_obj': page_obj,
        'querystring': querystring,
        'is_nginx_installed': sidebar_ctx['is_webserver_ready'],
    })


_DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')
_SUPPORTED_PHP_VERSIONS = {'7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6'}


def user_website_create(request):
    """User website create, supporting dedicated doc root or sharing another owned domain's doc root."""
    sidebar_ctx = _user_sidebar_context(request, 'websites')
    is_nginx_installed = sidebar_ctx['is_webserver_ready']
    default_php = SystemSetting.get('default_php', '8.3') or '8.3'
    if default_php not in _SUPPORTED_PHP_VERSIONS:
        default_php = '8.3'
    user = request.panel_user
    existing_websites = list(Website.objects.filter(owner=user, is_active=True).order_by('domain'))

    if request.method == 'POST':
        domain = request.POST.get('domain', '').strip().lower()
        domain_mode = request.POST.get('domain_mode', 'new').strip()
        if domain_mode not in ('new', 'alias'):
            domain_mode = 'new'
        framework = request.POST.get('framework', 'none').strip()
        php_version = request.POST.get('php_version', default_php).strip()
        if php_version not in _SUPPORTED_PHP_VERSIONS:
            php_version = default_php
        if framework not in ('none', 'wordpress', 'laravel', 'django', 'nodejs', 'static'):
            framework = 'none'
        try:
            port_val = int(request.POST.get('port', '3000') or '3000')
            if not (1024 <= port_val <= 65535):
                port_val = 3000
        except (TypeError, ValueError):
            port_val = 3000
        proxy_real_ip = request.POST.get('proxy_real_ip') in ('1', 'true', 'on')

        pkg = getattr(user, 'package', None)
        if pkg and pkg.websites_limit >= 0 and Website.objects.filter(owner=user).count() >= pkg.websites_limit:
            messages.error(request, f'Website limit reached ({pkg.websites_limit}).')
        elif not domain or not _DOMAIN_RE.match(domain):
            messages.error(request, 'Enter a valid domain name (e.g. example.com).')
        elif Website.objects.filter(domain=domain).exists():
            messages.error(request, f'Domain "{domain}" is already in use.')
        else:
            from services.webserver import create_vhost, get_doc_root
            success_msg = f'Website "{domain}" created and VirtualHost provisioned successfully!'
            target_valid = True
            if domain_mode == 'alias':
                alias_target_id = (request.POST.get('alias_target_id') or '').strip()
                alias_target_domain = (request.POST.get('alias_target_domain') or '').strip().lower()
                target_site = None
                if alias_target_id.isdigit():
                    target_site = Website.objects.filter(id=int(alias_target_id), owner=user, is_active=True).first()
                elif alias_target_domain:
                    target_site = Website.objects.filter(domain=alias_target_domain, owner=user, is_active=True).first()
                if not target_site:
                    messages.error(request, 'Select a valid existing domain you own to share its document root.')
                    target_valid = False
                else:
                    doc_root = target_site.doc_root
                    framework = target_site.framework
                    php_version = target_site.php_version or default_php
                    port_val = target_site.port or 3000
                    success_msg = f'Alias domain "{domain}" created sharing document root with "{target_site.domain}".'
            else:
                username = user.username if user else 'guest'
                doc_root = str(get_doc_root(username, domain, framework))

            if target_valid:
                site = Website.objects.create(
                    owner=user,
                    domain=domain,
                    doc_root=doc_root,
                    framework=framework,
                    php_version=php_version,
                    port=port_val,
                    proxy_real_ip=proxy_real_ip,
                )
                server_ip = SystemSetting.get('server_ip', '127.0.0.1') or '127.0.0.1'
                DNSRecord.objects.create(domain=site, record_type='A', name='@', value=server_ip)
                DNSRecord.objects.create(domain=site, record_type='CNAME', name='www', value=domain)
                create_vhost(site)
                messages.success(request, success_msg)
                return redirect('user_websites')

    return render(request, 'user/website_create.html', {
        **_user_sidebar_context(request, 'websites'),
        'is_nginx_installed': is_nginx_installed,
        'existing_websites': existing_websites,
        'default_php': default_php,
        'php_versions': sorted(_SUPPORTED_PHP_VERSIONS, reverse=True),
    })


def user_website_toggle_proxy(request, website_id):
    """Toggle Reverse Proxy Real-IP restoration for a specific website."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
        site.proxy_real_ip = not site.proxy_real_ip
        site.save(update_fields=['proxy_real_ip'])

        # Re-generate vhost configuration and reload webserver
        from services.webserver import create_vhost, get_active_webserver, sync_ols_real_ip
        create_vhost(site)
        # OLS real-IP is server-wide: enable when any OLS-hosted site needs it
        if get_active_webserver() == 'openlitespeed':
            sync_ols_real_ip(
                Website.objects.filter(owner__role='user', proxy_real_ip=True).exists()
            )

        state = "enabled (Cloudflare/Proxy mode)" if site.proxy_real_ip else "disabled (Direct traffic mode)"
        messages.success(request, f'Reverse Proxy Client IP {state} for {site.domain}.')
    return redirect('user_websites')


def user_website_delete(request, website_id):
    """User website delete."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
        domain = site.domain
        from services.webserver import remove_vhost
        remove_vhost(domain)
        site.delete()
        messages.success(request, f'Website "{domain}" deleted.')
    return redirect('user_websites')


def user_website_manage(request, website_id):
    """User website detail management page: Node.js process supervisor, atomic releases, and PHP config."""
    site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
    sidebar_ctx = _user_sidebar_context(request, 'websites')
    is_nginx_installed = sidebar_ctx['is_webserver_ready']

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'update_settings':
            try:
                port_val = int(request.POST.get('port', 3000) or 3000)
            except ValueError:
                port_val = 3000
            if not (1024 <= port_val <= 65535):
                messages.error(request, 'Port must be between 1024 and 65535.')
                return redirect('user_website_manage', website_id=site.id)
            entrypoint = request.POST.get('app_entrypoint', 'app.js').strip()
            if not re.match(r'^[A-Za-z0-9._/-]{1,128}$', entrypoint) or '..' in entrypoint:
                messages.error(request, 'Invalid application entrypoint.')
                return redirect('user_website_manage', website_id=site.id)
            php_ver = request.POST.get('php_version', site.php_version or '8.3').strip()
            if php_ver not in _SUPPORTED_PHP_VERSIONS:
                php_ver = site.php_version or '8.3'

            site.port = port_val
            site.app_entrypoint = entrypoint
            site.app_env_vars = request.POST.get('app_env_vars', '').strip()
            site.php_version = php_ver
            site.save()

            # Re-generate vhost with updated port/config
            from services.webserver import create_vhost
            create_vhost(site)

            # Re-configure process supervisor if nodejs
            if site.framework == 'nodejs':
                from services.process_manager import setup_app_service
                setup_app_service(site)

            messages.success(request, f'Settings for "{site.domain}" updated successfully.')
            return redirect('user_website_manage', website_id=site.id)

    # Fetch real-time process manager status and logs
    from services.process_manager import get_app_status, get_app_logs
    app_status = get_app_status(site)
    app_logs = get_app_logs(site, lines=50) if site.framework == 'nodejs' else ''

    # Fetch release deployment history
    from services.releases import list_releases
    releases = list_releases(site)

    return render(request, 'user/website_manage.html', {
        **_user_sidebar_context(request, 'websites'),
        'site': site,
        'filemanager_path': _get_filemanager_path(request.panel_user, site.doc_root, site.domain),
        'app_status': app_status,
        'app_logs': app_logs,
        'releases': releases,
        'is_nginx_installed': is_nginx_installed,
    })


def user_website_app_action(request, website_id):
    """Control daemon process (start, stop, restart) via systemd."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
        action = request.POST.get('action')
        from services.process_manager import start_app, stop_app, restart_app
        if action == 'start':
            start_app(site)
            messages.success(request, f'Application process started for {site.domain}.')
        elif action == 'stop':
            stop_app(site)
            messages.success(request, f'Application process stopped for {site.domain}.')
        elif action == 'restart':
            restart_app(site)
            messages.success(request, f'Application process restarted for {site.domain}.')
    return redirect('user_website_manage', website_id=website_id)


def user_website_deploy_release(request, website_id):
    """Deploy new atomic release."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
        commit = request.POST.get('commit_version', '').strip()
        notes = request.POST.get('notes', '').strip()
        from services.releases import deploy_release
        res = deploy_release(site, commit_or_version=commit, notes=notes)
        if res.get('success'):
            messages.success(request, f'Release {res.get("release_id")} deployed atomically with zero downtime!')
        else:
            messages.error(request, f'Deployment failed: {res.get("error")}')
    return redirect('user_website_manage', website_id=website_id)


def user_website_rollback_release(request, website_id):
    """Roll back to previous release atomically."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
        target_id = request.POST.get('target_release_id')
        from services.releases import rollback_release
        res = rollback_release(site, target_release_id=target_id)
        if res.get('success'):
            messages.success(request, f'Successfully rolled back to release {res.get("rolled_back_to")}!')
        else:
            messages.error(request, f'Rollback failed: {res.get("error")}')
    return redirect('user_website_manage', website_id=website_id)


def _validate_tenant_vhost(user, site, content: str) -> str | None:
    """Ensure tenant-edited VirtualHost config stays scoped to their own domain, paths, and PHP socket."""
    username = user.username
    allowed_roots = {f'/home/{username}', str(Path(site.doc_root).resolve())}
    from services.webserver.manager import _get_users_base_dir, get_active_webserver
    allowed_roots.add(str((_get_users_base_dir() / username).resolve()))

    def _is_in_home(path_str: str) -> bool:
        target = os.path.normpath(path_str.strip('\'"'))
        return any(target == r or target.startswith(r + '/') for r in allowed_roots)

    def _is_valid_host(host: str) -> bool:
        return bool(host) and host not in ('*', '_') and (host == site.domain or host.endswith(f'.{site.domain}'))

    eng = get_active_webserver()

    if eng == 'apache':
        if re.search(r'^\s*(LoadModule|SuexecUserGroup|AssignUserID)\b', content, re.IGNORECASE | re.MULTILINE):
            return 'Restricted Apache directive is not allowed.'
        for m in re.finditer(r'^\s*DocumentRoot\s+("[^"]+"|\S+)', content, re.IGNORECASE | re.MULTILINE):
            if not _is_in_home(m.group(1)):
                return f'Path "{m.group(1)}" must remain inside your account home directory.'
        for m in re.finditer(r'^\s*Alias\s+\S+\s+("[^"]+"|\S+)', content, re.IGNORECASE | re.MULTILINE):
            if not _is_in_home(m.group(1)):
                return f'Alias path "{m.group(1)}" must remain inside your account home directory.'
        for m in re.finditer(r'^\s*Include(?:Optional)?\s+("[^"]+"|\S+)', content, re.IGNORECASE | re.MULTILINE):
            inc = os.path.normpath(m.group(1).strip('\'"'))
            if not (inc.startswith('/etc/apache2/') or _is_in_home(inc)):
                return f'Include path "{m.group(1)}" is not permitted.'
        for m in re.finditer(r'unix:([^|\s"\']+)', content, re.IGNORECASE):
            sock = m.group(1)
            if f'-{username}.sock' not in sock and sock != f'/run/php/php{site.php_version}-fpm.sock':
                return 'Cannot reference another account PHP-FPM socket.'
        for m in re.finditer(r'^\s*(?:ServerName|ServerAlias)\s+(.+)$', content, re.IGNORECASE | re.MULTILINE):
            for sn in m.group(1).split():
                if not _is_valid_host(sn.strip()):
                    return f'Invalid hostname "{sn}" for domain {site.domain}.'
        return None

    if eng == 'openlitespeed':
        from services.webserver.manager import _ols_vhost_name
        slug = _ols_vhost_name(site.domain)
        for m in re.finditer(r'^\s*docRoot\s+(\S+)', content, re.IGNORECASE | re.MULTILINE):
            doc_val = m.group(1).strip('\'"')
            if '$VH_ROOT' not in doc_val and not _is_in_home(doc_val):
                return f'Path "{doc_val}" must remain inside your account home directory.'
        for m in re.finditer(r'^\s*(?:extUser|extGroup)\s+(\S+)', content, re.IGNORECASE | re.MULTILINE):
            if m.group(1).strip() != username:
                return f'External application user/group must match your account "{username}".'
        for m in re.finditer(r'^\s*path\s+(.+)$', content, re.IGNORECASE | re.MULTILINE):
            bin_path = m.group(1).strip().strip('\'"')
            if not re.match(r'^/usr/local/lsws/lsphp\d+/bin/lsphp$', bin_path):
                return f'Executable path "{bin_path}" is not permitted.'
        for m in re.finditer(r'uds://([^\s;]+)', content, re.IGNORECASE):
            sock = '/' + m.group(1).lstrip('/')
            allowed_ols_sock = (
                sock in (f'/tmp/lshttpd/w3p_lsphp_{slug}.sock', f'/tmp/lshttpd/w3p_{slug}.sock')
                or f'-{username}.sock' in sock
                or sock == f'/run/php/php{site.php_version}-fpm.sock'
            )
            if not allowed_ols_sock:
                return 'Cannot reference another account PHP socket.'
        return None

    if re.search(r'\b(lua_[a-z0-9_]*|content_by_lua[a-z0-9_]*|access_by_lua[a-z0-9_]*|perl_[a-z0-9_]*|passenger_[a-z0-9_]*|load_module)\b', content, re.IGNORECASE):
        return 'Restricted Nginx module directive is not allowed.'

    for m in re.finditer(r'(?:^|[\s;{])(?:root|alias)\s+([^;\s]+)\s*;', content):
        if not _is_in_home(m.group(1)):
            target = os.path.normpath(m.group(1).strip('\'"'))
            return f'Path "{target}" must remain inside your account home directory.'

    for m in re.finditer(r'(?:^|[\s;{])include\s+([^;\s]+)\s*;', content):
        inc = m.group(1).strip('\'"')
        norm_inc = os.path.normpath(inc)
        safe_nginx_inc = (
            norm_inc in ('fastcgi_params', 'proxy_params', 'mime.types', '/etc/nginx/fastcgi_params', '/etc/nginx/proxy_params', '/etc/nginx/mime.types')
            or norm_inc.startswith('/etc/nginx/snippets/')
            or norm_inc.startswith('snippets/')
        )
        if not safe_nginx_inc and not _is_in_home(inc):
            return f'Include path "{inc}" is not permitted.'

    for m in re.finditer(r'(?:^|[\s;{])fastcgi_pass\s+([^;\s]+)\s*;', content):
        sock = m.group(1).strip('\'"')
        if sock.startswith('unix:') and f'-{username}.sock' not in sock and sock != f'unix:/run/php/php{site.php_version}-fpm.sock':
            return 'Cannot reference another account PHP-FPM socket.'

    for m in re.finditer(r'(?:^|[\s;{])server_name\s+([^;]+);', content):
        for sn in m.group(1).split():
            if not _is_valid_host(sn):
                return f'Invalid server_name "{sn}" for domain {site.domain}.'

    return None


def user_website_vhost(request, website_id):
    """VirtualHost configuration editor with safety check and rollback."""
    site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
    from services.webserver import get_vhost_content, get_vhost_path, save_custom_vhost, reset_vhost_to_default

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'save_vhost':
            content = request.POST.get('vhost_content', '')
            err_msg = _validate_tenant_vhost(request.panel_user, site, content)
            if err_msg:
                messages.error(request, f'Configuration Error: {err_msg}')
                return redirect('user_website_vhost', website_id=site.id)
            res = save_custom_vhost(site, content)
            if res.get('success'):
                messages.success(request, f'VirtualHost configuration for {site.domain} updated and validated successfully.')
                return redirect('user_website_vhost', website_id=site.id)
            else:
                messages.error(request, f"Configuration Error: {res.get('error')}")
        elif action == 'reset_vhost':
            reset_vhost_to_default(site)
            messages.success(request, f'VirtualHost configuration for {site.domain} reset to default template.')
            return redirect('user_website_vhost', website_id=site.id)

    sidebar_ctx = _user_sidebar_context(request, 'websites')
    vhost_content = get_vhost_content(site)
    vhost_path = str(get_vhost_path(site.domain, sidebar_ctx['active_webserver']))
    return render(request, 'user/website_vhost.html', {
        **sidebar_ctx,
        'site': site,
        'filemanager_path': _get_filemanager_path(request.panel_user, site.doc_root, site.domain),
        'vhost_content': vhost_content,
        'vhost_path': vhost_path,
        'is_nginx_installed': sidebar_ctx['is_webserver_ready'],
    })


def user_website_logs(request, website_id):
    """View domain error or access logs."""
    site = get_object_or_404(Website, id=website_id, owner=request.panel_user)
    from services.webserver import get_website_logs
    log_type = request.GET.get('type', 'error')
    if log_type not in ('error', 'access', 'stderr'):
        log_type = 'error'
    logs = get_website_logs(site, log_type=log_type, lines=150)

    return render(request, 'user/website_logs.html', {
        **_user_sidebar_context(request, 'websites'),
        'site': site,
        'filemanager_path': _get_filemanager_path(request.panel_user, site.doc_root, site.domain),
        'log_type': log_type,
        'logs': logs,
    })



def user_databases(request):
    """Client database management for MariaDB and PostgreSQL."""
    from services.database import (
        create_database, delete_database,
        create_database_user, grant_user_privileges,
        change_user_password, delete_database_user,
        is_mariadb_installed, is_postgresql_installed,
        generate_secure_password, get_default_privileges
    )

    mariadb_ok = is_mariadb_installed()
    postgres_ok = is_postgresql_installed()
    user = request.panel_user
    username = user.username if user else 'user'

    if request.method == 'POST':
        action = request.POST.get('action', 'create_database')
        pkg = getattr(user, 'package', None)

        if action == 'create_database':
            raw_name = request.POST.get('name', '').strip().lower()
            db_type = request.POST.get('db_type', 'mariadb')
            if db_type not in ('mariadb', 'postgresql'):
                db_type = 'mariadb'
            if pkg and pkg.databases_limit >= 0 and Database.objects.filter(owner=user).count() >= pkg.databases_limit:
                messages.error(request, f'Database limit reached ({pkg.databases_limit}).')
            elif raw_name:
                from services.metering import disk_quota_exceeded, get_tenant_disk_usage_mb
                used_mb = get_tenant_disk_usage_mb(username)
                if disk_quota_exceeded(user, used_mb):
                    messages.error(request, f'Disk quota exceeded ({used_mb:.0f} MB / {pkg.disk_limit_mb} MB). Delete data or upgrade your plan.')
                    return redirect('user_databases')
                if not re.match(r'^[a-z0-9_]{1,48}$', raw_name):
                    messages.error(request, 'Invalid database name. Use lowercase letters, digits, and underscores.')
                    return redirect('user_databases')
                full_name = f"{username}_{raw_name}" if not raw_name.startswith(f"{username}_") else raw_name
                if Database.objects.filter(owner=user, name=full_name).exists():
                    messages.error(request, f'Database "{full_name}" already exists.')
                else:
                    default_user = f"{username}_user"[:64]
                    default_pass = generate_secure_password()
                    create_database(full_name, default_user, default_pass, db_type=db_type)
                    db_obj = Database.objects.create(owner=user, name=full_name, db_type=db_type, db_user=default_user)
                    db_user_obj, _ = DatabaseUser.objects.get_or_create(owner=user, username=default_user, db_type=db_type)
                    DatabasePrivilege.objects.get_or_create(
                        database=db_obj, db_user=db_user_obj,
                        defaults={'privileges': get_default_privileges(db_type)},
                    )
                    messages.success(request, f'{db_type.capitalize()} database "{full_name}" created successfully!')
                    return redirect('user_databases')

        elif action == 'create_user':
            raw_user = request.POST.get('db_user', '').strip().lower()
            password = request.POST.get('db_password', '').strip()
            db_type = request.POST.get('db_type', 'mariadb')
            if db_type not in ('mariadb', 'postgresql'):
                db_type = 'mariadb'
            if raw_user:
                if not re.match(r'^[a-z0-9_]{1,48}$', raw_user):
                    messages.error(request, 'Invalid database username. Use lowercase letters, digits, and underscores.')
                    return redirect('user_databases')
                full_user = f"{username}_{raw_user}" if not raw_user.startswith(f"{username}_") else raw_user
                if not password:
                    password = generate_secure_password()
                create_database_user(full_user, password, db_type=db_type)
                DatabaseUser.objects.get_or_create(owner=user, username=full_user, db_type=db_type)
                messages.success(request, f'{db_type.capitalize()} user "{full_user}" created! (Password: {password})')
                return redirect('user_databases')

        elif action == 'grant_privileges':
            db_id = request.POST.get('database_id')
            db_user = request.POST.get('db_user', '').strip()
            db_obj = get_object_or_404(Database, id=db_id, owner=user)
            owns_db_user = db_user.startswith(f"{username}_") or Database.objects.filter(owner=user, db_user=db_user).exists()
            if db_user and owns_db_user and re.match(r'^[a-zA-Z0-9_]{1,64}$', db_user):
                grant_user_privileges(db_obj.name, db_user, db_type=db_obj.db_type)
                db_user_obj, _ = DatabaseUser.objects.get_or_create(owner=user, username=db_user, db_type=db_obj.db_type)
                DatabasePrivilege.objects.update_or_create(
                    database=db_obj, db_user=db_user_obj,
                    defaults={'privileges': get_default_privileges(db_obj.db_type)},
                )
                db_obj.db_user = db_user
                db_obj.save(update_fields=['db_user'])
                messages.success(request, f'Granted privileges on "{db_obj.name}" to user "{db_user}".')
                return redirect('user_databases')
            messages.error(request, 'Invalid or unauthorized database user.')

        elif action == 'change_password':
            db_user = request.POST.get('db_user', '').strip()
            new_pass = request.POST.get('new_password', '').strip()
            db_type = request.POST.get('db_type', 'mariadb')
            owns_db_user = db_user.startswith(f"{username}_") or Database.objects.filter(owner=user, db_user=db_user).exists()
            if db_user and new_pass and owns_db_user and re.match(r'^[a-zA-Z0-9_]{1,64}$', db_user):
                change_user_password(db_user, new_pass, db_type=db_type)
                messages.success(request, f'Password for user "{db_user}" updated.')
                return redirect('user_databases')
            messages.error(request, 'Invalid or unauthorized database user.')

    databases = Database.objects.filter(owner=request.panel_user).prefetch_related('user_privileges__db_user')
    database_users = DatabaseUser.objects.filter(owner=request.panel_user).prefetch_related('database_privileges__database')
    mariadb_list = databases.filter(db_type='mariadb')
    postgres_list = databases.filter(db_type='postgresql')

    from services.database import get_db_admin_tools_status
    db_tools = get_db_admin_tools_status()

    return render(request, 'user/databases.html', {
        **_user_sidebar_context(request, 'databases'),
        'databases': databases,
        'database_users': database_users,
        'mariadb_databases': mariadb_list,
        'postgres_databases': postgres_list,
        'is_mariadb_installed': mariadb_ok,
        'is_postgresql_installed': postgres_ok,
        'phpmyadmin_available': db_tools['phpmyadmin_available'],
        'pgadmin4_available': db_tools['pgadmin4_available'],
        'phpmyadmin_url': '/databases/launch/phpmyadmin/' if db_tools['phpmyadmin_available'] else '',
        'pgadmin4_url': '/databases/launch/pgadmin4/' if db_tools['pgadmin4_available'] else '',
    })


def user_database_delete(request, db_id):
    """User database delete, keeping shared DB users that still own grants."""
    if request.method == 'POST':
        user = request.panel_user
        db = get_object_or_404(Database, id=db_id, owner=user)
        name, db_user, db_type = db.name, db.db_user, db.db_type
        from services.database import delete_database, delete_database_user

        delete_database(name, '', db_type)
        db.delete()

        if db_user:
            still_granted = DatabasePrivilege.objects.filter(
                db_user__owner=user, db_user__username=db_user, db_user__db_type=db_type,
            ).exists()
            if not still_granted:
                delete_database_user(db_user, db_type=db_type)
                DatabaseUser.objects.filter(owner=user, username=db_user, db_type=db_type).delete()

        messages.success(request, f'Database "{name}" deleted.')
    return redirect('user_databases')


def user_db_tool_launch(request, tool):
    """Auto-wire Nginx/Apache route, sign on for phpMyAdmin with tenant DBs, and redirect."""
    from services.database import get_db_admin_tools_status, launch_db_tool
    db_tools = get_db_admin_tools_status()
    if (tool == 'phpmyadmin' and db_tools['phpmyadmin_available']) or (tool == 'pgadmin4' and db_tools['pgadmin4_available']):
        return launch_db_tool(request, tool, request.panel_user)
    messages.error(request, 'Requested database admin tool is not available.')
    return redirect('user_databases')


@csrf_exempt
def db_tool_proxy_view(request, tool, subpath=''):
    """Authenticated reverse-proxy endpoint for /phpmyadmin/ and /pgadmin4/ on any panel port."""
    if not getattr(request, 'panel_user', None):
        return HttpResponseForbidden('Authentication required.')
    from services.database import proxy_db_tool_request
    return proxy_db_tool_request(request, tool, subpath)


@csrf_exempt
def webmail_proxy_view(request, subpath=''):
    """Authenticated reverse-proxy endpoint for /snappymail/ on any panel port."""
    if not getattr(request, 'panel_user', None):
        return HttpResponseForbidden('Authentication required.')
    from services.mail import proxy_webmail_request
    return proxy_webmail_request(request, subpath)


def _format_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"


def _file_icon(name: str, is_dir: bool) -> str:
    if is_dir:
        low = name.lower()
        if low == 'public_html':
            return 'ti ti-world text-blue-500'
        elif low == 'mail':
            return 'ti ti-mail text-blue-600'
        elif low == 'public_ftp':
            return 'ti ti-arrows-exchange text-emerald-600'
        elif low == 'ssl':
            return 'ti ti-folder text-amber-500'
        return 'ti ti-folder-filled text-amber-500'
    ext = os.path.splitext(name)[1].lower()
    if ext in ('.php', '.phtml'):
        return 'ti ti-brand-php text-indigo-500'
    elif ext in ('.html', '.htm'):
        return 'ti ti-brand-html5 text-orange-500'
    elif ext in ('.css', '.scss', '.sass', '.less'):
        return 'ti ti-brand-css3 text-blue-500'
    elif ext in ('.js', '.ts', '.jsx', '.tsx'):
        return 'ti ti-brand-javascript text-yellow-500'
    elif ext in ('.json', '.xml', '.yaml', '.yml'):
        return 'ti ti-code text-cyan-500'
    elif ext in ('.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.rar', '.7z'):
        return 'ti ti-file-zip text-emerald-600'
    elif ext in ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico'):
        return 'ti ti-photo text-purple-500'
    elif ext in ('.sql', '.db', '.sqlite'):
        return 'ti ti-database text-amber-600'
    elif ext in ('.txt', '.md', '.log', '.env', '.conf', '.ini', '.htaccess'):
        return 'ti ti-file-text text-slate-500'
    elif ext in ('.py', '.sh', '.bash'):
        return 'ti ti-brand-python text-emerald-500'
    return 'ti ti-file text-slate-400'


def _file_mime_type(name: str, is_dir: bool) -> str:
    if is_dir:
        return 'httpd/unix-directory'
    ext = os.path.splitext(name)[1].lower()
    types_map = {
        '.html': 'text/html',
        '.htm': 'text/html',
        '.php': 'application/x-httpd-php',
        '.phtml': 'application/x-httpd-php',
        '.css': 'text/css',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.txt': 'text/plain',
        '.log': 'text/plain',
        '.env': 'text/plain',
        '.htaccess': 'text/plain',
        '.zip': 'application/zip',
        '.tar': 'application/x-tar',
        '.gz': 'application/gzip',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.gif': 'image/gif',
        '.svg': 'image/svg+xml',
        '.webp': 'image/webp',
        '.ico': 'image/x-icon',
        '.pdf': 'application/pdf',
        '.sql': 'application/sql',
        '.py': 'text/x-python',
        '.sh': 'application/x-sh',
    }
    return types_map.get(ext, 'application/octet-stream')


def _format_mtime(dt) -> str:
    now = timezone.now()
    if dt.date() == now.date():
        return dt.strftime('Today, %I:%M %p').lstrip('0')
    elif (now.date() - dt.date()).days == 1:
        return dt.strftime('Yesterday, %I:%M %p').lstrip('0')
    elif dt.year == now.year:
        return dt.strftime('%b %d, %I:%M %p')
    else:
        return dt.strftime('%b %d, %Y, %I:%M %p')


def _parse_ts(val, default_time='00:00:00'):
    if not val:
        return 0
    try:
        return int(val)
    except ValueError:
        pass
    try:
        from datetime import datetime
        dt = datetime.strptime(f"{val} {default_time}", "%Y-%m-%d %H:%M:%S")
        return int(dt.timestamp())
    except Exception:
        return 0


def user_files(request):
    """Full-featured Web File Manager for end-users."""
    import json
    from apps.filemanager import filemanager as fm
    from apps.filemanager.filemanager import _safe_path

    user = request.panel_user
    username = user.username if user else 'nobody'

    # 1. Base directory resolution (<users_base>/{username})
    from services.webserver.manager import _get_users_base_dir
    base_path = _get_users_base_dir() / username
    if not fm.is_dir_accessible(str(base_path)):
        try:
            base_path.mkdir(parents=True, exist_ok=True)
            subprocess.run(['sudo', 'chown', '-R', f'{username}:{username}', str(base_path)], timeout=5)
            subprocess.run(['sudo', 'chmod', '0755', str(base_path)], timeout=5)
        except Exception:
            base_path = Path(f"/tmp/w3panel_users/{username}")
            base_path.mkdir(parents=True, exist_ok=True)

    base_str = str(base_path.resolve())
    current_rel = request.GET.get('path', '').strip('/')
    target_dir = (base_path / current_rel).resolve()

    # Path jail check (proper containment — a sibling like "user2" sharing a
    # name prefix must not pass a naive startswith() check)
    if not target_dir.is_relative_to(base_path.resolve()):
        target_dir = base_path.resolve()
        current_rel = ''

    # Validate that requested directory exists
    if current_rel and not fm.is_dir_accessible(str(target_dir)):
        messages.error(request, f'Directory "/{current_rel}" does not exist.')
        return redirect('/filemanager/')

    # Handle direct file download
    if request.GET.get('action') == 'download' and request.GET.get('file'):
        file_rel = request.GET.get('file', '').strip('/')
        return fm.download_file(base_str, file_rel)

    # Handle recursive search API action (JSON response for live search)
    if request.GET.get('action') == 'search':
        q = request.GET.get('q', '').strip()
        scope = request.GET.get('scope', 'all')
        time_filter = request.GET.get('time_filter', 'all').strip()
        mtime_from = _parse_ts(request.GET.get('mtime_from'), '00:00:00')
        mtime_to = _parse_ts(request.GET.get('mtime_to'), '23:59:59')
        type_filter = request.GET.get('type_filter', 'all').strip()
        size_filter = request.GET.get('size_filter', 'all').strip()
        try:
            size_min = int(request.GET.get('size_min', 0))
        except ValueError:
            size_min = 0
        try:
            size_max = int(request.GET.get('size_max', 0))
        except ValueError:
            size_max = 0

        if scope == 'current':
            search_rel = current_rel
        elif scope == 'public_html':
            search_rel = 'public_html'
        else:
            search_rel = ''

        search_res = fm.search_files(base_str, search_rel, q,
                                     time_filter=time_filter, mtime_from=mtime_from, mtime_to=mtime_to,
                                     type_filter=type_filter, size_filter=size_filter,
                                     size_min=size_min, size_max=size_max)
        res_data = json.loads(search_res.content) if hasattr(search_res, 'content') else {}
        if res_data.get('status') == 1:
            formatted_results = []
            for it in res_data.get('results', []):
                name = it['name']
                is_dir = it['is_dir']
                size = it['size']
                perms = it['perms']
                mtime_ts = it['mtime_ts']
                dt = timezone.datetime.fromtimestamp(mtime_ts) if mtime_ts else timezone.now()
                ext = os.path.splitext(name)[1].lower()
                formatted_results.append({
                    'name': name,
                    'rel_path': it['rel_path'],
                    'is_dir': is_dir,
                    'is_archive': ext in ('.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.rar', '.7z'),
                    'is_image': ext in ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico'),
                    'is_code': ext in ('.php', '.phtml', '.html', '.htm', '.css', '.scss', '.js', '.ts', '.json', '.sql', '.py', '.sh', '.env', '.htaccess', '.conf', '.ini', '.xml', '.txt', '.md', '.yaml', '.yml'),
                    'size': size,
                    'size_human': _format_size(size) if not is_dir else '4 KB',
                    'file_type': _file_mime_type(name, is_dir),
                    'perms': perms,
                    'modified': _format_mtime(dt),
                    'modified_ts': mtime_ts,
                    'icon': _file_icon(name, is_dir),
                })
            return JsonResponse({'status': 1, 'results': formatted_results, 'count': len(formatted_results)})
        return JsonResponse({'status': 0, 'error': res_data.get('error', 'Search failed.')})

    # Handle POST actions
    if request.method == 'POST':
        action = request.POST.get('action')
        redirect_url = f"/filemanager/?path={current_rel}"

        if action == 'upload':
            files = request.FILES.getlist('files')
            count = 0
            for f in files:
                res = fm.upload_file(base_str, current_rel, f)
                if hasattr(res, 'status_code') and res.status_code == 200:
                    count += 1
            if count > 0:
                messages.success(request, f'Uploaded {count} file(s) successfully.')
            else:
                messages.error(request, 'No files were uploaded.')
            return redirect(redirect_url)

        elif action == 'create_file':
            filename = request.POST.get('filename', '').strip()
            if filename:
                rel = f"{current_rel}/{filename}".strip('/')
                res = fm.create_file(base_str, rel)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'File "{filename}" created.')
                else:
                    messages.error(request, res_data.get('error', f'Failed to create "{filename}".'))
            return redirect(redirect_url)

        elif action == 'create_dir':
            dirname = request.POST.get('dirname', '').strip()
            if dirname:
                rel = f"{current_rel}/{dirname}".strip('/')
                res = fm.create_folder(base_str, rel)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Directory "{dirname}" created.')
                else:
                    messages.error(request, res_data.get('error', f'Failed to create directory "{dirname}".'))
            return redirect(redirect_url)

        elif action == 'check_syntax':
            from apps.filemanager.syntax import check_syntax
            file_rel = request.POST.get('file_path', '').strip('/')
            content = request.POST.get('content', '')
            language = request.POST.get('language', '').strip()
            return JsonResponse(check_syntax(file_rel, content, language))

        elif action == 'save_file':
            file_rel = request.POST.get('file_path', '').strip('/')
            content = request.POST.get('content', '')
            res = fm.write_file(base_str, file_rel, content)
            res_data = json.loads(res.content) if hasattr(res, 'content') else {}
            if res_data.get('status') == 1:
                messages.success(request, f'File "{os.path.basename(file_rel)}" saved successfully.')
                # Roadmap item 6: .htaccess edits re-sync php_value directives
                # into .user.ini so OpenLiteSpeed LSPHP applies them.
                if file_rel == '.htaccess' or file_rel.endswith('/.htaccess'):
                    try:
                        saved_parent = (base_path / file_rel).resolve().parent
                        site = Website.objects.filter(
                            owner=user, doc_root=str(saved_parent)
                        ).first()
                        if site:
                            from services.webserver import sync_htaccess_php_user_ini
                            sync_htaccess_php_user_ini(site)
                    except Exception:
                        pass
            else:
                messages.error(request, res_data.get('error', 'Failed to save file.'))
            parent_dir = os.path.dirname(file_rel)
            return redirect(f"/filemanager/?path={parent_dir}")

        elif action == 'delete':
            items = request.POST.getlist('items')
            if not items and request.POST.get('item_path'):
                items = [request.POST.get('item_path')]
            skip_trash = request.POST.get('skip_trash') in ('1', 'true', 'on')
            if items:
                clean_items = [it.strip('/') for it in items if it.strip('/')]
                if current_rel == '.trash' or skip_trash:
                    res = fm.delete_permanent(base_str, '', clean_items)
                    res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                    if res_data.get('status') == 1:
                        messages.success(request, f'Permanently deleted {len(clean_items)} item(s).')
                    else:
                        messages.error(request, res_data.get('error', 'Failed to delete item(s).'))
                else:
                    res = fm.trash_items(base_str, '', clean_items)
                    res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                    if res_data.get('status') == 1:
                        messages.success(request, f'Moved {len(clean_items)} item(s) to Trash.')
                    else:
                        messages.error(request, res_data.get('error', 'Failed to move item(s) to Trash.'))
            return redirect(redirect_url)

        elif action == 'restore':
            items = request.POST.getlist('items')
            if not items and request.POST.get('item_path'):
                items = [request.POST.get('item_path')]
            if items:
                clean_items = [it.strip('/') for it in items if it.strip('/')]
                res = fm.restore_trash(base_str, clean_items)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    restored_count = res_data.get('restored_count', len(clean_items))
                    messages.success(request, f'Successfully restored {restored_count} item(s) to original location.')
                else:
                    messages.error(request, res_data.get('error', 'Failed to restore item(s).'))
            return redirect(redirect_url)

        elif action == 'empty_trash':
            res = fm.empty_trash(base_str)
            res_data = json.loads(res.content) if hasattr(res, 'content') else {}
            if res_data.get('status') == 1:
                messages.success(request, 'Trash has been emptied successfully.')
            else:
                messages.error(request, res_data.get('error', 'Failed to empty Trash.'))
            return redirect(redirect_url)

        elif action == 'rename':
            old_name = request.POST.get('old_name', '').strip()
            new_name = request.POST.get('new_name', '').strip()
            if old_name and new_name:
                if '/' in old_name:
                    item_dir = os.path.dirname(old_name)
                    old_base = os.path.basename(old_name)
                    res = fm.rename(base_str, item_dir, old_base, new_name)
                else:
                    res = fm.rename(base_str, current_rel, old_name, new_name)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Renamed "{os.path.basename(old_name)}" to "{new_name}".')
                else:
                    messages.error(request, res_data.get('error', 'Failed to rename item.'))
            return redirect(redirect_url)

        elif action == 'chmod':
            item_rel = request.POST.get('item_path', '').strip('/')
            mode = request.POST.get('mode', '0755').strip()
            recursive = request.POST.get('recursive') in ('1', 'true', 'on')
            res = fm.change_permissions(base_str, item_rel, mode, recursive)
            res_data = json.loads(res.content) if hasattr(res, 'content') else {}
            if res_data.get('status') == 1:
                messages.success(request, f'Permissions for "{os.path.basename(item_rel)}" changed to {mode}.')
            else:
                messages.error(request, res_data.get('error', 'Failed to change permissions.'))
            return redirect(redirect_url)

        elif action == 'fix_permissions':
            target_rel = request.POST.get('target_path', current_rel).strip('/')
            res = fm.fix_permissions(base_str, target_rel, username=username)
            res_data = json.loads(res.content) if hasattr(res, 'content') else {}
            if res_data.get('status') == 1:
                target_label = os.path.basename(target_rel) if target_rel else f"home ({username})"
                messages.success(request, f'Permissions recursively normalized for "{target_label}"! Directories set to 0755, Files set to 0644, Owner set to {username}.')
            else:
                messages.error(request, res_data.get('error', 'Failed to fix permissions.'))
            return redirect(redirect_url)

        elif action == 'compress':
            items = request.POST.getlist('items')
            if not items and request.POST.get('item_path'):
                items = [request.POST.get('item_path')]
            archive_name = request.POST.get('archive_name', 'archive').strip()
            dest_dir = request.POST.get('dest_dir', current_rel).strip('/')
            fmt = request.POST.get('format', 'zip')
            if items and archive_name:
                clean_items = [it.strip('/') for it in items if it.strip('/')]
                res = fm.compress_items(base_str, '', clean_items, archive_name, fmt, dest_dir=dest_dir)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Archive "{res_data.get("archive")}" created successfully.')
                else:
                    messages.error(request, res_data.get('error', 'Compression failed.'))
            return redirect(redirect_url)

        elif action == 'extract':
            archive_rel = request.POST.get('archive_path', '').strip('/')
            dest_rel = request.POST.get('dest_dir', current_rel).strip('/')
            if archive_rel:
                res = fm.extract_archive(base_str, archive_rel, dest_rel)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Archive "{os.path.basename(archive_rel)}" extracted successfully.')
                else:
                    messages.error(request, res_data.get('error', 'Archive extraction failed.'))
            return redirect(redirect_url)

        elif action == 'copy':
            items = request.POST.getlist('items')
            if not items and request.POST.get('item_path'):
                items = [request.POST.get('item_path')]
            dst_dir = request.POST.get('dest_dir', '').strip('/')
            if items:
                clean_items = [it.strip('/') for it in items if it.strip('/')]
                res = fm.copy_items(base_str, '', clean_items, dst_dir)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Copied {len(clean_items)} item(s) to "{dst_dir or "/"}".')
                else:
                    messages.error(request, res_data.get('error', 'Copy operation failed.'))
            return redirect(redirect_url)

        elif action == 'move':
            items = request.POST.getlist('items')
            if not items and request.POST.get('item_path'):
                items = [request.POST.get('item_path')]
            dst_dir = request.POST.get('dest_dir', '').strip('/')
            if items:
                clean_items = [it.strip('/') for it in items if it.strip('/')]
                res = fm.move_items(base_str, '', clean_items, dst_dir)
                res_data = json.loads(res.content) if hasattr(res, 'content') else {}
                if res_data.get('status') == 1:
                    messages.success(request, f'Moved {len(clean_items)} item(s) to "{dst_dir or "/"}".')
                else:
                    messages.error(request, res_data.get('error', 'Move operation failed.'))
            return redirect(redirect_url)

    # In-browser Code Editing mode
    from apps.filemanager.syntax import SUPPORTED_LANGUAGES, detect_language
    edit_rel = request.GET.get('edit', '').strip('/')
    editing_file = None
    editing_language = 'text'
    file_content = ""
    if edit_rel:
        edit_target = _safe_path(base_str, edit_rel)
        if edit_target and os.path.isfile(edit_target):
            editing_file = edit_rel
            editing_language = detect_language(edit_rel)
            try:
                if os.path.getsize(edit_target) > 5 * 1024 * 1024:
                    file_content = "// File exceeds 5 MB limit. Please edit or download locally."
                else:
                    with open(edit_target, 'r', encoding='utf-8', errors='replace') as f:
                        file_content = f.read()
            except Exception:
                file_content = "// Binary or unreadable file."

    # List items with metadata (or recursive search results)
    items = []
    search_query = request.GET.get('search', '').strip()
    search_scope = request.GET.get('scope', 'all')
    time_filter = request.GET.get('time_filter', 'all').strip()
    type_filter = request.GET.get('type_filter', 'all').strip()
    size_filter = request.GET.get('size_filter', 'all').strip()
    mtime_from = _parse_ts(request.GET.get('mtime_from'), '00:00:00')
    mtime_to = _parse_ts(request.GET.get('mtime_to'), '23:59:59')
    try:
        size_min = int(request.GET.get('size_min', 0))
    except ValueError:
        size_min = 0
    try:
        size_max = int(request.GET.get('size_max', 0))
    except ValueError:
        size_max = 0

    has_search = bool(search_query) or (time_filter and time_filter != 'all') or (type_filter and type_filter != 'all') or (size_filter and size_filter != 'all')
    try:
        if has_search:
            if search_scope == 'current':
                search_rel = current_rel
            elif search_scope == 'public_html':
                search_rel = 'public_html'
            else:
                search_rel = ''
            search_res = fm.search_files(base_str, search_rel, search_query,
                                         time_filter=time_filter, mtime_from=mtime_from, mtime_to=mtime_to,
                                         type_filter=type_filter, size_filter=size_filter,
                                         size_min=size_min, size_max=size_max)
            res_data = json.loads(search_res.content) if hasattr(search_res, 'content') else {}
            if res_data.get('status') == 1:
                for it in res_data.get('results', []):
                    name = it['name']
                    is_dir = it['is_dir']
                    size = it['size']
                    perms = it['perms']
                    mtime_ts = it['mtime_ts']
                    dt = timezone.datetime.fromtimestamp(mtime_ts) if mtime_ts else timezone.now()
                    ext = os.path.splitext(name)[1].lower()
                    items.append({
                        'name': name,
                        'is_dir': is_dir,
                        'is_archive': ext in ('.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.rar', '.7z'),
                        'is_image': ext in ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico'),
                        'is_code': ext in ('.php', '.phtml', '.html', '.htm', '.css', '.scss', '.js', '.ts', '.json', '.sql', '.py', '.sh', '.env', '.htaccess', '.conf', '.ini', '.xml', '.txt', '.md', '.yaml', '.yml'),
                        'size': size,
                        'size_human': _format_size(size) if not is_dir else '4 KB',
                        'file_type': _file_mime_type(name, is_dir),
                        'perms': perms,
                        'modified': _format_mtime(dt),
                        'modified_ts': mtime_ts,
                        'icon': _file_icon(name, is_dir),
                        'rel_path': it['rel_path'],
                    })
        elif fm.is_dir_accessible(str(target_dir)):
            trash_info = fm._load_trash_info(base_str) if current_rel == '.trash' else {}
            # Cap directory listings to keep huge folders from flooding the page
            for entry in fm.scan_dir_entries(str(target_dir), max_entries=1000):
                name = entry['name']
                is_dir = entry['is_dir']
                size = entry['size']
                perms = entry['perms']
                mtime_ts = entry['mtime_ts']
                mtime_str = _format_mtime(timezone.datetime.fromtimestamp(mtime_ts)) if mtime_ts else "-"

                ext = os.path.splitext(name)[1].lower()
                is_archive = ext in ('.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.rar', '.7z')
                is_image = ext in ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico')
                is_code = ext in ('.php', '.phtml', '.html', '.htm', '.css', '.scss', '.js', '.ts', '.json', '.sql', '.py', '.sh', '.env', '.htaccess', '.conf', '.ini', '.xml', '.txt', '.md', '.yaml', '.yml')

                orig_info = trash_info.get(name, {}) if isinstance(trash_info.get(name), dict) else {}
                orig_path = orig_info.get('original_path', name) if orig_info else (trash_info.get(name) if isinstance(trash_info.get(name), str) else '')
                deleted_at = orig_info.get('deleted_at', '')

                items.append({
                    'name': name,
                    'is_dir': is_dir,
                    'is_archive': is_archive,
                    'is_image': is_image,
                    'is_code': is_code,
                    'size': size,
                    'size_human': _format_size(size) if not is_dir else '4 KB',
                    'file_type': _file_mime_type(name, is_dir),
                    'perms': perms,
                    'modified': mtime_str,
                    'modified_ts': mtime_ts,
                    'icon': _file_icon(name, is_dir),
                    'rel_path': f"{current_rel}/{name}".strip('/'),
                    'original_path': orig_path,
                    'deleted_at': deleted_at,
                })
    except Exception as e:
        logger.warning(f"File manager scandir error: {e}")

    # Build folder directory tree for Left Pane
    folder_tree = []
    try:
        if fm.is_dir_accessible(base_str):
            for entry in fm.scan_dir_entries(base_str, max_entries=None):
                if entry['is_dir']:
                    name = entry['name']
                    rel = name
                    subdirs = []
                    for sub in fm.scan_dir_entries(os.path.join(base_str, name), max_entries=None):
                        if sub['is_dir']:
                            subdirs.append({
                                'name': sub['name'],
                                'path': f"{rel}/{sub['name']}",
                                'is_active': (current_rel == f"{rel}/{sub['name']}" or current_rel.startswith(f"{rel}/{sub['name']}/")),
                            })
                    subdirs.sort(key=lambda s: s['name'].lower())
                    folder_tree.append({
                        'name': name,
                        'path': rel,
                        'subdirs': subdirs,
                        'is_active': (current_rel == rel or current_rel.startswith(f"{rel}/")),
                    })
            folder_tree.sort(key=lambda d: (d['name'] != 'public_html', d['name'].lower()))
    except Exception as e:
        logger.warning(f"Error building folder tree: {e}")

    # Breadcrumbs
    crumbs = [{'name': f"~/{username}", 'path': ''}]
    if current_rel:
        accum = []
        for segment in current_rel.split('/'):
            if segment:
                accum.append(segment)
    parent_path = ''
    if current_rel:
        parent_parts = current_rel.split('/')[:-1]
        parent_path = '/'.join(parent_parts)

    # Gather all existing directories under user's home for tab autocompletion & validation
    try:
        all_directories = fm.list_all_dirs(base_str, max_depth=5)
    except Exception as e:
        logger.warning(f"Error building directory list: {e}")
        all_directories = ['']

    items_sorted = sorted(items, key=lambda x: (not x['is_dir'], x['name'].lower()))

    return render(request, 'user/files.html', {
        **_user_sidebar_context(request, 'files'),
        'current_path': current_rel,
        'parent_path': parent_path,
        'breadcrumbs': crumbs,
        'items': items_sorted,
        'items_json': items_sorted,
        'folder_tree': folder_tree,
        'valid_directories_json': all_directories,
        'search_query': search_query,
        'search_scope': search_scope,
        'time_filter': time_filter,
        'type_filter': type_filter,
        'size_filter': size_filter,
        'mtime_from': request.GET.get('mtime_from', ''),
        'mtime_to': request.GET.get('mtime_to', ''),
        'size_min': request.GET.get('size_min', ''),
        'size_max': request.GET.get('size_max', ''),
        'editing_file': editing_file,
        'editing_language': editing_language,
        'editor_languages': SUPPORTED_LANGUAGES,
        'file_content': file_content,
        'base_path_display': f"/home/{username}" + (f"/{current_rel}" if current_rel else ""),
    })


def user_ftp(request):
    """User FTP accounts."""
    user = request.panel_user
    if request.method == 'POST':
        from services.webserver.manager import _get_users_base_dir
        username = request.POST.get('username', '').strip()
        raw_dir = request.POST.get('directory', '/').strip()
        pkg = getattr(user, 'package', None)

        if pkg and pkg.ftp_limit >= 0 and FTPAccount.objects.filter(owner=user).count() >= pkg.ftp_limit:
            messages.error(request, f'FTP account limit reached ({pkg.ftp_limit}).')
        elif username:
            if not re.match(r'^[a-zA-Z0-9._-]{1,32}$', username):
                messages.error(request, 'Invalid FTP username.')
                return redirect('user_ftp')
            user_home = (_get_users_base_dir() / user.username).resolve()
            rel = raw_dir.lstrip('/')
            if raw_dir.startswith(f'/home/{user.username}'):
                rel = raw_dir[len(f'/home/{user.username}'):].lstrip('/')
            target_dir = (user_home / rel).resolve()
            if target_dir != user_home and user_home not in target_dir.parents:
                messages.error(request, 'FTP directory must stay within your account home directory.')
                return redirect('user_ftp')
            full_user = f"{user.username}_{username}"[:64]
            if FTPAccount.objects.filter(username=full_user).exists():
                messages.error(request, f'FTP User "{full_user}" already exists.')
            else:
                from services.database import generate_secure_password
                pwd = generate_secure_password(12)
                from services.ftp import create_ftp_user
                create_ftp_user(full_user, pwd, str(target_dir))

                FTPAccount.objects.create(owner=user, username=full_user, directory=str(target_dir))
                messages.success(request, f'FTP User "{full_user}" created successfully (Password: {pwd})')
                return redirect('user_ftp')

    ftp_accounts = FTPAccount.objects.filter(owner=user)
    return render(request, 'user/ftp.html', {
        **_user_sidebar_context(request, 'ftp'),
        'ftp_accounts': ftp_accounts,
    })


def user_ftp_delete(request, ftp_id):
    """User FTP account delete."""
    if request.method == 'POST':
        ftp = get_object_or_404(FTPAccount, id=ftp_id, owner=request.panel_user)
        username = ftp.username
        from services.ftp import delete_ftp_user
        delete_ftp_user(username)
        ftp.delete()
        messages.success(request, f'FTP user "{username}" deleted.')
    return redirect('user_ftp')


def user_ssl(request):
    """User SSL certificates manager."""
    user = request.panel_user
    websites = Website.objects.filter(owner=user)
    
    if request.method == 'POST':
        website_id = request.POST.get('website_id')
        site = get_object_or_404(Website, id=website_id, owner=user)
        from services.ssl import issue_certificate
        res = issue_certificate(site, email=user.email if user else '')
        if res.get('success'):
            messages.success(request, f'SSL certificate ({res.get("type", "TLS")}) activated successfully for {site.domain}!')
        else:
            messages.error(request, f'Failed to issue SSL: {res.get("error", "Unknown error")}')
        return redirect('user_ssl')

    return render(request, 'user/ssl.html', {
        **_user_sidebar_context(request, 'ssl'),
        'websites': websites,
    })


def _stream_backup_and_cleanup(file_path: Path, cleanup_dir: Path | None = None, chunk_size: int = 65536):
    try:
        with open(file_path, 'rb') as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                yield chunk
    finally:
        if cleanup_dir is not None:
            shutil.rmtree(cleanup_dir, ignore_errors=True)


def user_backups(request):
    """User backup & restore manager."""
    from services.backup import create_backup

    user = request.panel_user
    if request.method == 'POST':
        website_id = request.POST.get('website_id', '').strip()
        destination_id = request.POST.get('destination_id', '').strip()
        include_files = request.POST.get('include_files') == 'on'
        include_databases = request.POST.get('include_databases') == 'on'
        include_emails = request.POST.get('include_emails') == 'on'
        include_ssl_dns = request.POST.get('include_ssl_dns') == 'on'
        backup_mode = request.POST.get('backup_mode', 'full').strip()
        if backup_mode not in ('full', 'incremental'):
            backup_mode = 'full'

        website = get_object_or_404(Website, id=website_id, owner=user) if website_id else None
        destination = (
            get_object_or_404(BackupDestination, id=destination_id, owner=user)
            if destination_id else None
        )

        # Default behavior if form submitted cleanly without checkboxes (legacy POST)
        if 'scope_submitted' not in request.POST:
            include_files = True
            include_databases = True
            include_emails = True
            include_ssl_dns = True

        try:
            bk = create_backup(
                user=user,
                website=website,
                destination=destination,
                include_files=include_files,
                include_databases=include_databases,
                include_emails=include_emails,
                include_ssl_dns=include_ssl_dns,
                backup_mode=backup_mode,
            )
            messages.success(request, f'Backup "{bk.name}" created.')
        except Exception as e:
            messages.error(request, f'Failed to create backup: {e}')
        return redirect('user_backups')

    backups = list(Backup.objects.filter(owner=user).select_related('website', 'destination').order_by('-created_at'))
    for bk in backups:
        try:
            bk.manifest_data = json.loads(bk.manifest_json or '{}')
        except Exception:
            bk.manifest_data = {}

    websites = Website.objects.filter(owner=user).order_by('domain')
    destinations = BackupDestination.objects.filter(owner=user, is_active=True).order_by('name')
    return render(request, 'user/backups.html', {
        **_user_sidebar_context(request, 'backups'),
        'backups': backups,
        'websites': websites,
        'destinations': destinations,
    })


def user_backup_download(request, backup_id):
    """Download a user's backup archive."""
    from services.backup import materialize_backup_file

    b = get_object_or_404(Backup, id=backup_id, owner=request.panel_user)
    if b.file_path and Path(b.file_path).is_file():
        fp = Path(b.file_path)
        resp = StreamingHttpResponse(_stream_backup_and_cleanup(fp), content_type='application/gzip')
        resp['Content-Disposition'] = f'attachment; filename="{fp.name}"'
        resp['Content-Length'] = str(fp.stat().st_size)
        return resp

    tmp_dir = Path(tempfile.mkdtemp(prefix='w3ubk_dl_'))
    try:
        fp = materialize_backup_file(b, tmp_dir)
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        messages.error(request, f'Download failed: {e}')
        return redirect('user_backups')

    resp = StreamingHttpResponse(_stream_backup_and_cleanup(fp, cleanup_dir=tmp_dir), content_type='application/gzip')
    resp['Content-Disposition'] = f'attachment; filename="{fp.name}"'
    resp['Content-Length'] = str(fp.stat().st_size)
    return resp


def user_backup_inspect(request):
    """Inspect a user-owned backup archive or uploaded file."""
    from services.backup import inspect_backup_archive, manifest_from_backup_record, materialize_backup_file

    backup_id = request.GET.get('backup_id') or request.POST.get('backup_id')
    if backup_id:
        b = get_object_or_404(Backup, id=backup_id, owner=request.panel_user)
        if b.engine == 'restic':
            return JsonResponse({'success': True, 'manifest': manifest_from_backup_record(b)})
        try:
            with tempfile.TemporaryDirectory() as tmp_dir:
                fp = materialize_backup_file(b, Path(tmp_dir))
                manifest = inspect_backup_archive(fp)
            return JsonResponse({'success': True, 'manifest': manifest})
        except Exception as e:
            return JsonResponse({'success': False, 'error': str(e)}, status=400)

    if request.method == 'POST' and request.FILES.get('archive'):
        upload = request.FILES['archive']
        with tempfile.TemporaryDirectory() as tmp_dir:
            suffix = '.tar.zst' if upload.name.endswith(('.zst', '.zstd')) else '.tar.gz'
            tmp_file = Path(tmp_dir) / f'inspect{suffix}'
            with open(tmp_file, 'wb') as fh:
                for chunk in upload.chunks():
                    fh.write(chunk)
            try:
                manifest = inspect_backup_archive(tmp_file)
                return JsonResponse({'success': True, 'manifest': manifest})
            except Exception as e:
                return JsonResponse({'success': False, 'error': str(e)}, status=400)

    return JsonResponse({'success': False, 'error': 'Provide backup_id or archive file.'}, status=400)


def user_backup_restore(request, backup_id):
    """Restore a user's saved backup with granular component toggles."""
    from services.backup import restore_backup_record

    if request.method != 'POST':
        return redirect('user_backups')

    b = get_object_or_404(Backup, id=backup_id, owner=request.panel_user)
    restore_files = request.POST.get('restore_files') == 'on'
    restore_databases = request.POST.get('restore_databases') == 'on'
    restore_emails = request.POST.get('restore_emails') == 'on'
    restore_ssl_dns = request.POST.get('restore_ssl_dns') == 'on'

    try:
        summary = restore_backup_record(
            b,
            target_owner=request.panel_user,
            restore_files=restore_files,
            restore_databases=restore_databases,
            restore_emails=restore_emails,
            restore_ssl_dns=restore_ssl_dns,
        )
        messages.success(
            request,
            f"Restored {b.name}: {summary['websites_restored']} website(s), "
            f"{summary['databases_restored']} DB(s), {summary['mailboxes_restored']} mailbox(es)."
        )
    except Exception as e:
        messages.error(request, f'Restore failed: {e}')
    return redirect('user_backups')


def user_backup_upload_restore(request):
    """Upload a backup archive and restore into the current tenant account."""
    from services.backup import restore_backup

    if request.method != 'POST':
        return redirect('user_backups')

    upload = request.FILES.get('archive')
    if not upload:
        messages.error(request, 'Please select a backup archive file.')
        return redirect('user_backups')

    restore_files = request.POST.get('restore_files') == 'on'
    restore_databases = request.POST.get('restore_databases') == 'on'
    restore_emails = request.POST.get('restore_emails') == 'on'
    restore_ssl_dns = request.POST.get('restore_ssl_dns') == 'on'

    with tempfile.TemporaryDirectory() as tmp_dir:
        suffix = '.tar.zst' if upload.name.endswith(('.zst', '.zstd')) else '.tar.gz'
        tmp_file = Path(tmp_dir) / f'upload{suffix}'
        with open(tmp_file, 'wb') as fh:
            for chunk in upload.chunks():
                fh.write(chunk)
        try:
            summary = restore_backup(
                tmp_file,
                target_owner=request.panel_user,
                restore_files=restore_files,
                restore_databases=restore_databases,
                restore_emails=restore_emails,
                restore_ssl_dns=restore_ssl_dns,
            )
            messages.success(
                request,
                f"Restored {upload.name}: {summary['websites_restored']} website(s), "
                f"{summary['databases_restored']} DB(s), {summary['mailboxes_restored']} mailbox(es)."
            )
        except Exception as e:
            messages.error(request, f'Restore failed: {e}')
    return redirect('user_backups')


def user_backup_delete(request, backup_id):
    """User backup delete."""
    from services.backup import delete_backup

    if request.method == 'POST':
        b = get_object_or_404(Backup, id=backup_id, owner=request.panel_user)
        name = b.name
        delete_backup(b)
        messages.success(request, f'Backup "{name}" deleted.')
    return redirect('user_backups')


def user_backup_destinations(request):
    """Manage tenant remote backup destinations (tenants are restricted to SFTP or S3)."""
    from services.backup import (
        test_s3_destination,
        test_sftp_destination,
        validate_s3_destination,
    )

    user = request.panel_user
    if request.method == 'POST':
        action = request.POST.get('action', 'create').strip()
        if action == 'delete':
            dest = get_object_or_404(BackupDestination, id=request.POST.get('destination_id'), owner=user)
            dest.delete()
            messages.success(request, f'Destination deleted: {dest.name}')
            return redirect('user_backup_destinations')

        if action == 'test':
            dest = get_object_or_404(BackupDestination, id=request.POST.get('destination_id'), owner=user)
            if dest.dest_type in ('s3', 's3_compatible'):
                res = test_s3_destination(dest)
            else:
                res = test_sftp_destination(dest)
            (messages.success if res['success'] else messages.error)(request, res['message'])
            return redirect('user_backup_destinations')

        name = request.POST.get('name', '').strip()
        if not name:
            messages.error(request, 'Destination name is required.')
            return redirect('user_backup_destinations')

        dest_type = request.POST.get('dest_type', 'sftp').strip()
        restic_password = request.POST.get('restic_password', '').strip()
        if dest_type not in ('sftp', 's3', 's3_compatible'):
            messages.error(request, 'Only SFTP or S3 remote destinations are permitted for client accounts.')
            return redirect('user_backup_destinations')

        if dest_type in ('s3', 's3_compatible'):
            dest = BackupDestination(
                owner=user,
                name=name,
                dest_type=dest_type,
                s3_bucket=request.POST.get('s3_bucket', '').strip(),
                s3_region=request.POST.get('s3_region', 'us-east-1').strip() or 'us-east-1',
                s3_endpoint=request.POST.get('s3_endpoint', '').strip(),
                s3_access_key=request.POST.get('s3_access_key', '').strip(),
                s3_secret_key=request.POST.get('s3_secret_key', ''),
                s3_prefix=request.POST.get('s3_prefix', '').strip(),
                restic_password=restic_password,
            )
            ok, err = validate_s3_destination(dest)
            if not ok:
                messages.error(request, err)
                return redirect('user_backup_destinations')
            dest.save()
            messages.success(request, f'S3 destination added: {name}')
            return redirect('user_backup_destinations')

        try:
            port = int(request.POST.get('sftp_port') or 22)
        except ValueError:
            port = 22

        BackupDestination.objects.create(
            owner=user,
            name=name,
            dest_type='sftp',
            sftp_host=request.POST.get('sftp_host', '').strip(),
            sftp_port=port,
            sftp_user=request.POST.get('sftp_user', '').strip(),
            sftp_password=request.POST.get('sftp_password', ''),
            sftp_private_key=request.POST.get('sftp_private_key', '').strip(),
            sftp_path=request.POST.get('sftp_path', '/backups').strip() or '/backups',
            restic_password=restic_password,
        )
        messages.success(request, f'SFTP destination added: {name}')
        return redirect('user_backup_destinations')

    destinations = BackupDestination.objects.filter(owner=user).order_by('name', '-created_at')
    return render(request, 'user/backup_destinations.html', {
        **_user_sidebar_context(request, 'backups'),
        'destinations': destinations,
    })


def user_backup_schedules(request):
    """Manage scheduled automated backups for a tenant account."""
    from services.backup import run_due_backup_schedules, sync_backup_cron

    user = request.panel_user
    if request.method == 'POST':
        action = request.POST.get('action', 'create').strip()
        if action == 'delete':
            sched = get_object_or_404(BackupSchedule, id=request.POST.get('schedule_id'), owner=user)
            sched.delete()
            sync_backup_cron()
            messages.success(request, f'Schedule deleted: {sched.name}')
            return redirect('user_backup_schedules')

        if action == 'toggle':
            sched = get_object_or_404(BackupSchedule, id=request.POST.get('schedule_id'), owner=user)
            sched.is_active = not sched.is_active
            sched.save(update_fields=['is_active'])
            sync_backup_cron()
            messages.success(request, f'Schedule updated: {sched.name}')
            return redirect('user_backup_schedules')

        if action == 'run_now':
            sched = get_object_or_404(BackupSchedule, id=request.POST.get('schedule_id'), owner=user)
            res = run_due_backup_schedules(force=True, schedule_id=sched.id)
            if res['failed'] == 0:
                messages.success(request, f'Schedule "{sched.name}" completed.')
            else:
                messages.error(request, f'Schedule "{sched.name}" failed.')
            return redirect('user_backup_schedules')

        name = request.POST.get('name', '').strip()
        frequency = request.POST.get('frequency', 'daily').strip()
        if frequency not in ('daily', 'weekly'):
            frequency = 'daily'
        backup_mode = request.POST.get('backup_mode', 'full').strip()
        if backup_mode not in ('full', 'incremental'):
            backup_mode = 'full'
        try:
            retention_days = max(1, min(365, int(request.POST.get('retention_days') or 7)))
        except ValueError:
            retention_days = 7

        website_id = request.POST.get('website_id', '').strip()
        destination_id = request.POST.get('destination_id', '').strip()
        website = get_object_or_404(Website, id=website_id, owner=user) if website_id else None
        destination = (
            get_object_or_404(BackupDestination, id=destination_id, owner=user)
            if destination_id else None
        )

        if not name:
            messages.error(request, 'Schedule name is required.')
            return redirect('user_backup_schedules')

        BackupSchedule.objects.create(
            owner=user,
            website=website,
            destination=destination,
            name=name,
            frequency=frequency,
            backup_mode=backup_mode,
            retention_days=retention_days,
            include_files=request.POST.get('include_files') == 'on',
            include_databases=request.POST.get('include_databases') == 'on',
            include_emails=request.POST.get('include_emails') == 'on',
            include_ssl_dns=request.POST.get('include_ssl_dns') == 'on',
            is_active=True,
        )
        sync_backup_cron()
        messages.success(request, f'Backup schedule created: {name}')
        return redirect('user_backup_schedules')

    schedules = BackupSchedule.objects.filter(owner=user).select_related('website', 'destination').order_by('-created_at')
    websites = Website.objects.filter(owner=user).order_by('domain')
    destinations = BackupDestination.objects.filter(owner=user, is_active=True).order_by('name')
    return render(request, 'user/backup_schedules.html', {
        **_user_sidebar_context(request, 'backups'),
        'schedules': schedules,
        'websites': websites,
        'destinations': destinations,
    })


def user_php(request):
    """Client MultiPHP INI & Version Editor."""
    user = request.panel_user
    websites = Website.objects.filter(owner=user)
    selected_domain_id = request.GET.get('domain_id')
    selected_domain = None
    if selected_domain_id:
        selected_domain = websites.filter(id=selected_domain_id).first()
    elif websites.exists():
        selected_domain = websites.first()

    php_ini_values = {
        'memory_limit': '256M',
        'upload_max_filesize': '64M',
        'post_max_size': '64M',
        'max_execution_time': '120',
        'display_errors': 'Off',
    }

    if selected_domain and selected_domain.doc_root:
        user_ini = Path(selected_domain.doc_root) / '.user.ini'
        if user_ini.exists():
            try:
                for line in user_ini.read_text().splitlines():
                    if '=' in line and not line.strip().startswith(';'):
                        parts = line.split('=', 1)
                        k = parts[0].strip()
                        if k in php_ini_values:
                            php_ini_values[k] = parts[1].strip()
            except Exception:
                pass

    if request.method == 'POST' and selected_domain:
        mem = request.POST.get('memory_limit', '256M').strip()
        upload = request.POST.get('upload_max_filesize', '64M').strip()
        post = request.POST.get('post_max_size', '64M').strip()
        exec_time = request.POST.get('max_execution_time', '120').strip()
        errors = request.POST.get('display_errors', 'Off').strip()
        php_ver = request.POST.get('php_version', selected_domain.php_version).strip()

        if not re.match(r'^\d+[KMG]?$', mem, re.IGNORECASE):
            mem = '256M'
        if not re.match(r'^\d+[KMG]?$', upload, re.IGNORECASE):
            upload = '64M'
        if not re.match(r'^\d+[KMG]?$', post, re.IGNORECASE):
            post = '64M'
        if not exec_time.isdigit():
            exec_time = '120'
        if errors not in ('On', 'Off', '0', '1'):
            errors = 'Off'
        if php_ver not in _SUPPORTED_PHP_VERSIONS:
            php_ver = selected_domain.php_version

        # Update PHP version on website
        if php_ver and php_ver != selected_domain.php_version:
            selected_domain.php_version = php_ver
            selected_domain.save(update_fields=['php_version'])
            from services.webserver import create_vhost
            create_vhost(selected_domain)

        # Write .user.ini and reload active PHP runtime
        if selected_domain.doc_root:
            try:
                doc_root = Path(selected_domain.doc_root)
                doc_root.mkdir(parents=True, exist_ok=True)
                ini_content = f"""; W3Panel MultiPHP INI Overrides for {selected_domain.domain}
memory_limit = {mem}
upload_max_filesize = {upload}
post_max_size = {post}
max_execution_time = {exec_time}
display_errors = {errors}
"""
                (doc_root / '.user.ini').write_text(ini_content)
            except Exception:
                pass
        from services.webserver import reload_php_fpm
        reload_php_fpm(selected_domain.php_version)

        messages.success(request, f'PHP configuration for {selected_domain.domain} updated successfully.')
        return redirect(f'/user/php/?domain_id={selected_domain.id}')

    return render(request, 'user/php.html', {
        **_user_sidebar_context(request, 'php'),
        'websites': websites,
        'selected_domain': selected_domain,
        'php_ini': php_ini_values,
    })


def user_cron(request):
    """Client Cron Jobs manager with presets and 5-field crontab syntax."""
    user = request.panel_user
    if request.method == 'POST':
        schedule = request.POST.get('schedule', '').strip()
        minute = request.POST.get('minute', '').strip()
        hour = request.POST.get('hour', '').strip()
        day = request.POST.get('day', '').strip()
        month = request.POST.get('month', '').strip()
        weekday = request.POST.get('weekday', '').strip()

        if minute and hour and day and month and weekday:
            schedule = f"{minute} {hour} {day} {month} {weekday}"
        elif not schedule:
            schedule = '0 0 * * *'

        command = request.POST.get('command', '').strip()
        description = request.POST.get('description', '').strip()

        from services.cron.manager import is_valid_cron_schedule, is_valid_cron_command, sync_cron_jobs
        if not is_valid_cron_schedule(schedule):
            messages.error(request, 'Invalid cron schedule format.')
        elif not is_valid_cron_command(command):
            messages.error(request, 'Invalid cron command.')
        else:
            CronJob.objects.create(owner=user, schedule=schedule, command=command, description=description)
            sync_cron_jobs(user.username if user else 'user', CronJob.objects.filter(owner=user))
            messages.success(request, 'Cron job created and system crontab updated successfully.')
            return redirect('user_cron')

    cron_jobs = CronJob.objects.filter(owner=user)
    return render(request, 'user/cron.html', {
        **_user_sidebar_context(request, 'cron'),
        'cron_jobs': cron_jobs,
    })


def user_cron_toggle(request, cron_id):
    """Toggle cron job active state (pause/resume)."""
    if request.method == 'POST':
        cj = get_object_or_404(CronJob, id=cron_id, owner=request.panel_user)
        cj.is_active = not cj.is_active
        cj.save(update_fields=['is_active'])
        from services.cron import sync_cron_jobs
        user = request.panel_user
        sync_cron_jobs(user.username if user else 'user', CronJob.objects.filter(owner=user))
        status = 'activated' if cj.is_active else 'paused'
        messages.success(request, f'Cron job {status}.')
    return redirect('user_cron')


def user_cron_delete(request, cron_id):
    """User cron job delete."""
    if request.method == 'POST':
        cj = get_object_or_404(CronJob, id=cron_id, owner=request.panel_user)
        cj.delete()
        from services.cron import sync_cron_jobs
        user = request.panel_user
        sync_cron_jobs(user.username if user else 'user', CronJob.objects.filter(owner=user))
        messages.success(request, 'Cron job deleted.')
    return redirect('user_cron')


def user_dns(request):
    """Client DNS Zone Editor for domain records."""
    user = request.panel_user
    websites = Website.objects.filter(owner=user)
    selected_domain_id = request.GET.get('domain_id')
    selected_domain = None
    if selected_domain_id:
        selected_domain = websites.filter(id=selected_domain_id).first()
    elif websites.exists():
        selected_domain = websites.first()

    records = selected_domain.dns_records.all() if selected_domain else []

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'add_record' and selected_domain:
            rec_type = request.POST.get('record_type', 'A').strip().upper()
            name = request.POST.get('name', '@').strip()
            value = request.POST.get('value', '').strip()
            ttl_raw = request.POST.get('ttl', '3600').strip()
            ttl = int(ttl_raw) if ttl_raw.isdigit() else 3600
            priority = request.POST.get('priority')
            priority = int(priority) if priority and priority.isdigit() else None
            valid_types = {'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV'}

            if rec_type in valid_types and name and value and '\n' not in name and '\r' not in name and '\n' not in value and '\r' not in value:
                DNSRecord.objects.create(
                    domain=selected_domain,
                    record_type=rec_type,
                    name=name,
                    value=value,
                    ttl=ttl,
                    priority=priority
                )
                from services.dns import export_zone_file
                export_zone_file(selected_domain.domain, selected_domain.dns_records.all())
                messages.success(request, f'DNS {rec_type} record for "{name}" added successfully.')
                return redirect(f'/user/dns/?domain_id={selected_domain.id}')

    return render(request, 'user/dns.html', {
        **_user_sidebar_context(request, 'dns'),
        'websites': websites,
        'selected_domain': selected_domain,
        'records': records,
    })


def user_dns_delete(request, record_id):
    """Delete a DNS record."""
    if request.method == 'POST':
        rec = get_object_or_404(DNSRecord, id=record_id, domain__owner=request.panel_user)
        dom_id = rec.domain.id
        rec.delete()
        from services.dns import export_zone_file
        export_zone_file(rec.domain.domain, rec.domain.dns_records.all())
        messages.success(request, 'DNS record deleted successfully.')
        return redirect(f'/user/dns/?domain_id={dom_id}')
    return redirect('user_dns')


def user_profile(request):
    """User profile and account settings."""
    import pyotp
    from packages.core.auth import verify_2fa

    user = request.panel_user
    if request.method == 'POST':
        action = request.POST.get('action', 'update_profile')
        if action == 'init_2fa':
            user.otp_secret = pyotp.random_base32()
            user.is_2fa_enabled = False
            user.save(update_fields=['otp_secret', 'is_2fa_enabled'])
            return redirect('user_profile')
        elif action == 'confirm_2fa':
            code = request.POST.get('otp_code', '').strip()
            if verify_2fa(user, code):
                user.is_2fa_enabled = True
                user.save(update_fields=['is_2fa_enabled'])
                messages.success(request, 'Two-factor authentication enabled.')
            else:
                messages.error(request, 'Invalid verification code.')
            return redirect('user_profile')
        elif action == 'disable_2fa':
            current_password = request.POST.get('current_password', '')
            if not user.check_password(current_password):
                messages.error(request, 'Current password is required to disable two-factor authentication.')
                return redirect('user_profile')
            user.is_2fa_enabled = False
            user.otp_secret = ''
            user.save(update_fields=['is_2fa_enabled', 'otp_secret'])
            messages.success(request, 'Two-factor authentication disabled.')
            return redirect('user_profile')

        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '').strip()

        if email:
            user.email = email
        if password:
            current_password = request.POST.get('current_password', '')
            if not user.check_password(current_password):
                messages.error(request, 'Current password is incorrect.')
                return redirect('user_profile')
            user.set_password(password)
            from services.webserver import sync_system_user_password
            sync_system_user_password(user.username, password)
        user.save()
        messages.success(request, 'Profile updated successfully.')
        return redirect('user_profile')

    otp_uri = ''
    if user.otp_secret and not user.is_2fa_enabled:
        otp_uri = pyotp.TOTP(user.otp_secret).provisioning_uri(name=user.username, issuer_name='W3Panel')

    return render(request, 'user/profile.html', {
        **_user_sidebar_context(request, 'profile'),
        'user_obj': user,
        'otp_uri': otp_uri,
    })


def user_sso(request):
    """Single Sign-On endpoint for 1-click admin impersonation."""
    token_str = request.GET.get('token', '').strip()
    if not token_str:
        messages.error(request, 'Missing authentication token.')
        return redirect('user_login')

    from packages.core.models import LoginToken, AuditLog
    from packages.core.auth import create_session
    from packages.core.utils import get_client_ip

    token_obj = LoginToken.objects.filter(token=token_str).select_related('user', 'created_by').first()
    if not token_obj or not token_obj.is_valid():
        messages.error(request, 'This single sign-on link is invalid or has expired.')
        return redirect('user_login')

    # Consume one-time token immediately
    token_obj.is_used = True
    token_obj.save(update_fields=['is_used'])

    # Establish fresh client session for target user
    user = token_obj.user
    request.session.flush()
    create_session(request, user)

    admin_name = token_obj.created_by.username if token_obj.created_by else 'Administrator'
    request.session['impersonated_by'] = admin_name

    # Audit log entry for tracking
    ip_addr = get_client_ip(request) if hasattr(request, 'META') else ''
    try:
        AuditLog.objects.create(
            user=user,
            action='sso_impersonation',
            target=f'Auto-login by {admin_name}',
            ip_address=ip_addr or None,
        )
    except Exception:
        pass

    return redirect('user_dashboard')


_PRIVILEGED_GROUPS = frozenset({
    'root', 'sudo', 'wheel', 'admin', 'adm', 'docker', 'lxd', 'shadow', 'disk',
})
_TENANT_USERNAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$')


def _get_user_terminal_home(user, pw_entry=None):
    username = getattr(user, 'username', '') or ''
    if not _TENANT_USERNAME_RE.fullmatch(username):
        return '/'
    if pw_entry is not None and isinstance(getattr(pw_entry, 'pw_dir', None), str) and pw_entry.pw_dir:
        return pw_entry.pw_dir
    env_users_dir = os.environ.get('W3PANEL_USERS_DIR')
    if env_users_dir:
        return str(Path(env_users_dir) / username)
    return str(Path('/home') / username)


def _validate_tenant_terminal_user(user):
    """Fail-closed validation ensuring tenant terminal never runs as root/w3panel/privileged user."""
    import grp
    import pwd
    from services.webserver.manager import _has_sudo, _RESERVED_HOSTING_USERNAMES

    if not user:
        return False, None, 'Unauthorized', 401
    if getattr(user, 'role', None) != 'user':
        return False, None, 'Client terminal is restricted to tenant accounts.', 403
    if not getattr(user, 'shell_enabled', False):
        return False, None, 'Terminal/SSH access is not enabled for your account.', 403

    username = getattr(user, 'username', '') or ''
    if not _TENANT_USERNAME_RE.fullmatch(username) or username.lower() in _RESERVED_HOSTING_USERNAMES:
        return False, None, 'Terminal sandbox denied: account username is not permitted.', 403

    try:
        pw_entry = pwd.getpwnam(username)
    except KeyError:
        return False, None, 'Terminal sandbox unavailable: tenant POSIX account or sandbox runner is missing.', 403

    pw_uid = getattr(pw_entry, 'pw_uid', None)
    pw_gid = getattr(pw_entry, 'pw_gid', None)
    if not isinstance(pw_uid, int) or pw_uid < 1000:
        return False, None, 'Terminal sandbox denied: privileged or system UID is not permitted.', 403
    if not isinstance(pw_gid, int) or pw_gid == 0:
        return False, None, 'Terminal sandbox denied: privileged primary group is not permitted.', 403

    try:
        primary_group = grp.getgrgid(pw_gid).gr_name
        if primary_group in _PRIVILEGED_GROUPS:
            return False, None, 'Terminal sandbox denied: privileged group membership detected.', 403
    except KeyError:
        pass

    for gr in grp.getgrall():
        if gr.gr_name in _PRIVILEGED_GROUPS and username in gr.gr_mem:
            return False, None, 'Terminal sandbox denied: privileged group membership detected.', 403

    # The sandbox must run strictly as the tenant POSIX user via sudo.
    # Never fall back to executing as the panel process user (root-equivalent).
    if not _has_sudo():
        return False, None, 'Terminal sandbox unavailable: tenant POSIX account or sandbox runner is missing.', 403

    return True, pw_entry, '', 200


def user_terminal(request):
    """Web Terminal interface for tenant user."""
    user = request.panel_user
    user_home = _get_user_terminal_home(user)
    request.session['user_terminal_cwd'] = user_home
    return render(request, 'user/terminal.html', {
        **_user_sidebar_context(request, 'terminal'),
        'shell_enabled': getattr(user, 'shell_enabled', False),
    })


def user_terminal_exec(request):
    """Execute command in tenant sandbox for Web Terminal."""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    user = request.panel_user
    ok, pw_entry, err_msg, err_status = _validate_tenant_terminal_user(user)
    if not ok:
        return JsonResponse({'error': err_msg}, status=err_status)

    cmd = request.POST.get('command', '').strip()
    if not cmd:
        return JsonResponse({'stdout': '', 'stderr': '', 'returncode': 0})

    # Basic safety filter (real isolation is enforced by OS user permissions)
    blocked = ['rm -rf /', 'mkfs', ':(){ :|:& };:', 'dd if=']
    if any(b in cmd for b in blocked):
        return JsonResponse({'stderr': 'Command rejected by security filter.', 'returncode': 1})

    user_home = _get_user_terminal_home(user, pw_entry=pw_entry)

    try:
        from packages.core.utils import run_terminal_command
        result = run_terminal_command(
            request,
            cmd,
            default_cwd=user_home,
            session_key='user_terminal_cwd',
            sudo_user=user.username,
            use_sudo=True,
            timeout=15,
            home_dir=user_home,
        )
        return JsonResponse(result)
    except subprocess.TimeoutExpired:
        return JsonResponse({'stderr': 'Command execution timed out after 15 seconds.', 'returncode': 124})
    except Exception as e:
        return JsonResponse({'stderr': str(e), 'returncode': 1})


def user_terminal_complete(request):
    """Tab autocomplete inside the tenant terminal sandbox."""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    user = request.panel_user
    ok, pw_entry, err_msg, err_status = _validate_tenant_terminal_user(user)
    if not ok:
        return JsonResponse({'error': err_msg}, status=err_status)

    line = request.POST.get('line', '')
    try:
        cursor = int(request.POST.get('cursor', len(line)))
    except (TypeError, ValueError):
        cursor = len(line)

    user_home = _get_user_terminal_home(user, pw_entry=pw_entry)
    try:
        from packages.core.utils import complete_terminal_command
        result = complete_terminal_command(
            request,
            line=line,
            cursor=cursor,
            default_cwd=user_home,
            session_key='user_terminal_cwd',
            sudo_user=user.username,
            use_sudo=True,
            timeout=5,
            home_dir=user_home,
        )
        return JsonResponse(result)
    except Exception:
        return JsonResponse({'line': line, 'cursor': cursor, 'matches': [], 'truncated': False})


# ===========================================================================
# User Email Stack Views
# ===========================================================================

def user_emails(request):
    """User email accounts, forwarders, autoresponders, catch-all & deliverability management."""
    user = request.panel_user
    if not user:
        return redirect('user_login')

    from services.mail import (
        create_mailbox, create_mail_alias, get_mailbox_disk_usage,
        set_domain_catchall, sync_mailbox_sieve,
        get_domain_deliverability, is_snappymail_installed,
    )

    websites = Website.objects.filter(owner=user, is_active=True).order_by('domain')
    user_domains = set(websites.values_list('domain', flat=True))

    pkg = user.package if user.package else None
    email_limit = pkg.email_limit if pkg else 10

    if request.method == 'POST':
        action = request.POST.get('action', 'create_mailbox')

        if action == 'create_mailbox':
            current_count = Mailbox.objects.filter(owner=user).count()
            if email_limit != -1 and current_count >= email_limit:
                messages.error(request, f'Email account limit reached ({current_count}/{email_limit}).')
                return redirect('user_emails')

            username = request.POST.get('username', '').strip().lower()
            domain = request.POST.get('domain', '').strip().lower()
            password = request.POST.get('password', '').strip()
            quota_raw = request.POST.get('quota', '1024').strip()

            if not username or not domain:
                messages.error(request, 'Mailbox username and domain are required.')
                return redirect('user_emails')

            if not password:
                messages.error(request, 'Password is required to create a mailbox.')
                return redirect('user_emails')

            if not re.match(r'^[a-z0-9._+-]+$', username):
                messages.error(request, 'Invalid characters in mailbox username.')
                return redirect('user_emails')

            if domain not in user_domains:
                messages.error(request, 'Selected domain does not belong to your account.')
                return redirect('user_emails')

            try:
                quota = max(1, int(quota_raw))
            except ValueError:
                quota = 1024

            full_email = f"{username}@{domain}"
            if Mailbox.objects.filter(email=full_email).exists():
                messages.error(request, f'Mailbox {full_email} already exists.')
                return redirect('user_emails')

            res = create_mailbox(full_email, password=password, quota_mb=quota)
            if res.get('success'):
                Mailbox.objects.create(
                    owner=user,
                    email=full_email,
                    domain=domain,
                    quota_mb=quota,
                    used_mb=0.0,
                    is_active=True
                )
                messages.success(request, f'Mailbox {full_email} created successfully!')
            else:
                messages.error(request, res.get('error', 'Failed to configure mailbox on mail server.'))
            return redirect('user_emails')

        elif action == 'create_forwarder':
            source_user = request.POST.get('source_user', '').strip().lower()
            source_domain = request.POST.get('source_domain', '').strip().lower()
            destination = request.POST.get('destination', '').strip().lower()

            if not source_user or not source_domain or not destination:
                messages.error(request, 'Source username, domain, and destination are required.')
                return redirect('user_emails')

            if source_domain not in user_domains:
                messages.error(request, 'Selected domain does not belong to your account.')
                return redirect('user_emails')

            source_email = f"{source_user}@{source_domain}"
            if EmailForwarder.objects.filter(source=source_email).exists():
                messages.error(request, f'A forwarder for {source_email} already exists.')
                return redirect('user_emails')

            dest_list = [d.strip() for d in destination.split(',') if d.strip()]
            res = create_mail_alias(source_email, dest_list)
            if res.get('success'):
                EmailForwarder.objects.create(
                    owner=user,
                    source=source_email,
                    destination=destination,
                    domain=source_domain,
                    is_active=True
                )
                messages.success(request, f'Forwarder for {source_email} created!')
            else:
                messages.error(request, res.get('error', 'Failed to configure forwarder.'))
            return redirect('user_emails')

        elif action == 'create_autoresponder':
            username = request.POST.get('ar_user', '').strip().lower()
            domain = request.POST.get('ar_domain', '').strip().lower()
            subject = request.POST.get('ar_subject', '').strip()
            body = request.POST.get('ar_body', '').strip()
            interval_raw = request.POST.get('ar_interval', '24').strip()

            if not username or not domain or not subject or not body:
                messages.error(request, 'Address, subject, and message body are required.')
                return redirect('user_emails')

            if domain not in user_domains:
                messages.error(request, 'Selected domain does not belong to your account.')
                return redirect('user_emails')

            full_email = f"{username}@{domain}"
            try:
                interval_hours = max(1, int(interval_raw))
            except ValueError:
                interval_hours = 24

            res = sync_mailbox_sieve(full_email, subject, body, interval_hours=interval_hours, is_active=True)
            if res.get('success'):
                EmailAutoresponder.objects.update_or_create(
                    email=full_email,
                    defaults={
                        'owner': user,
                        'domain': domain,
                        'subject': subject[:255],
                        'body': body,
                        'interval_hours': interval_hours,
                        'is_active': True,
                    },
                )
                messages.success(request, f'Autoresponder saved for {full_email}.')
            else:
                messages.error(request, res.get('error', 'Failed to configure autoresponder.'))
            return redirect('user_emails')

        elif action == 'set_catchall':
            domain = request.POST.get('catchall_domain', '').strip().lower()
            ca_action = request.POST.get('catchall_action', 'fail').strip()
            destination = request.POST.get('catchall_destination', '').strip().lower()

            if domain not in user_domains:
                messages.error(request, 'Selected domain does not belong to your account.')
                return redirect('user_emails')

            res = set_domain_catchall(domain, ca_action, destination)
            if res.get('success'):
                EmailCatchAll.objects.update_or_create(
                    domain=domain,
                    defaults={
                        'owner': user,
                        'action': ca_action,
                        'destination': destination if ca_action == 'forward' else '',
                        'is_active': ca_action != 'fail',
                    },
                )
                messages.success(request, f'Default address rule updated for {domain}.')
            else:
                messages.error(request, res.get('error', 'Failed to update default address rule.'))
            return redirect('user_emails')

    mailboxes = Mailbox.objects.filter(owner=user).order_by('-created_at')
    from packages.core.utils import cached_status, paginate_qs
    page_obj, querystring = paginate_qs(request, mailboxes)
    mailboxes = page_obj.object_list
    for m in mailboxes:
        real_mb = cached_status(f'mbox_du:{m.email}', lambda e=m.email: get_mailbox_disk_usage(e))
        if real_mb > 0:
            m.used_mb = real_mb

    forwarders = EmailForwarder.objects.filter(owner=user).order_by('-created_at')
    autoresponders = EmailAutoresponder.objects.filter(owner=user).order_by('-created_at')
    catchalls = EmailCatchAll.objects.filter(owner=user).order_by('domain')
    deliverability_list = [get_domain_deliverability(w) for w in websites]

    import socket
    server_hostname = SystemSetting.get('server_hostname', '').strip()
    if not server_hostname:
        try:
            server_hostname = socket.gethostname()
        except Exception:
            server_hostname = 'localhost'

    return render(request, 'user/emails.html', {
        **_user_sidebar_context(request, 'emails'),
        'mailboxes': mailboxes,
        'page_obj': page_obj,
        'querystring': querystring,
        'forwarders': forwarders,
        'autoresponders': autoresponders,
        'catchalls': catchalls,
        'deliverability_list': deliverability_list,
        'websites': websites,
        'snappymail_installed': is_snappymail_installed(),
        'limits': {
            'email': email_limit,
            'email_display': 'Unlimited' if email_limit == -1 else email_limit,
            'email_count': page_obj.paginator.count,
        },
        'mail_host': server_hostname,
    })


def user_email_delete(request, mailbox_id):
    """Delete a user mailbox."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import delete_mailbox
    mailbox = get_object_or_404(Mailbox, id=mailbox_id, owner=user)
    email = mailbox.email

    delete_mailbox(email)
    EmailAutoresponder.objects.filter(owner=user, email=email).delete()
    mailbox.delete()
    messages.success(request, f'Mailbox {email} deleted successfully.')
    return redirect('user_emails')


def user_email_change_password(request, mailbox_id):
    """Update user mailbox password or quota."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import set_mailbox_password, update_mailbox_quota
    mailbox = get_object_or_404(Mailbox, id=mailbox_id, owner=user)

    password = request.POST.get('password', '').strip()
    quota_raw = request.POST.get('quota', '').strip()

    if quota_raw:
        try:
            quota = int(quota_raw)
            if quota > 0:
                mailbox.quota_mb = quota
                mailbox.save(update_fields=['quota_mb'])
                update_mailbox_quota(mailbox.email, quota)
                messages.success(request, f'Quota updated for {mailbox.email}.')
        except ValueError:
            pass

    if password:
        set_mailbox_password(mailbox.email, password, quota_mb=mailbox.quota_mb)
        messages.success(request, f'Password updated for {mailbox.email}.')

    return redirect('user_emails')


def user_email_forwarder_delete(request, forwarder_id):
    """Delete user email forwarder."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import delete_mail_alias
    fwd = get_object_or_404(EmailForwarder, id=forwarder_id, owner=user)
    source = fwd.source

    delete_mail_alias(source)
    fwd.delete()
    messages.success(request, f'Forwarder for {source} removed.')
    return redirect('user_emails')


def user_email_autoresponder_delete(request, ar_id):
    """Delete user email autoresponder and Sieve rule."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import remove_mailbox_sieve
    ar = get_object_or_404(EmailAutoresponder, id=ar_id, owner=user)
    remove_mailbox_sieve(ar.email)
    ar.delete()
    messages.success(request, f'Autoresponder for {ar.email} removed.')
    return redirect('user_emails')


def user_email_deliverability_repair(request):
    """Repair MX, SPF, DKIM, and DMARC DNS records for a user-owned domain."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import repair_domain_deliverability
    domain = request.POST.get('domain', '').strip().lower()
    site = get_object_or_404(Website, domain=domain, owner=user, is_active=True)
    repair_domain_deliverability(site)
    messages.success(request, f'MX, SPF, DKIM, and DMARC records updated for {site.domain}.')
    return redirect('user_emails')


def user_email_webmail_launch(request, mailbox_id):
    """1-click SnappyMail SSO launch for a user-owned mailbox."""
    user = request.panel_user
    if not user:
        return redirect('user_login')
    from services.mail import is_snappymail_installed, launch_webmail
    if not is_snappymail_installed():
        messages.error(request, 'Webmail is not installed yet.')
        return redirect('user_emails')
    mailbox = get_object_or_404(Mailbox, id=mailbox_id, owner=user)
    return launch_webmail(request, mailbox.email)


def user_webmail(request):
    """Webmail client launcher view."""
    user = request.panel_user
    if not user:
        return redirect('user_login')

    from services.mail import is_snappymail_installed
    return render(request, 'user/webmail_launcher.html', {
        **_user_sidebar_context(request, 'webmail'),
        'is_installed': is_snappymail_installed(),
    })
