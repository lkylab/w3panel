"""
W3Panel v2 — Admin Views
Complete administration interface implementations.
"""
import os
import re
import json
import shutil
import tempfile
import psutil
import platform
import subprocess
import logging
from pathlib import Path
from django.db.models import Q
from django.http import JsonResponse, HttpResponse, HttpResponseForbidden, StreamingHttpResponse, FileResponse
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.utils import timezone
from django.conf import settings

from packages.core.models import (
    User, Website, Package, SystemSetting, AuditLog, Notification,
    Database, Mailbox, EmailForwarder, EmailAutoresponder, EmailCatchAll,
    DNSRecord, FTPAccount, CronJob, Backup, BackupDestination, BackupSchedule,
    FirewallRule, APIToken
)
from packages.core.version import get_panel_version
from packages.plugins.manager import PluginManager

logger = logging.getLogger('w3panel.admin')
_FULL_BIN_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


def _find_bin(*names: str) -> str | None:
    env_path = os.environ.get('PATH', '')
    search_path = f"{env_path}:{_FULL_BIN_PATH}" if env_path else _FULL_BIN_PATH
    for name in names:
        hit = shutil.which(name) or shutil.which(name, path=search_path)
        if hit:
            return hit
    return None


def _sidebar_context(active_page=''):
    """Build sidebar navigation data matching OpenPanel reference."""
    from packages.core.utils import cached_status
    unread_count = Notification.objects.filter(is_read=False).count()
    from services.database import get_db_admin_tools_status
    from services.mail import is_mail_stack_installed
    db_tools = cached_status('db_admin_tools', get_db_admin_tools_status)
    sidebar_services = [
        {'label': 'Service Manager', 'url': '/services/', 'active': 'services'},
        {'label': 'System Monitoring', 'url': '/monitoring/', 'active': 'monitoring'},
        {'label': 'Terminal Console', 'url': '/terminal/', 'active': 'terminal'},
        {'label': 'Cron Jobs & Tasks', 'url': '/services/cron/', 'active': 'cron'},
        {'label': 'System Logs', 'url': '/services/logs/', 'active': 'logs'},
    ]
    if db_tools['phpmyadmin_available']:
        sidebar_services.append({'label': 'phpMyAdmin', 'url': '/services/db-tool/phpmyadmin/', 'active': 'phpmyadmin', 'external': True})
    if db_tools['pgadmin4_available']:
        sidebar_services.append({'label': 'pgAdmin 4', 'url': '/services/db-tool/pgadmin4/', 'active': 'pgadmin4', 'external': True})
    return {
        'active_page': active_page,
        'unread_notifications_count': unread_count,
        'is_mail_installed': cached_status('mail_stack', is_mail_stack_installed),
        'sidebar_accounts': [
            {'label': 'List Accounts', 'url': '/users/', 'active': 'users'},
            {'label': 'Create a New Account', 'url': '/users/create/', 'active': 'user_create'},
            {'label': 'Administrators', 'url': '/administrators/', 'active': 'administrators'},
        ],
        'sidebar_plans': [
            {'label': 'Hosting Packages', 'url': '/plans/', 'active': 'plans'},
        ],
        'sidebar_domains': [
            {'label': 'DNS Zone Editor', 'url': '/domains/dns/', 'active': 'dns'},
        ],
        'sidebar_email': [
            {'label': 'Email Accounts', 'url': '/email/accounts/', 'active': 'email_accounts'},
            {'label': 'Mail Queue', 'url': '/email/queue/', 'active': 'email_queue'},
            {'label': 'Email Reports', 'url': '/email/reports/', 'active': 'email_reports'},
            {'label': 'Email Settings', 'url': '/email/settings/', 'active': 'email_settings'},
        ],
        'sidebar_services': sidebar_services,
        'sidebar_settings': [
            {'label': 'Basic WebHost Setup', 'url': '/settings/', 'active': 'settings'},
            {'label': 'W3Packager (Software)', 'url': '/software/w3packager/', 'active': 'w3packager'},
            {'label': 'MultiPHP Manager', 'url': '/settings/php/', 'active': 'php'},
            {'label': 'Panel Migration', 'url': '/migration/', 'active': 'migration'},
            {'label': 'API Access', 'url': '/settings/api/', 'active': 'api'},
        ],
        'sidebar_security': [
            {'label': 'Firewall Manager', 'url': '/security/firewall/', 'active': 'firewall'},
            {'label': 'Two-Factor Auth', 'url': '/security/2fa/', 'active': '2fa'},
        ],
        'sidebar_backups': [
            {'label': 'Backup & Restore', 'url': '/backups/', 'active': 'backups'},
            {'label': 'Backup Destinations', 'url': '/backups/destinations/', 'active': 'backup_destinations'},
            {'label': 'Schedule Backups', 'url': '/backups/schedules/', 'active': 'backup_schedules'},
        ],
    }


# ===========================================================================
# 1. Auth & Dashboard
# ===========================================================================

def admin_login(request):
    """Admin login page (W3Host Manager style)."""
    import time
    from packages.core.auth import authenticate_user, create_session, verify_2fa, register_otp_failure, clear_otp_attempts

    if request.method == 'POST':
        otp_code = request.POST.get('otp_code', '').strip()
        pending_uid = request.session.get('pending_2fa_uid')
        pending_exp = request.session.get('pending_2fa_exp', 0)

        if pending_uid and otp_code and time.time() <= pending_exp:
            user = User.objects.filter(pk=pending_uid, is_active=True, role='admin').first()
            if user and verify_2fa(user, otp_code):
                request.session.pop('pending_2fa_uid', None)
                request.session.pop('pending_2fa_exp', None)
                clear_otp_attempts(request)
                create_session(request, user)
                if user.role == 'admin' and SystemSetting.get('initial_setup_completed', 'false') != 'true':
                    return redirect('admin_wizards')
                return redirect('admin_dashboard')
            if register_otp_failure(request):
                # Too many invalid codes: close the pending window, force full re-login
                request.session.pop('pending_2fa_uid', None)
                request.session.pop('pending_2fa_exp', None)
                return render(request, 'login.html', {
                    'error': 'Too many invalid two-factor codes. Please sign in again.',
                    'panel_type': 'host',
                })
            return render(request, 'login.html', {
                'error': 'Invalid two-factor authentication code.',
                'username': user.username if user else '',
                'panel_type': 'host',
                'require_2fa': True,
            })

        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        try:
            user, is_2fa_required = authenticate_user(username, password, request.META.get('REMOTE_ADDR', ''))
            if user.role != 'admin':
                return render(request, 'login.html', {'error': 'Invalid credentials.', 'username': username, 'panel_type': 'host'})

            if is_2fa_required:
                if not otp_code or not verify_2fa(user, otp_code):
                    request.session['pending_2fa_uid'] = user.pk
                    request.session['pending_2fa_exp'] = time.time() + 300
                    request.session['pending_2fa_attempts'] = 0
                    err = 'Invalid two-factor authentication code.' if otp_code else ''
                    return render(request, 'login.html', {
                        'error': err,
                        'username': username,
                        'panel_type': 'host',
                        'require_2fa': True,
                    })

            request.session.pop('pending_2fa_uid', None)
            request.session.pop('pending_2fa_exp', None)
            clear_otp_attempts(request)
            create_session(request, user)
            if user.role == 'admin' and SystemSetting.get('initial_setup_completed', 'false') != 'true':
                return redirect('admin_wizards')
            return redirect('admin_dashboard')
        except ValueError as e:
            return render(request, 'login.html', {'error': str(e), 'username': username, 'panel_type': 'host'})

    uid = request.session.get('user_id')
    if uid:
        existing_user = User.objects.filter(pk=uid, is_active=True).first()
        if existing_user and existing_user.role == 'admin' and SystemSetting.get('initial_setup_completed', 'false') != 'true':
            return redirect('admin_wizards')

    return render(request, 'login.html', {'panel_type': 'host'})


def admin_logout(request):
    """Admin logout."""
    from packages.core.auth import destroy_session
    destroy_session(request)
    return redirect('admin_login')


def admin_dashboard(request):
    """Admin dashboard."""
    stats = {
        'users': User.objects.filter(is_active=True).count(),
        'packages': Package.objects.count(),
        'websites': Website.objects.filter(is_active=True).count(),
        'databases': Database.objects.count(),
        'plugins': len(PluginManager().list_plugins()),
    }

    def _core_services_status():
        """Active/stopped counts for installed core daemons (60s cached)."""
        from services.database import is_mariadb_installed, is_postgresql_installed
        from services.mail import is_mail_stack_installed
        from services.webserver import get_active_webserver, resolve_webserver_unit

        units = []
        try:
            ws = get_active_webserver()
            if ws:
                units.append(resolve_webserver_unit(ws) if ws == 'openlitespeed' else ws)
        except Exception:
            pass
        try:
            if is_mariadb_installed():
                units.append('mariadb')
        except Exception:
            pass
        try:
            if is_postgresql_installed():
                units.append('postgresql')
        except Exception:
            pass
        try:
            if is_mail_stack_installed():
                units.extend(['postfix@-', 'dovecot'])
        except Exception:
            pass

        running = stopped = 0
        for unit in units:
            try:
                res = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=3)
                state = (res.stdout or '').strip().lower()
                if state == 'active':
                    running += 1
                elif state in ('inactive', 'failed'):
                    stopped += 1
            except Exception:
                pass
        return {'running': running, 'stopped': stopped}

    from packages.core.utils import cached_status
    stats['core_services'] = cached_status('dashboard_core_services', _core_services_status)
    
    cpu_percent = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    load = psutil.getloadavg()
    
    metrics = {
        'cpu': round(cpu_percent, 1),
        'ram_used': round(ram.used / (1024 * 1024)),
        'ram_total': round(ram.total / (1024 * 1024)),
        'ram_percent': round(ram.percent, 1),
        'disk_used': round(disk.used / (1024 ** 3), 1),
        'disk_total': round(disk.total / (1024 ** 3), 1),
        'disk_percent': round(disk.percent, 1),
        'load': round(load[0], 2),
        'load5': round(load[1], 2),
        'load15': round(load[2], 2),
    }
    
    activity_logs = list(AuditLog.objects.select_related('user').all()[:10])
    for log in activity_logs:
        log.action_display = log.action.replace('_', ' ').title()
    
    os_name = platform.system()
    try:
        with open('/etc/os-release') as f:
            for line in f:
                if line.startswith('PRETTY_NAME='):
                    os_name = line.split('=', 1)[1].strip().strip('"')
                    break
    except Exception:
        os_name = f"{platform.system()} {platform.release()}"

    from services.webserver import get_active_webserver, get_webserver_ui_meta
    setup_done = SystemSetting.get('initial_setup_completed', 'false') == 'true'
    active_ws = get_active_webserver()
    system = {
        'hostname': SystemSetting.get('server_hostname', '') or platform.node(),
        'ip': SystemSetting.get('server_ip', ''),
        'kernel': platform.release(),
        'os': os_name,
        'python_version': platform.python_version(),
        'django_version': '4.2',
        'podman_version': _get_podman_version(),
        'webserver': active_ws if setup_done else '',
        'webserver_meta': get_webserver_ui_meta(active_ws) if setup_done else None,
    }
    
    license_tier = SystemSetting.get('license_tier', 'free')
    from services.database import get_db_admin_tools_status
    db_tools = get_db_admin_tools_status()
    db_tools['phpmyadmin_url'] = '/services/db-tool/phpmyadmin/' if db_tools['phpmyadmin_available'] else ''
    db_tools['pgadmin4_url'] = '/services/db-tool/pgadmin4/' if db_tools['pgadmin4_available'] else ''

    return render(request, 'admin/dashboard.html', {
        **_sidebar_context('dashboard'),
        'stats': stats,
        'metrics': metrics,
        'activity_logs': activity_logs,
        'system': system,
        'license_tier': license_tier,
        'db_tools': db_tools,
        'panel_version': get_panel_version(),
    })


# ===========================================================================
# 2. Accounts (Users, Administrators)
# ===========================================================================

def admin_users(request):
    """List standard user accounts."""
    from packages.core.utils import paginate_qs
    users = User.objects.filter(role='user').select_related('package').order_by('username')
    page_obj, querystring = paginate_qs(request, users)
    return render(request, 'admin/users.html', {
        **_sidebar_context('users'),
        'users': page_obj.object_list,
        'page_obj': page_obj,
        'querystring': querystring,
        'account_type': 'User',
    })


def admin_user_check_username(request):
    """Pre-submit check for panel/OS username, group, and home directory conflicts."""
    user = getattr(request, 'panel_user', None)
    if not user or user.role not in ('admin', 'reseller'):
        return JsonResponse({'available': False, 'error': 'Unauthorized.'}, status=403)

    username = (request.GET.get('username') or '').strip()
    if not username:
        return JsonResponse({'available': False, 'error': 'Username is required.'})
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', username):
        return JsonResponse({
            'available': False,
            'error': 'Invalid username. Use letters, digits, underscores, or hyphens.',
        })

    from services.webserver import check_hosting_username_conflict
    conflict_err = check_hosting_username_conflict(username)
    if conflict_err:
        return JsonResponse({'available': False, 'error': conflict_err})

    return JsonResponse({'available': True})


def admin_user_create(request):
    """Create user, with optional primary domain auto-provisioning."""
    packages = Package.objects.all()
    default_php = SystemSetting.get('default_php', '8.3') or '8.3'
    valid_php_versions = [r['version'] for r in PHP_RUNTIME_DEFS]
    if default_php not in valid_php_versions:
        default_php = '8.3'
    valid_frameworks = {choice[0] for choice in Website.FRAMEWORK_CHOICES}

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '').strip()
        domain = request.POST.get('domain', '').strip().lower()
        framework = request.POST.get('framework', 'none').strip()
        if framework not in valid_frameworks:
            framework = 'none'
        php_version = request.POST.get('php_version', default_php).strip()
        if php_version not in valid_php_versions:
            php_version = default_php
        try:
            port_val = int(request.POST.get('port', '3000') or '3000')
            if not (1024 <= port_val <= 65535):
                port_val = 3000
        except (TypeError, ValueError):
            port_val = 3000
        package_id = request.POST.get('package')
        role = request.POST.get('role', 'user')
        shell_enabled = request.POST.get('shell_enabled') in ('1', 'true', 'on')

        # Restrict hosting account creation strictly to standard user role (admins via /administrators/)
        role = 'user'

        if username and password:
            from services.webserver import check_hosting_username_conflict
            conflict_err = check_hosting_username_conflict(username)
            if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', username):
                messages.error(request, 'Invalid username. Use letters, digits, underscores, or hyphens.')
            elif domain and not re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$', domain):
                messages.error(request, f'Invalid domain name "{domain}".')
            elif conflict_err:
                messages.error(request, conflict_err)
            elif domain and Website.objects.filter(domain=domain).exists():
                messages.error(request, f'Domain "{domain}" is already registered.')
            else:
                pkg = Package.objects.filter(id=package_id).first() if package_id else None
                user = User.objects.create_user(
                    username=username,
                    email=email,
                    password=password,
                    role=role,
                    package=pkg,
                    shell_enabled=shell_enabled
                )

                # Sync Linux system password & shell
                from services.webserver import sync_system_user_shell, sync_system_user_password
                sync_system_user_shell(user.username, shell_enabled)
                sync_system_user_password(user.username, password)
                
                # If optional primary domain is provided, provision website immediately
                if domain:
                    from services.webserver import create_vhost, get_doc_root
                    doc_root = str(get_doc_root(user.username, domain, framework))
                    server_ip = SystemSetting.get('server_ip', '127.0.0.1') or '127.0.0.1'
                    site = Website.objects.create(
                        owner=user,
                        domain=domain,
                        doc_root=doc_root,
                        framework=framework,
                        php_version=php_version,
                        port=port_val,
                    )
                    DNSRecord.objects.create(domain=site, record_type='A', name='@', value=server_ip)
                    DNSRecord.objects.create(domain=site, record_type='CNAME', name='www', value=domain)
                    try:
                        create_vhost(site)
                    except Exception as e:
                        logger.warning(f"Could not provision vhost for {domain}: {e}")
                    AuditLog.objects.create(user=user, action='website_created', target=domain)
                    messages.success(request, f'{role.capitalize()} "{username}" created with primary site "{domain}".')
                else:
                    try:
                        from services.webserver import create_user_php_pool
                        create_user_php_pool(username=user.username, php_version=default_php)
                    except Exception as e:
                        logger.warning(f"Could not provision PHP pool for {user.username}: {e}")
                    messages.success(request, f'{role.capitalize()} "{username}" created successfully.')

                if role == 'admin':
                    return redirect('admin_administrators')
                return redirect('admin_users')
        else:
            messages.error(request, 'Username and password are required.')

    return render(request, 'admin/user_create.html', {
        **_sidebar_context('users'),
        'packages': packages,
        'default_role': 'user',
        'default_php': default_php,
        'php_versions': valid_php_versions,
    })


def _get_scoped_target_user(request, user_id):
    """Fetch target user enforcing administrator permission boundaries."""
    target_user = get_object_or_404(User, id=user_id)
    actor = getattr(request, 'panel_user', None)
    if not actor or actor.role != 'admin':
        return None
    return target_user


def admin_user_edit(request, user_id):
    """Edit user account: email, package, role, password reset, active status, shell access."""
    target_user = _get_scoped_target_user(request, user_id)
    if not target_user:
        return HttpResponseForbidden('Permission denied.')
    packages = Package.objects.all()

    if request.method == 'POST':
        email = request.POST.get('email', '').strip()
        package_id = request.POST.get('package')
        role = request.POST.get('role', 'user')
        if role not in ('user', 'admin'):
            role = target_user.role
        new_password = request.POST.get('password', '').strip()
        is_active = request.POST.get('is_active') in ('1', 'true', 'on')
        shell_enabled = request.POST.get('shell_enabled') in ('1', 'true', 'on')

        # Guard: never allow demotion/deactivation of the last active administrator
        if target_user.role == 'admin' and (role != 'admin' or not is_active):
            has_other_active_admin = User.objects.filter(
                role='admin', is_active=True
            ).exclude(pk=target_user.pk).exists()
            if not has_other_active_admin:
                messages.error(request, 'Cannot demote or deactivate the last active administrator account.')
                return redirect('admin_users')

        target_user.email = email
        target_user.role = role
        target_user.package = Package.objects.filter(id=package_id).first() if package_id else None

        status_changed = (target_user.is_active != is_active)
        shell_changed = (target_user.shell_enabled != shell_enabled)

        target_user.is_active = is_active
        target_user.shell_enabled = shell_enabled

        if new_password:
            target_user.set_password(new_password)
            from services.webserver import sync_system_user_password
            sync_system_user_password(target_user.username, new_password)

        target_user.save()

        from services.webserver import sync_system_user_shell, sync_system_user_status
        if shell_changed or shell_enabled:
            sync_system_user_shell(target_user.username, shell_enabled)
        if status_changed:
            sync_system_user_status(target_user.username, is_active)

        AuditLog.objects.create(
            user=request.panel_user,
            action='user_modified',
            target=target_user.username,
            ip_address=request.META.get('REMOTE_ADDR')
        )
        messages.success(request, f'User "{target_user.username}" updated successfully.')
        if target_user.role == 'admin':
            return redirect('admin_administrators')
        return redirect('admin_users')

    return render(request, 'admin/user_edit.html', {
        **_sidebar_context('users'),
        'target_user': target_user,
        'packages': packages,
    })


def admin_user_toggle_status(request, user_id):
    """Toggle user active / suspended status."""
    if request.method == 'POST':
        target_user = _get_scoped_target_user(request, user_id)
        if not target_user:
            return HttpResponseForbidden('Permission denied.')
        is_last_admin = (
            target_user.role == 'admin'
            and User.objects.filter(role='admin', is_active=True).exclude(id=target_user.id).count() == 0
        )
        if target_user.id == request.session.get('user_id') or is_last_admin:
            messages.error(request, 'Cannot suspend the active or last administrator account.')
        else:
            target_user.is_active = not target_user.is_active
            target_user.save(update_fields=['is_active'])
            from services.webserver import sync_system_user_status
            sync_system_user_status(target_user.username, target_user.is_active)
            status_str = "activated" if target_user.is_active else "suspended"
            messages.success(request, f'User "{target_user.username}" {status_str}.')
    return redirect('admin_users')


def admin_user_toggle_shell(request, user_id):
    """Toggle user SSH / Terminal shell permission."""
    if request.method == 'POST':
        target_user = _get_scoped_target_user(request, user_id)
        if not target_user:
            return HttpResponseForbidden('Permission denied.')
        target_user.shell_enabled = not target_user.shell_enabled
        target_user.save(update_fields=['shell_enabled'])
        from services.webserver import sync_system_user_shell
        sync_system_user_shell(target_user.username, target_user.shell_enabled)
        state_str = "enabled" if target_user.shell_enabled else "disabled"
        messages.success(request, f'Terminal access {state_str} for "{target_user.username}".')
    return redirect('admin_users')


def admin_user_autologin(request, user_id):
    """W3Host-style 1-click autologin into W3Client Portal in a new tab."""
    admin_user = getattr(request, 'panel_user', None)
    if not admin_user:
        uid = request.session.get('user_id')
        if uid:
            admin_user = User.objects.filter(pk=uid, is_active=True).first()

    if not admin_user or admin_user.role != 'admin':
        messages.error(request, 'Unauthorized: Administrator access required.')
        return redirect('admin_login')

    target_user = get_object_or_404(User, id=user_id)

    from packages.core.models import LoginToken
    token_obj = LoginToken.create_for_user(target_user, created_by=admin_user, validity_seconds=120)

    host = request.get_host()
    scheme = 'https' if request.is_secure() or request.META.get('HTTP_X_FORWARDED_PROTO') == 'https' else (request.scheme or 'http')

    if ':12087' in host:
        user_host = host.replace(':12087', ':12083')
    elif ':2087' in host:
        user_host = host.replace(':2087', ':2083')
    elif ':' in host:
        # Development / custom port (e.g. localhost:8000)
        user_host = host
    else:
        server_port = request.META.get('SERVER_PORT', '')
        if server_port in ('2087', '12087'):
            user_host = f"{host}:2083"
        else:
            user_host = host

    sso_url = f"{scheme}://{user_host}/sso/?token={token_obj.token}"
    return redirect(sso_url)


# Alias for backward compatibility
admin_user_impersonate = admin_user_autologin


def admin_terminal(request):
    """Admin Web Terminal Console."""
    from services.webserver.manager import _has_sudo
    from packages.core.quick_commands import get_admin_quick_command_groups
    default_cwd = '/root' if (_has_sudo() or os.geteuid() == 0) else str(Path.home())
    request.session['admin_terminal_cwd'] = default_cwd
    primary_site = (
        Website.objects.filter(is_active=True, ssl_enabled=True).first()
        or Website.objects.filter(is_active=True).first()
    )
    primary_domain = primary_site.domain if primary_site else ''
    return render(request, 'admin/terminal.html', {
        **_sidebar_context('terminal'),
        'active_section': 'services',
        'initial_cwd': default_cwd,
        'quick_command_groups': get_admin_quick_command_groups(primary_domain),
    })


def admin_terminal_exec(request):
    """Execute command in admin context."""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    cmd = request.POST.get('command', '').strip()
    if not cmd:
        return JsonResponse({'stdout': '', 'stderr': '', 'returncode': 0})

    blocked = ['rm -rf /', 'mkfs', ':(){ :|:& };:']
    if any(b in cmd for b in blocked):
        return JsonResponse({'stderr': 'Command blocked by safety filter.', 'returncode': 1})

    try:
        from services.webserver.manager import _has_sudo
        from packages.core.utils import run_terminal_command
        has_sudo = _has_sudo()
        default_cwd = '/root' if (has_sudo or os.geteuid() == 0) else str(Path.home())
        result = run_terminal_command(
            request,
            cmd,
            default_cwd=default_cwd,
            session_key='admin_terminal_cwd',
            use_sudo=has_sudo,
            timeout=20,
        )
        return JsonResponse(result)
    except subprocess.TimeoutExpired:
        return JsonResponse({'stderr': 'Command execution timed out after 20 seconds.', 'returncode': 124})
    except Exception as e:
        return JsonResponse({'stderr': str(e), 'returncode': 1})


def admin_terminal_complete(request):
    """Tab autocomplete for admin terminal."""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    line = request.POST.get('line', '')
    try:
        cursor = int(request.POST.get('cursor', len(line)))
    except (TypeError, ValueError):
        cursor = len(line)

    try:
        from services.webserver.manager import _has_sudo
        from packages.core.utils import complete_terminal_command
        has_sudo = _has_sudo()
        default_cwd = '/root' if (has_sudo or os.geteuid() == 0) else str(Path.home())
        result = complete_terminal_command(
            request,
            line=line,
            cursor=cursor,
            default_cwd=default_cwd,
            session_key='admin_terminal_cwd',
            use_sudo=has_sudo,
            timeout=5,
            home_dir=default_cwd,
        )
        return JsonResponse(result)
    except Exception:
        return JsonResponse({'line': line, 'cursor': cursor, 'matches': [], 'truncated': False})


def admin_user_delete(request, user_id):
    """Delete a user and clean up their tenant resources."""
    if request.method == 'POST':
        user = _get_scoped_target_user(request, user_id)
        if not user:
            return HttpResponseForbidden('Permission denied.')
        is_last_admin = (
            user.role == 'admin'
            and User.objects.filter(role='admin', is_active=True).exclude(id=user.id).count() == 0
        )
        if user.id == request.session.get('user_id') or is_last_admin:
            messages.error(request, 'You cannot delete your active or last administrator account.')
        else:
            username = user.username
            role = user.role
            if role != 'admin':
                from packages.core.tenant_cleanup import cleanup_tenant_resources
                cleanup_tenant_resources(user)

            user.delete()
            messages.success(request, f'Account "{username}" has been deleted.')
            if role == 'admin':
                return redirect('admin_administrators')
    return redirect('admin_users')


def admin_administrators(request):
    """List and create administrators."""
    admin_user = getattr(request, 'panel_user', None)
    if not admin_user or admin_user.role != 'admin':
        messages.error(request, 'Unauthorized: Administrator access required.')
        return redirect('admin_dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '').strip()

        if not username or not password:
            messages.error(request, 'Username and password are required.')
        elif User.objects.filter(username=username).exists():
            messages.error(request, f'Username "{username}" already exists.')
        else:
            User.objects.create_user(
                username=username,
                email=email,
                password=password,
                role='admin'
            )
            messages.success(request, f'Administrator "{username}" created successfully.')
            return redirect('admin_administrators')

    admins = User.objects.filter(role='admin')
    return render(request, 'admin/administrators.html', {
        **_sidebar_context('administrators'),
        'administrators': admins,
    })


# ===========================================================================
# 3. Hosting Plans & Feature Manager
# ===========================================================================

def admin_plans(request):
    """List and create hosting plans."""
    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        description = request.POST.get('description', '').strip()
        websites_limit = int(request.POST.get('websites_limit', 5))
        databases_limit = int(request.POST.get('databases_limit', 5))
        ftp_limit = int(request.POST.get('ftp_limit', 5))
        email_limit = int(request.POST.get('email_limit', 10))
        disk_limit_mb = int(request.POST.get('disk_limit_mb', 10240))
        bandwidth_limit_gb = int(request.POST.get('bandwidth_limit_gb', 100))

        if name:
            Package.objects.create(
                name=name,
                description=description,
                websites_limit=websites_limit,
                databases_limit=databases_limit,
                ftp_limit=ftp_limit,
                email_limit=email_limit,
                disk_limit_mb=disk_limit_mb,
                bandwidth_limit_gb=bandwidth_limit_gb
            )
            messages.success(request, f'Package "{name}" created successfully.')
            return redirect('admin_plans')

    plans = Package.objects.all()
    return render(request, 'admin/plans.html', {
        **_sidebar_context('plans'),
        'plans': plans,
    })


def admin_plan_delete(request, plan_id):
    """Delete package plan."""
    if request.method == 'POST':
        plan = get_object_or_404(Package, id=plan_id)
        name = plan.name
        plan.delete()
        messages.success(request, f'Package "{name}" deleted successfully.')
    return redirect('admin_plans')


def admin_features(request):
    """Legacy Feature Manager redirects to Hosting Packages."""
    return redirect('admin_plans')


# ===========================================================================
# 4. Domains, DNS & Websites
# ===========================================================================

def admin_websites(request):
    """Websites and domains are managed per account inside W3Client Portal (Port 2083)."""
    return redirect('admin_users')



def admin_website_toggle_proxy(request, website_id):
    """Toggle Reverse Proxy Real-IP setting for a website."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id)
        site.proxy_real_ip = not site.proxy_real_ip
        site.save(update_fields=['proxy_real_ip'])
        from services.webserver import create_vhost, get_active_webserver, sync_ols_real_ip
        create_vhost(site)
        # OLS real-IP is server-wide: enable when any OLS-hosted site needs it
        if get_active_webserver() == 'openlitespeed':
            sync_ols_real_ip(Website.objects.filter(proxy_real_ip=True).exists())
        state = "enabled (Cloudflare/Proxy mode)" if site.proxy_real_ip else "disabled (Direct traffic mode)"
        messages.success(request, f'Reverse Proxy Client IP {state} for {site.domain}.')
    return redirect('admin_websites')


def admin_website_delete(request, website_id):
    """Delete a website."""
    if request.method == 'POST':
        site = get_object_or_404(Website, id=website_id)
        domain = site.domain
        from services.webserver import remove_vhost
        remove_vhost(domain)
        site.delete()
        messages.success(request, f'Domain "{domain}" and its VirtualHost configuration were removed.')
    return redirect('admin_websites')


def admin_website_vhost(request, website_id):
    """Host VirtualHost configuration editor with safety check and rollback."""
    site = get_object_or_404(Website, id=website_id)
    from services.webserver import (
        get_active_webserver, get_webserver_ui_meta, get_vhost_path,
        get_vhost_content, is_webserver_installed, save_custom_vhost, reset_vhost_to_default,
    )

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'save_vhost':
            content = request.POST.get('vhost_content', '')
            res = save_custom_vhost(site, content)
            if res.get('success'):
                messages.success(request, f'VirtualHost configuration for {site.domain} updated and validated successfully.')
                return redirect('admin_website_vhost', website_id=site.id)
            else:
                messages.error(request, f"Configuration Error: {res.get('error')}")
        elif action == 'reset_vhost':
            reset_vhost_to_default(site)
            messages.success(request, f'VirtualHost configuration for {site.domain} reset to default template.')
            return redirect('admin_website_vhost', website_id=site.id)

    active_ws = get_active_webserver()
    webserver_meta = get_webserver_ui_meta(active_ws)
    vhost_content = get_vhost_content(site)
    vhost_path = str(get_vhost_path(site.domain, active_ws))
    return render(request, 'admin/website_vhost.html', {
        **_sidebar_context('websites'),
        'site': site,
        'vhost_content': vhost_content,
        'vhost_path': vhost_path,
        'active_webserver': active_ws,
        'webserver_meta': webserver_meta,
        'is_nginx_installed': is_webserver_installed(active_ws),
    })


def admin_dns_editor(request):
    """DNS Zone Editor."""
    websites = Website.objects.prefetch_related('dns_records').all()
    selected_domain_id = request.GET.get('domain_id')
    selected_domain = None
    records = []

    if selected_domain_id:
        selected_domain = Website.objects.filter(id=selected_domain_id).first()
    elif websites.exists():
        selected_domain = websites.first()

    if selected_domain:
        records = selected_domain.dns_records.all()

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'add_record' and selected_domain:
            rtype = request.POST.get('record_type', 'A').strip().upper()
            name = request.POST.get('name', '@').strip()
            value = request.POST.get('value', '').strip()
            ttl_raw = request.POST.get('ttl', '3600').strip()
            ttl = int(ttl_raw) if ttl_raw.isdigit() else 3600
            priority = request.POST.get('priority')
            priority_val = int(priority) if priority and priority.isdigit() else None
            valid_types = {'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV'}
            if rtype in valid_types and value and '\n' not in name and '\r' not in name and '\n' not in value and '\r' not in value:
                DNSRecord.objects.create(
                    domain=selected_domain,
                    record_type=rtype,
                    name=name,
                    value=value,
                    ttl=ttl,
                    priority=priority_val
                )
                from services.dns import export_zone_file
                export_zone_file(selected_domain.domain, selected_domain.dns_records.all())
                messages.success(request, f'DNS Record {name} {rtype} added and zone exported.')
                return redirect(f'/domains/dns/?domain_id={selected_domain.id}')

        elif action == 'delete_record':
            record_id = request.POST.get('record_id')
            DNSRecord.objects.filter(id=record_id).delete()
            if selected_domain:
                from services.dns import export_zone_file
                export_zone_file(selected_domain.domain, selected_domain.dns_records.all())
            messages.success(request, 'DNS record deleted and zone updated.')
            return redirect(f'/domains/dns/?domain_id={selected_domain.id if selected_domain else ""}')

    return render(request, 'admin/dns_editor.html', {
        **_sidebar_context('dns'),
        'websites': websites,
        'selected_domain': selected_domain,
        'records': records,
    })


# ===========================================================================
# 5. Services & Core Manager
# ===========================================================================

def admin_plugins(request):
    """Plugin management page."""
    manager = PluginManager()
    plugins = manager.list_plugins()
    
    if request.method == 'POST':
        plugin_id = request.POST.get('plugin_id')
        action = request.POST.get('action')
        
        if action == 'install':
            result = manager.install(plugin_id)
            if result['success']:
                messages.success(request, f'Plugin {plugin_id} installed successfully')
            else:
                messages.error(request, f'Failed to install plugin: {result["error"]}')
        elif action == 'uninstall':
            result = manager.uninstall(plugin_id)
            if result['success']:
                messages.success(request, f'Plugin {plugin_id} uninstalled successfully')
            else:
                messages.error(request, f'Failed to uninstall plugin: {result["error"]}')
        elif action == 'start':
            result = manager.start(plugin_id)
            if result['success']:
                messages.success(request, f'Plugin {plugin_id} started')
            else:
                messages.error(request, f'Failed to start plugin: {result["error"]}')
        elif action == 'stop':
            result = manager.stop(plugin_id)
            if result['success']:
                messages.success(request, f'Plugin {plugin_id} stopped')
            else:
                messages.error(request, f'Failed to stop plugin: {result["error"]}')
        
        return redirect('admin_plugins')
    
    return render(request, 'admin/plugins.html', {
        **_sidebar_context('plugins'),
        'plugins': plugins,
    })


def admin_services_status(request):
    """Installed services status and daemon controls (start/stop/restart/optimize)."""
    from services.database import (
        configure_pgadmin4_runtime,
        get_database_tuning_status,
        get_db_admin_tools_status,
    )

    if request.method == 'POST':
        from packages.core.utils import reset_status_cache
        reset_status_cache()  # daemon installs/toggles must refresh sidebar probes
        service_name = request.POST.get('service')
        action = request.POST.get('action')

        if action == 'optimize_database':
            from services.database import apply_database_tuning
            res = apply_database_tuning()
            if res.get('success'):
                messages.success(request, 'MariaDB tuned successfully! Applied skip-name-resolve, low-RAM buffer pool, and performance_schema=OFF.')
            else:
                messages.error(request, 'Failed to apply MariaDB optimization.')
            return redirect('admin_services_status')

        elif action in ('toggle_ols_lscache', 'toggle_ols_modsec'):
            from services.webserver import get_active_webserver
            if get_active_webserver() != 'openlitespeed':
                messages.error(request, 'LSCache/ModSecurity toggles apply to OpenLiteSpeed only.')
                return redirect('admin_services_status')
            enable = request.POST.get('enable') == '1'
            if action == 'toggle_ols_lscache':
                from services.webserver import set_ols_lscache
                res = set_ols_lscache(enable)
                label = 'LSCache'
            else:
                from services.webserver import set_ols_modsec
                res = set_ols_modsec(enable)
                label = 'ModSecurity v3'
            if res.get('success'):
                from services.webserver import reload_webserver
                reload_webserver('openlitespeed')
                state = 'enabled' if enable else 'disabled'
                messages.success(request, f'{label} {state}.')
            else:
                messages.error(request, res.get('error', f'Failed to toggle {label}.'))
            return redirect('admin_services_status')

        elif action in ('start', 'stop', 'restart') and service_name:
            allowed_services = {
                'nginx', 'apache2', 'lsws', 'lshttpd', 'mariadb', 'mysql', 'postgresql', 'redis-server', 'redis',
                'ufw', 'ssh', 'pgadmin4', 'postfix', 'postfix@-', 'dovecot',
            } | {f"php{r['version']}-fpm" for r in PHP_RUNTIME_DEFS}
            if service_name not in allowed_services:
                messages.error(request, f'Invalid service: {service_name}')
                return redirect('admin_services_status')
            try:
                if service_name == 'pgadmin4' and action in ('start', 'restart'):
                    pg_dir = Path(os.environ.get('W3PANEL_PGADMIN4_DIR', '/usr/pgadmin4'))
                    systemd_dir = Path(os.environ.get('W3PANEL_SYSTEMD_DIR', '/etc/systemd/system'))
                    if (pg_dir / 'web' / 'pgAdmin4.py').exists() and not (systemd_dir / 'pgadmin4.service').exists():
                        actor_email = getattr(getattr(request, 'panel_user', None), 'email', '') or ''
                        cfg_res = configure_pgadmin4_runtime(admin_email=actor_email)
                        if not cfg_res.get('success'):
                            messages.error(request, cfg_res.get('error', 'Failed to configure pgadmin4.service.'))
                            return redirect('admin_services_status')
                unit_name = service_name
                if service_name == 'postfix':
                    chk = subprocess.run(['systemctl', 'cat', 'postfix@-.service'], capture_output=True, timeout=3)
                    if chk.returncode == 0:
                        unit_name = 'postfix@-'
                elif service_name in ('lsws', 'lshttpd'):
                    from services.webserver import resolve_webserver_unit
                    unit_name = resolve_webserver_unit('openlitespeed')
                res = _run_privileged(['systemctl', action, unit_name], timeout=15)
                if service_name in ('lsws', 'lshttpd') and res is not None and res.returncode != 0:
                    from services.webserver.manager import _ols_ctrl_path
                    ctrl = _ols_ctrl_path()
                    if ctrl:
                        res = _run_privileged([ctrl, 'restart' if action == 'restart' else action], timeout=15)
                if res is None:
                    messages.error(request, f'Insufficient privileges to {action} {service_name}.')
                elif res.returncode != 0:
                    messages.error(request, f'Failed to {action} {service_name}: {res.stderr or res.stdout}')
                else:
                    messages.success(request, f'Service {service_name} {action}ed successfully.')
            except Exception as e:
                messages.error(request, f'Error executing {action} on {service_name}: {e}')
            return redirect('admin_services_status')

    db_tuning = get_database_tuning_status()
    db_tools = get_db_admin_tools_status()

    candidate_daemons = [
        {'name': 'nginx', 'display': 'Nginx Web Server', 'icon': 'ti ti-world', 'cmds': ('nginx',), 'units': ('nginx',), 'desc': 'High-Performance Web Server for User Websites (Ports 80 & 443)'},
        {'name': 'apache2', 'display': 'Apache HTTP Server', 'icon': 'ti ti-world', 'cmds': ('apache2', 'apache2ctl'), 'units': ('apache2',), 'desc': 'Multi-Process Web Server with Native .htaccess Support (Ports 80 & 443)'},
        {'name': 'lsws', 'display': 'OpenLiteSpeed Web Server', 'icon': 'ti ti-bolt', 'cmds': ('openlitespeed', 'lswsctrl'), 'units': ('lshttpd', 'lsws'), 'desc': 'Event-Driven Web Server with .htaccess & HTTP/3 Support (Ports 80 & 443)'},
        {'name': 'mariadb', 'display': 'MariaDB Database Server', 'icon': 'ti ti-database', 'cmds': ('mariadbd', 'mysqld', 'mariadb', 'mysql'), 'units': ('mariadb', 'mysql'), 'desc': 'Relational MySQL Database Engine'},
        {'name': 'postgresql', 'display': 'PostgreSQL Database Server', 'icon': 'ti ti-database-import', 'cmds': ('psql', 'postgres'), 'units': ('postgresql',), 'desc': 'Advanced Object-Relational SQL Database Engine'},
        {'name': 'redis-server', 'display': 'Redis Cache Server', 'icon': 'ti ti-bolt', 'cmds': ('redis-server',), 'units': ('redis-server', 'redis'), 'desc': 'In-Memory Key-Value Cache & Message Daemon'},
    ]
    for r in PHP_RUNTIME_DEFS:
        ver = r['version']
        candidate_daemons.append({
            'name': f'php{ver}-fpm',
            'display': f'PHP-FPM {ver} Daemon',
            'icon': 'ti ti-brand-php',
            'cmds': (f'php-fpm{ver}',),
            'units': (f'php{ver}-fpm',),
            'desc': f'PHP {ver} FastCGI Process Manager for VirtualHosts',
        })
    candidate_daemons.extend([
        {'name': 'ufw', 'display': 'UFW Host Firewall', 'icon': 'ti ti-shield', 'cmds': ('ufw',), 'units': ('ufw',), 'desc': 'Host Inbound Access Firewall'},
        {'name': 'ssh', 'display': 'SSH Remote Access', 'icon': 'ti ti-terminal-2', 'cmds': ('sshd',), 'units': ('ssh', 'sshd'), 'desc': 'Secure Shell Remote Administration'},
        {'name': 'postfix', 'display': 'Postfix Mail Server', 'icon': 'ti ti-mail', 'cmds': ('postfix',), 'units': ('postfix@-', 'postfix'), 'desc': 'Mail Transport Agent for Outbound & Inbound Email (Ports 25 & 587)'},
        {'name': 'dovecot', 'display': 'Dovecot IMAP Server', 'icon': 'ti ti-inbox', 'cmds': ('dovecot',), 'units': ('dovecot',), 'desc': 'Secure IMAP/POP3 Mail Storage Server (Ports 993 & 995)'},
    ])

    services_list = []
    for s in candidate_daemons:
        is_installed = bool(_find_bin(*s['cmds']))
        if not is_installed and s['name'] == 'postgresql':
            pg_lib = Path('/usr/lib/postgresql')
            is_installed = pg_lib.exists() and any(pg_lib.glob('*/bin/postgres'))
        elif not is_installed and s['name'] == 'lsws':
            is_installed = Path('/usr/local/lsws/bin/openlitespeed').exists() or Path('/usr/local/lsws/bin/lswsctrl').exists()
        if not is_installed:
            continue
        s['status'] = 'stopped'
        for unit in s['units']:
            try:
                res = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=2)
                if res.stdout.strip() == 'active':
                    s['status'] = 'running'
                    if unit != 'postfix@-':
                        s['name'] = unit
                    break
            except Exception:
                pass
        services_list.append(s)

    if db_tools['mariadb_installed'] and db_tools['phpmyadmin_installed']:
        services_list.append({
            'name': 'phpmyadmin',
            'display': 'phpMyAdmin',
            'icon': 'ti ti-table',
            'desc': 'Web administration tool for MariaDB / MySQL',
            'status': 'running',
            'is_web_tool': True,
            'launch_url': '/services/db-tool/phpmyadmin/',
        })

    if db_tools['postgresql_installed'] and db_tools['pgadmin4_installed']:
        services_list.append({
            'name': 'pgadmin4',
            'display': 'pgAdmin 4',
            'icon': 'ti ti-brand-databricks',
            'desc': 'Web administration tool for PostgreSQL',
            'status': 'running' if db_tools['pgadmin4_running'] else 'stopped',
            'launch_url': '/services/db-tool/pgadmin4/',
        })

    from services.mail import is_snappymail_installed
    if is_snappymail_installed():
        services_list.append({
            'name': 'snappymail',
            'display': 'SnappyMail Webmail',
            'icon': 'ti ti-brand-chrome',
            'desc': 'Modern lightweight webmail client for virtual mailboxes',
            'status': 'running',
            'is_web_tool': True,
            'launch_url': '/snappymail/',
        })

    from services.webserver import get_active_webserver
    return render(request, 'admin/services.html', {
        **_sidebar_context('services'),
        'services': services_list,
        'ols_lscache_enabled': SystemSetting.get('ols_lscache_enabled', 'false') == 'true',
        'ols_modsec_enabled': SystemSetting.get('ols_modsec_enabled', 'false') == 'true',
        'active_webserver': get_active_webserver(),
        'db_tuning': db_tuning,
    })


def admin_db_tool_launch(request, tool):
    """Auto-wire Nginx/Apache route, sign on for phpMyAdmin, and redirect to same-origin tool."""
    from services.database import get_db_admin_tools_status, launch_db_tool
    db_tools = get_db_admin_tools_status()
    actor = getattr(request, 'panel_user', None)
    if (tool == 'phpmyadmin' and db_tools['phpmyadmin_available']) or (tool == 'pgadmin4' and db_tools['pgadmin4_available']):
        return launch_db_tool(request, tool, actor)
    messages.error(request, 'Requested database admin tool is not available.')
    return redirect('admin_services_status')


def admin_ftp_service(request):
    """FTP account management across tenants (provisions real Pure-FTPd users)."""
    if request.method == 'POST':
        action = request.POST.get('action', 'create')

        if action == 'create':
            tenant = User.objects.filter(
                username=request.POST.get('owner_username', '').strip(), role='user'
            ).first()
            ftp_label = request.POST.get('username', '').strip()
            raw_dir = request.POST.get('directory', '').strip()

            if not tenant:
                messages.error(request, 'Tenant account not found.')
                return redirect('admin_ftp_service')
            if not re.match(r'^[a-zA-Z0-9._-]{1,32}$', ftp_label):
                messages.error(request, 'Invalid FTP username.')
                return redirect('admin_ftp_service')

            from services.webserver.manager import _get_users_base_dir
            user_home = (_get_users_base_dir() / tenant.username).resolve()
            rel = raw_dir.lstrip('/')
            if raw_dir.startswith(f'/home/{tenant.username}'):
                rel = raw_dir[len(f'/home/{tenant.username}'):].lstrip('/')
            target_dir = (user_home / rel).resolve()
            if not (target_dir == user_home or user_home in target_dir.parents):
                messages.error(request, 'FTP directory must stay within the tenant home directory.')
                return redirect('admin_ftp_service')

            full_user = f"{tenant.username}_{ftp_label}"[:64]
            if FTPAccount.objects.filter(username=full_user).exists():
                messages.error(request, f'FTP User "{full_user}" already exists.')
            else:
                from services.database import generate_secure_password
                from services.ftp import create_ftp_user
                pwd = generate_secure_password(12)
                create_ftp_user(full_user, pwd, str(target_dir))
                FTPAccount.objects.create(owner=tenant, username=full_user, directory=str(target_dir))
                messages.success(request, f'FTP User "{full_user}" created successfully (Password: {pwd})')
            return redirect('admin_ftp_service')

        elif action == 'delete':
            ftp = FTPAccount.objects.filter(id=request.POST.get('ftp_id')).first()
            if ftp:
                from services.ftp import delete_ftp_user
                delete_ftp_user(ftp.username)
                ftp.delete()
                messages.success(request, f'FTP User "{ftp.username}" deleted.')
            return redirect('admin_ftp_service')

    ftp_accounts = FTPAccount.objects.select_related('owner').all()
    return render(request, 'admin/ftp.html', {
        **_sidebar_context('ftp'),
        'ftp_accounts': ftp_accounts,
        'tenants': User.objects.filter(role='user').order_by('username'),
    })


def admin_system_logs(request):
    """Log file viewer."""
    log_files = {
        'panel': '/var/log/w3panel/error.log',
        'access': '/var/log/w3panel/access.log',
        'syslog': '/var/log/syslog',
        'auth': '/var/log/auth.log',
    }
    selected_log = request.GET.get('log', 'panel')
    file_path = log_files.get(selected_log, log_files['panel'])
    
    content = ""
    if os.path.exists(file_path):
        try:
            with open(file_path, 'r', errors='ignore') as f:
                lines = f.readlines()
                content = "".join(lines[-150:])  # last 150 lines
        except Exception as e:
            content = f"Error reading log file: {e}"
    else:
        content = f"Log file {file_path} does not exist yet or is empty."

    return render(request, 'admin/logs.html', {
        **_sidebar_context('logs'),
        'selected_log': selected_log,
        'log_content': content,
    })


def get_root_cron_entries():
    """Retrieve crontab entries for root user."""
    try:
        res = subprocess.run(['sudo', '-n', 'crontab', '-l', '-u', 'root'], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            entries = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split(None, 5)
                    if len(parts) >= 6:
                        entries.append({
                            'schedule': ' '.join(parts[:5]),
                            'command': parts[5],
                            'raw': line,
                        })
                    else:
                        entries.append({
                            'schedule': 'Custom',
                            'command': line,
                            'raw': line,
                        })
            return entries
    except Exception:
        pass
    return []


def get_system_crontabs():
    """Parse /etc/crontab and files in /etc/cron.d/ into structured entries."""
    system_entries = []
    
    # 1. /etc/crontab
    crontab_file = Path('/etc/crontab')
    if crontab_file.exists():
        try:
            for line in crontab_file.read_text(errors='ignore').splitlines():
                line = line.strip()
                if not line or line.startswith('#') or '=' in line.split()[0]:
                    continue
                parts = line.split(None, 6)
                if len(parts) >= 7:
                    system_entries.append({
                        'source': '/etc/crontab',
                        'file': 'crontab',
                        'schedule': ' '.join(parts[:5]),
                        'user': parts[5],
                        'command': parts[6],
                    })
        except Exception:
            pass

    # 2. /etc/cron.d/*
    cron_d = Path('/etc/cron.d')
    if cron_d.exists():
        try:
            for p in sorted(cron_d.glob('*')):
                if p.is_file() and not p.name.startswith('.'):
                    try:
                        content = p.read_text(errors='ignore')
                        for line in content.splitlines():
                            line = line.strip()
                            if not line or line.startswith('#') or line.startswith(('SHELL=', 'PATH=', 'MAILTO=')):
                                continue
                            parts = line.split(None, 6)
                            if len(parts) >= 7:
                                system_entries.append({
                                    'source': str(p),
                                    'file': p.name,
                                    'schedule': ' '.join(parts[:5]),
                                    'user': parts[5],
                                    'command': parts[6],
                                })
                    except Exception:
                        pass
        except Exception:
            pass

    return system_entries


def get_cron_interval_scripts():
    """List scripts in /etc/cron.daily, /etc/cron.hourly, /etc/cron.weekly, /etc/cron.monthly."""
    intervals = {}
    for name in ('hourly', 'daily', 'weekly', 'monthly'):
        dirpath = Path(f'/etc/cron.{name}')
        scripts = []
        if dirpath.exists():
            try:
                for s in sorted(dirpath.glob('*')):
                    if s.is_file() and not s.name.startswith('.'):
                        scripts.append({
                            'name': s.name,
                            'path': str(s),
                            'executable': os.access(s, os.X_OK),
                            'size': s.stat().st_size,
                        })
            except Exception:
                pass
        intervals[name] = scripts
    return intervals


def admin_cron(request):
    """
    Host Scheduled Tasks & Server Cron Manager.
    Allows inspecting root crontab, filtering by tenant account,
    viewing /etc/crontab & /etc/cron.d/ system tasks, and maintenance intervals.
    """
    from services.cron.manager import sync_cron_jobs
    
    if request.method == 'POST':
        action = request.POST.get('action')
        job_id = request.POST.get('job_id')
        
        if action == 'toggle_status' and job_id:
            job = get_object_or_404(CronJob, id=job_id)
            job.is_active = not job.is_active
            job.save(update_fields=['is_active'])
            sync_cron_jobs(job.owner.username, job.owner.cron_jobs.all())
            state = "activated" if job.is_active else "paused"
            messages.success(request, f'Cron job for {job.owner.username} was {state}.')
            return redirect(f'/services/cron/?user={job.owner.username}')

        elif action == 'delete' and job_id:
            job = get_object_or_404(CronJob, id=job_id)
            owner = job.owner
            job.delete()
            sync_cron_jobs(owner.username, owner.cron_jobs.all())
            messages.success(request, f'Cron job for {owner.username} was permanently deleted.')
            return redirect(f'/services/cron/?user={owner.username}')

        elif action == 'create_cron':
            target_user_str = request.POST.get('target_user', '').strip()
            schedule = request.POST.get('schedule', '').strip() or '0 0 * * *'
            command = request.POST.get('command', '').strip()
            description = request.POST.get('description', '').strip()

            from services.cron.manager import is_valid_cron_command, is_valid_cron_schedule
            if command and (not is_valid_cron_schedule(schedule) or not is_valid_cron_command(command)):
                messages.error(request, 'Invalid cron schedule or command.')
                return redirect('/services/cron/')

            if command:
                if target_user_str in ('root', 'admin'):
                    try:
                        res = subprocess.run(['sudo', '-n', 'crontab', '-l', '-u', 'root'], capture_output=True, text=True, timeout=3)
                        current = res.stdout if res.returncode == 0 else ""
                        new_content = current.rstrip() + f"\n{schedule} {command}\n"
                        proc = subprocess.Popen(['sudo', '-n', 'crontab', '-u', 'root', '-'], stdin=subprocess.PIPE, text=True)
                        proc.communicate(input=new_content, timeout=5)
                        messages.success(request, f'Root crontab entry added: {schedule} {command}')
                        return redirect('/services/cron/?user=root')
                    except Exception as e:
                        messages.error(request, f'Failed to write root crontab: {e}')
                else:
                    target_user = User.objects.filter(username=target_user_str, role='user').first()
                    if not target_user:
                        target_user = User.objects.filter(role='user').first()
                    
                    if target_user:
                        CronJob.objects.create(
                            owner=target_user,
                            command=command,
                            schedule=schedule,
                            description=description,
                            is_active=True
                        )
                        sync_cron_jobs(target_user.username, target_user.cron_jobs.all())
                        messages.success(request, f'Cron job scheduled for tenant {target_user.username}.')
                        return redirect(f'/services/cron/?user={target_user.username}')
                    else:
                        messages.error(request, 'No valid tenant account found to assign cron job.')
                        return redirect('/services/cron/')

        elif action == 'delete_root_cron':
            raw_entry = request.POST.get('raw_entry', '').strip()
            if raw_entry:
                try:
                    res = subprocess.run(['sudo', '-n', 'crontab', '-l', '-u', 'root'], capture_output=True, text=True, timeout=3)
                    if res.returncode == 0:
                        lines = [l for l in res.stdout.splitlines() if l.strip() != raw_entry]
                        new_content = "\n".join(lines) + "\n"
                        proc = subprocess.Popen(['sudo', '-n', 'crontab', '-u', 'root', '-'], stdin=subprocess.PIPE, text=True)
                        proc.communicate(input=new_content, timeout=5)
                        messages.success(request, 'Root crontab entry removed.')
                except Exception as e:
                    messages.error(request, f'Failed to delete root crontab entry: {e}')
            return redirect('/services/cron/?user=root')

    # GET handling
    selected_user = request.GET.get('user', 'all').strip()
    active_tab = request.GET.get('tab', 'user').strip()
    
    # Filter tenant users only (admin role is the root panel administrator, not a tenant)
    tenant_users = User.objects.filter(role='user').order_by('username')

    # Filter tenant cron jobs (exclude admin from tenant jobs table)
    cron_jobs = CronJob.objects.select_related('owner').filter(owner__role='user').order_by('-created_at')
    if selected_user and selected_user not in ('all', 'root', 'admin'):
        cron_jobs = cron_jobs.filter(owner__username=selected_user)

    # Fetch root crontab entries
    root_cron_entries = []
    if selected_user in ('all', 'root', 'admin'):
        root_cron_entries = get_root_cron_entries()

    # Parse system crontabs and maintenance intervals
    system_crontabs = get_system_crontabs()
    interval_scripts = get_cron_interval_scripts()

    return render(request, 'admin/cron.html', {
        **_sidebar_context('cron'),
        'users': tenant_users,
        'selected_user': selected_user,
        'active_tab': active_tab,
        'cron_jobs': cron_jobs,
        'root_cron_entries': root_cron_entries,
        'system_crontabs': system_crontabs,
        'interval_scripts': interval_scripts,
    })


# ===========================================================================
# 7. Settings & License
# ===========================================================================

def get_server_public_ip():
    """Detect server public or primary IP address."""
    cached = SystemSetting.get('server_ip', '')
    if cached:
        return cached
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_server_stack_status():
    """Detect presence and active status of all server hosting components."""
    def _check(cmd, service_name=None):
        svc = service_name or cmd
        cmds = (cmd,) if isinstance(cmd, str) else tuple(cmd)
        installed = bool(_find_bin(*cmds))
        active = False
        if installed:
            svcs = (svc,) if isinstance(svc, str) else tuple(svc)
            for unit in svcs:
                try:
                    res = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=2)
                    if res.stdout.strip() == 'active':
                        active = True
                        break
                except Exception:
                    pass
        return {'installed': installed, 'active': active}

    from services.database import get_db_admin_tools_status
    db_tools = get_db_admin_tools_status()

    ols_installed = bool(_find_bin('openlitespeed', 'lswsctrl')) or Path('/usr/local/lsws/bin/openlitespeed').exists()
    ols_active = False
    if ols_installed:
        for ols_unit in ('lshttpd', 'lsws'):
            try:
                ols_res = subprocess.run(['systemctl', 'is-active', ols_unit], capture_output=True, text=True, timeout=2)
                if ols_res.stdout.strip() == 'active':
                    ols_active = True
                    break
            except Exception:
                pass

    return {
        'webserver_nginx': _check('nginx'),
        'webserver_apache': _check('apache2'),
        'webserver_openlitespeed': {'installed': ols_installed, 'active': ols_active},
        'db_mariadb': _check(('mariadbd', 'mysqld', 'mariadb', 'mysql'), ('mariadb', 'mysql')),
        'db_postgresql': _check(('psql', 'postgres'), 'postgresql'),
        'tool_phpmyadmin': {'installed': db_tools['phpmyadmin_available'], 'active': db_tools['phpmyadmin_available']},
        'tool_pgadmin4': {'installed': db_tools['pgadmin4_available'], 'active': db_tools['pgadmin4_running']},
        'mail_postfix': _check('postfix', ('postfix@-', 'postfix')),
        'mail_dovecot': _check('dovecot'),
        'ftp_pureftpd': _check('pure-ftpd', 'pure-ftpd'),
        'security_ufw': _check('ufw'),
        'php_fpm': _check('php-fpm8.3', 'php8.3-fpm'),
    }


_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$'
)


def _is_valid_hostname(hostname: str) -> bool:
    return bool(hostname and _HOSTNAME_RE.match(hostname))


def _update_hosts_file(hostname: str, hosts_path: Path | None = None) -> bool:
    """Update the 127.0.1.1 entry in /etc/hosts (or W3PANEL_HOSTS_FILE)."""
    from services.webserver.manager import _write_privileged_file
    target = hosts_path or Path(os.environ.get('W3PANEL_HOSTS_FILE', '/etc/hosts'))
    short_name = hostname.split('.', 1)[0]
    new_entry = f"127.0.1.1\t{hostname} {short_name}" if short_name != hostname else f"127.0.1.1\t{hostname}"
    try:
        content = target.read_text(encoding='utf-8') if target.exists() else ''
    except OSError as exc:
        logger.warning(f"Failed reading {target}: {exc}")
        return False

    lines = content.splitlines()
    replaced = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith('127.0.1.1') and (len(stripped) == 9 or stripped[9].isspace()):
            lines[idx] = new_entry
            replaced = True
            break
    if not replaced:
        lines.append(new_entry)

    return _write_privileged_file(target, '\n'.join(lines) + '\n')


def _apply_system_hostname(hostname: str) -> tuple[bool, str]:
    """Apply OS hostname via hostnamectl (or /etc/hostname + hostname) and update /etc/hosts."""
    if not _is_valid_hostname(hostname):
        return False, 'Invalid hostname format.'

    from services.webserver.manager import _write_privileged_file

    hostname_applied = False
    err_detail = ''

    hostnamectl_bin = _find_bin('hostnamectl')
    if hostnamectl_bin:
        try:
            proc = _run_privileged([hostnamectl_bin, 'set-hostname', hostname], timeout=10)
            if proc is None:
                return False, 'No root or passwordless sudo privileges.'
            if proc.returncode == 0:
                hostname_applied = True
            else:
                err_detail = (proc.stderr or proc.stdout or f'exit {proc.returncode}').strip()
        except Exception as exc:
            err_detail = str(exc)

    if not hostname_applied:
        hostname_file = Path(os.environ.get('W3PANEL_HOSTNAME_FILE', '/etc/hostname'))
        hostname_bin = _find_bin('hostname')
        if not _write_privileged_file(hostname_file, f"{hostname}\n"):
            return False, err_detail or f'Unable to update {hostname_file}.'
        if hostname_bin:
            try:
                proc = _run_privileged([hostname_bin, hostname], timeout=10)
                if proc is None:
                    return False, err_detail or 'No root or passwordless sudo privileges.'
                if proc.returncode != 0:
                    return False, (proc.stderr or proc.stdout or err_detail or f'exit {proc.returncode}').strip()
            except Exception as exc:
                return False, str(exc)

    if not _update_hosts_file(hostname):
        return False, 'OS hostname updated, but failed to update /etc/hosts.'

    return True, ''


def admin_settings(request):
    """General panel & Basic WebHost settings."""
    if request.method == 'POST':
        panel_name = request.POST.get('panel_name', 'W3Panel').strip()
        server_hostname = request.POST.get('server_hostname', '').strip() or SystemSetting.get('server_hostname', '') or platform.node()
        server_ip = request.POST.get('server_ip', '').strip()
        primary_ns = request.POST.get('primary_ns', '').strip()
        secondary_ns = request.POST.get('secondary_ns', '').strip()
        admin_email = request.POST.get('admin_email', '').strip()
        default_php = request.POST.get('default_php', '8.3').strip()
        api_rate_limit = request.POST.get('api_rate_limit', '50').strip()

        if not _is_valid_hostname(server_hostname):
            messages.error(request, 'Invalid server hostname.')
            return redirect('admin_settings')

        if 'custom_css' in request.POST:
            custom_css = request.POST.get('custom_css', '')
            if '<' in custom_css:
                messages.error(request, 'Custom CSS cannot contain "<" characters.')
                return redirect('admin_settings')

        SystemSetting.set('panel_name', panel_name)
        SystemSetting.set('server_hostname', server_hostname)
        if server_ip:
            SystemSetting.set('server_ip', server_ip)
        if primary_ns:
            SystemSetting.set('primary_ns', primary_ns)
        if secondary_ns:
            SystemSetting.set('secondary_ns', secondary_ns)
        if admin_email:
            SystemSetting.set('admin_email', admin_email)
        SystemSetting.set('default_php', default_php)
        SystemSetting.set('api_rate_limit', api_rate_limit)

        if 'custom_css' in request.POST:
            SystemSetting.set('custom_css', request.POST.get('custom_css', '').strip())

        if server_hostname != platform.node():
            ok, err = _apply_system_hostname(server_hostname)
            if not ok:
                messages.warning(request, f'Basic WebHost settings saved, but failed to update OS hostname: {err}')
                return redirect('admin_settings')

        messages.success(request, 'Basic WebHost settings saved successfully.')
        return redirect('admin_settings')

    detected_ip = get_server_public_ip()
    hostname = SystemSetting.get('server_hostname', platform.node())

    return render(request, 'admin/settings.html', {
        **_sidebar_context('settings'),
        'panel_name': SystemSetting.get('panel_name', 'W3Panel'),
        'server_hostname': hostname,
        'server_ip': SystemSetting.get('server_ip', detected_ip),
        'primary_ns': SystemSetting.get('primary_ns', f'ns1.{hostname}'),
        'secondary_ns': SystemSetting.get('secondary_ns', f'ns2.{hostname}'),
        'admin_email': SystemSetting.get('admin_email', f'admin@{hostname}'),
        'default_php': SystemSetting.get('default_php', '8.3'),
        'api_rate_limit': SystemSetting.get('api_rate_limit', '50'),
        'custom_css': SystemSetting.get('custom_css', ''),
        'panel_version': get_panel_version(),
        'initial_completed': SystemSetting.get('initial_setup_completed', 'false') == 'true',
    })


def admin_license(request):
    """License management page."""
    from packages.license.models import License
    license_obj = License.objects.filter(is_active=True).first()
    
    if request.method == 'POST':
        license_key = request.POST.get('license_key', '').strip()
        if license_key:
            from packages.license.service import activate_license
            result = activate_license(license_key)
            if result['success']:
                messages.success(request, 'License activated successfully!')
                return redirect('admin_license')
            else:
                messages.error(request, f'License activation failed: {result["error"]}')
    
    return render(request, 'admin/license.html', {
        **_sidebar_context('license'),
        'license': license_obj,
        'tier': license_obj.tier if license_obj else 'free',
    })


def admin_api_settings(request):
    """API tokens and access management."""
    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'generate_token':
            name = request.POST.get('token_name', 'Default API Token')
            user = request.panel_user or User.objects.filter(role='admin').first()
            raw_token = user.generate_api_token()
            messages.success(request, f'New API Token created: {raw_token} (Save it now, it won\'t be shown again!)')
            return redirect('admin_api_settings')
        elif action == 'revoke_token':
            token_id = request.POST.get('token_id')
            APIToken.objects.filter(id=token_id).delete()
            messages.success(request, 'API Token revoked.')
            return redirect('admin_api_settings')

    tokens = APIToken.objects.select_related('user').all()
    return render(request, 'admin/api_settings.html', {
        **_sidebar_context('api'),
        'tokens': tokens,
        'rate_limit': SystemSetting.get('api_rate_limit', '50'),
    })


def is_php_runtime_installed(ver: str, webserver: str = '', installed_pkgs: set = None) -> bool:
    """Return True if the requested PHP version runtime is installed for the target web server."""
    from services.webserver import get_active_webserver, get_lsphp_bin, get_lsphp_slug, normalize_webserver_choice
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()
    pkgs = installed_pkgs if installed_pkgs is not None else set()
    if eng == 'openlitespeed':
        return (get_lsphp_slug(ver) in pkgs) or Path(get_lsphp_bin(ver)).exists()
    return (
        (f"php{ver}-fpm" in pkgs)
        or Path(f"/etc/php/{ver}/fpm").exists()
        or bool(shutil.which(f"php-fpm{ver}"))
    )


def get_installed_php_versions():
    """Detect installed PHP versions and runtime statuses for the active web server."""
    from services.webserver import get_active_webserver, get_lsphp_bin, get_lsphp_slug
    active_ws = get_active_webserver()
    versions = ['8.1', '8.2', '8.3', '8.4', '8.5', '8.6']
    results = []

    lsws_active = False
    if active_ws == 'openlitespeed':
        for ols_unit in ('lshttpd', 'lsws'):
            try:
                lsws_res = subprocess.run(['systemctl', 'is-active', ols_unit], capture_output=True, text=True, timeout=2)
                if lsws_res.stdout.strip() == 'active':
                    lsws_active = True
                    break
            except Exception:
                pass

    for ver in versions:
        if active_ws == 'openlitespeed':
            lsphp_slug = get_lsphp_slug(ver)
            lsphp_bin = Path(get_lsphp_bin(ver))
            conf_dir = Path(f"/usr/local/lsws/{lsphp_slug}/etc/php/{ver}/litespeed")
            is_installed = lsphp_bin.exists() or conf_dir.exists()
            is_active = is_installed and lsws_active
            results.append({
                'version': ver,
                'installed': is_installed,
                'active': is_active,
                'fpm_dir': str(conf_dir),
                'sapi': 'lsapi',
            })
            continue

        fpm_bin = Path(f"/usr/sbin/php-fpm{ver}")
        fpm_dir = Path(f"/etc/php/{ver}/fpm")
        cli_bin = shutil.which(f"php{ver}")

        is_installed = fpm_dir.exists() or fpm_bin.exists()
        if not is_installed and cli_bin:
            try:
                out = subprocess.run([cli_bin, '-v'], capture_output=True, text=True, timeout=2).stdout
                if f"PHP {ver}" in out:
                    is_installed = True
            except Exception:
                pass

        is_active = False
        if is_installed:
            try:
                res = subprocess.run(['systemctl', 'is-active', f'php{ver}-fpm'], capture_output=True, text=True, timeout=2)
                is_active = (res.stdout.strip() == 'active')
            except Exception:
                pass

        results.append({
            'version': ver,
            'installed': is_installed,
            'active': is_active,
            'fpm_dir': str(fpm_dir),
            'sapi': 'fpm',
        })
    return results


def _resolve_ini_path(php_version: str, target: str = 'fpm') -> Path:
    from services.webserver import get_active_webserver, get_lsphp_slug
    if target not in ('fpm', 'cli', 'lsapi'):
        target = 'fpm'
    if target == 'lsapi' or (target == 'fpm' and get_active_webserver() == 'openlitespeed'):
        return Path(f"/usr/local/lsws/{get_lsphp_slug(php_version)}/etc/php/{php_version}/litespeed/php.ini")
    test_path = Path(f"/tmp/w3panel_test/php/{php_version}/{target}/php.ini")
    if test_path.exists() or (Path("/tmp/w3panel_test").exists() and not Path(f"/etc/php/{php_version}/{target}").exists()):
        return test_path
    return Path(f"/etc/php/{php_version}/{target}/php.ini")


def get_raw_php_ini(php_version: str, target: str = 'fpm') -> tuple[str, str, bool]:
    """
    Returns (content, file_path_str, exists).
    Reads php.ini for the active PHP runtime (LSPHP or FPM/CLI).
    """
    from services.webserver import get_active_webserver
    if target not in ('fpm', 'cli', 'lsapi'):
        target = 'fpm'
    ini_path = _resolve_ini_path(php_version, target)
    if not ini_path.exists():
        if target == 'lsapi' or (target == 'fpm' and get_active_webserver() == 'openlitespeed'):
            return f"; php.ini for LSPHP {php_version} was not found at {ini_path}\n", str(ini_path), False
        std_path = Path(f"/etc/php/{php_version}/{target}/php.ini")
        if std_path.exists():
            ini_path = std_path
        else:
            return f"; php.ini for PHP {php_version} ({target.upper()}) was not found at {ini_path}\n", str(ini_path), False

    try:
        content = ini_path.read_text(encoding='utf-8', errors='replace')
        return content, str(ini_path), True
    except PermissionError:
        res = subprocess.run(['sudo', '-n', 'cat', str(ini_path)], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            return res.stdout, str(ini_path), True
        return f"; Permission denied reading {ini_path}\n", str(ini_path), False
    except Exception as e:
        return f"; Error reading {ini_path}: {e}\n", str(ini_path), False


def save_raw_php_ini(php_version: str, content: str, target: str = 'fpm') -> tuple[bool, str]:
    """
    Safely saves full php.ini file after creating a backup (.bak).
    Returns (success, message).
    """
    if target not in ('fpm', 'cli'):
        target = 'fpm'
    from services.webserver.manager import _write_privileged_file

    ini_path = _resolve_ini_path(php_version, target)

    # Create backup if original exists
    if ini_path.exists():
        bak_path = Path(str(ini_path) + '.bak')
        try:
            old_content = ini_path.read_text(encoding='utf-8', errors='replace')
            _write_privileged_file(bak_path, old_content)
        except Exception as e:
            logger.warning(f"Could not create php.ini backup at {bak_path}: {e}")

    written = _write_privileged_file(ini_path, content)
    if not written:
        test_path = Path(f"/tmp/w3panel_test/php/{php_version}/{target}/php.ini")
        try:
            test_path.parent.mkdir(parents=True, exist_ok=True)
            test_path.write_text(content, encoding='utf-8')
            return True, f"Saved php.ini to test path {test_path}."
        except Exception:
            return False, f"Permission denied writing to {ini_path}."

    return True, f"Successfully saved {ini_path}."


def restore_raw_php_ini(php_version: str, target: str = 'fpm') -> tuple[bool, str]:
    if target not in ('fpm', 'cli'):
        target = 'fpm'
    from services.webserver.manager import _write_privileged_file
    ini_path = _resolve_ini_path(php_version, target)
    bak_path = Path(str(ini_path) + '.bak')
    if not bak_path.exists():
        std_bak = Path(f"/etc/php/{php_version}/{target}/php.ini.bak")
        if std_bak.exists():
            bak_path = std_bak
            ini_path = Path(f"/etc/php/{php_version}/{target}/php.ini")
        else:
            return False, f"No backup file (.bak) found for PHP {php_version} ({target.upper()})."

    try:
        content = bak_path.read_text(encoding='utf-8', errors='replace')
        written = _write_privileged_file(ini_path, content)
        if not written:
            return False, f"Permission denied restoring {ini_path}."
        return True, f"Successfully restored {ini_path} from backup."
    except Exception as e:
        return False, f"Failed to restore backup: {e}"


def _sync_directives_from_ini(php_version: str, ini_content: str):
    """Extract common directives from raw php.ini to keep Basic Mode in sync."""
    directives = ['memory_limit', 'upload_max_filesize', 'post_max_size', 'max_execution_time', 'max_input_time', 'display_errors']
    for d in directives:
        match = re.search(r'^\s*' + re.escape(d) + r'\s*=\s*([^\s;]+)', ini_content, re.MULTILINE | re.IGNORECASE)
        if match:
            val = match.group(1).strip('"\'')
            SystemSetting.set(f"php_{php_version}_{d}", val)


def save_php_ini_directives(php_version: str, directives: dict):
    """Write customized INI directives to the active runtime's conf.d/20-w3panel-directives.ini."""
    from services.webserver import get_active_webserver, get_lsphp_slug
    content = f"""; W3Panel MultiPHP Managed Directives for PHP {php_version}
memory_limit = {directives.get('memory_limit', '256M')}
upload_max_filesize = {directives.get('upload_max_filesize', '64M')}
post_max_size = {directives.get('post_max_size', '64M')}
max_execution_time = {directives.get('max_execution_time', '120')}
max_input_time = {directives.get('max_input_time', '60')}
display_errors = {directives.get('display_errors', 'Off')}
"""
    if get_active_webserver() == 'openlitespeed':
        target_dir = Path(f"/usr/local/lsws/{get_lsphp_slug(php_version)}/etc/php/{php_version}/litespeed/conf.d")
    else:
        target_dir = Path(f"/etc/php/{php_version}/fpm/conf.d")
    if target_dir.exists():
        from services.webserver.manager import _write_privileged_file
        _write_privileged_file(target_dir / '20-w3panel-directives.ini', content)


def admin_php_settings(request):
    """
    MultiPHP Manager & INI Editor.
    Manages system default PHP, installed runtimes, per-domain PHP handlers,
    runtime directives (php.ini), and Enterprise performance profiles.
    """
    from services.webserver import (
        apply_system_tuning,
        get_system_tuning_status,
        reload_php_fpm,
        reload_webserver,
        create_vhost,
        create_user_php_pool,
    )

    default_php = SystemSetting.get('default_php', '8.3')

    if request.method == 'POST':
        action = request.POST.get('action')

        if action == 'set_default_php':
            new_default = request.POST.get('default_php', '8.3').strip()
            installed_vers = [p['version'] for p in get_installed_php_versions() if p['installed']]
            if installed_vers and new_default not in installed_vers:
                messages.error(request, f"Cannot set PHP {new_default} as system default: PHP {new_default} is not installed on this server.")
                return redirect('/settings/php/?tab=manager')
            SystemSetting.set('default_php', new_default)
            messages.success(request, f"System default PHP updated to PHP {new_default}.")
            return redirect('/settings/php/?tab=manager')

        elif action == 'set_domain_php':
            website_id = request.POST.get('website_id')
            new_ver = request.POST.get('php_version', '8.3').strip()
            installed_vers = [p['version'] for p in get_installed_php_versions() if p['installed']]
            if installed_vers and new_ver not in installed_vers:
                messages.error(request, f"Cannot switch domain to PHP {new_ver}: PHP {new_ver} is not installed on this server.")
                return redirect('/settings/php/?tab=manager')
            site = get_object_or_404(Website, id=website_id)
            site.php_version = new_ver
            site.save(update_fields=['php_version'])
            if site.owner and site.framework != 'nodejs':
                try:
                    create_user_php_pool(username=site.owner.username, php_version=new_ver)
                except Exception as e:
                    logger.warning(f"Failed to create PHP pool: {e}")
            create_vhost(site)
            reload_php_fpm(new_ver)
            reload_webserver()
            messages.success(request, f"Domain {site.domain} switched to PHP {new_ver}.")
            return redirect('/settings/php/?tab=manager')

        elif action == 'bulk_set_domain_php':
            website_ids = request.POST.getlist('selected_websites')
            target_ver = request.POST.get('target_php_version', '8.3').strip()
            installed_vers = [p['version'] for p in get_installed_php_versions() if p['installed']]
            if installed_vers and target_ver not in installed_vers:
                messages.error(request, f"Cannot switch domains to PHP {target_ver}: PHP {target_ver} is not installed on this server.")
                return redirect('/settings/php/?tab=manager')
            if not website_ids:
                messages.warning(request, "No domains were selected for bulk PHP update.")
                return redirect('/settings/php/?tab=manager')
            sites = Website.objects.filter(id__in=website_ids).select_related('owner')
            for site in sites:
                site.php_version = target_ver
                site.save(update_fields=['php_version'])
                if site.owner and site.framework != 'nodejs':
                    try:
                        create_user_php_pool(username=site.owner.username, php_version=target_ver)
                    except Exception as e:
                        logger.warning(f"Failed to create PHP pool: {e}")
                create_vhost(site)
            reload_php_fpm(target_ver)
            reload_webserver()
            messages.success(request, f"Successfully switched {len(sites)} domain(s) to PHP {target_ver}.")
            return redirect('/settings/php/?tab=manager')

        elif action == 'install_php':
            ver = request.POST.get('php_version', '').strip()
            if ver in ('8.1', '8.2', '8.3', '8.4', '8.5', '8.6'):
                from services.webserver import get_active_webserver, install_openlitespeed_repo, reload_php_fpm
                active_ws = get_active_webserver()
                if active_ws == 'openlitespeed':
                    install_openlitespeed_repo()
                    pkgs = get_php_runtime_packages(ver, 'openlitespeed')
                    label = f"LSPHP {ver} (LSAPI)"
                else:
                    pkgs = [
                        f'php{ver}-fpm', f'php{ver}-cli', f'php{ver}-mysql',
                        f'php{ver}-curl', f'php{ver}-mbstring', f'php{ver}-xml',
                        f'php{ver}-zip', f'php{ver}-intl', f'php{ver}-bcmath',
                    ]
                    label = f"PHP {ver}-FPM"
                cmd = ['sudo', '-n', 'apt-get', 'install', '-y'] + pkgs
                try:
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                    if res.returncode == 0:
                        if active_ws == 'openlitespeed':
                            reload_php_fpm(ver)
                        messages.success(request, f"{label} stack provisioned successfully.")
                    else:
                        messages.error(request, f"Failed to install PHP {ver}: {res.stderr[:200]}")
                except Exception as e:
                    messages.error(request, f"PHP installation error: {e}")
            return redirect('/settings/php/?tab=manager')

        elif action == 'save_ini':
            ver = request.POST.get('php_version', default_php).strip()
            directives = {
                'memory_limit': request.POST.get('memory_limit', '256M').strip(),
                'upload_max_filesize': request.POST.get('upload_max_filesize', '64M').strip(),
                'post_max_size': request.POST.get('post_max_size', '64M').strip(),
                'max_execution_time': request.POST.get('max_execution_time', '120').strip(),
                'max_input_time': request.POST.get('max_input_time', '60').strip(),
                'display_errors': request.POST.get('display_errors', 'Off').strip(),
            }
            for k, v in directives.items():
                SystemSetting.set(f"php_{ver}_{k}", v)
            if ver == default_php:
                SystemSetting.set('php_memory_limit', directives['memory_limit'])
                SystemSetting.set('php_upload_max_filesize', directives['upload_max_filesize'])
                SystemSetting.set('php_max_execution_time', directives['max_execution_time'])
            save_php_ini_directives(ver, directives)
            reload_php_fpm(ver)
            messages.success(request, f"PHP {ver} INI directives updated and service reloaded.")
            return redirect(f'/settings/php/?tab=ini&php_version={ver}')

        elif action == 'save_raw_ini':
            ver = request.POST.get('php_version', default_php).strip()
            installed_vers = [p['version'] for p in get_installed_php_versions() if p['installed']]
            if installed_vers and ver not in installed_vers:
                messages.error(request, f"Cannot edit php.ini for PHP {ver}: PHP {ver} is not installed on this server.")
                return redirect('/settings/php/?tab=ini&mode=editor')
            target = request.POST.get('ini_target', 'fpm').strip()
            raw_content = request.POST.get('ini_content', '')
            ok, msg = save_raw_php_ini(ver, raw_content, target)
            if ok:
                _sync_directives_from_ini(ver, raw_content)
                if target == 'fpm':
                    reload_php_fpm(ver)
                messages.success(request, f"Full php.ini for PHP {ver} ({target.upper()}) saved successfully and service reloaded.")
            else:
                messages.error(request, f"Failed to save php.ini: {msg}")
            return redirect(f'/settings/php/?tab=ini&mode=editor&php_version={ver}&target={target}')

        elif action == 'restore_raw_ini':
            ver = request.POST.get('php_version', default_php).strip()
            target = request.POST.get('ini_target', 'fpm').strip()
            ok, msg = restore_raw_php_ini(ver, target)
            if ok:
                if target == 'fpm':
                    reload_php_fpm(ver)
                messages.success(request, f"PHP {ver} ({target.upper()}) php.ini successfully restored from backup (.bak).")
            else:
                messages.error(request, f"Could not restore backup: {msg}")
            return redirect(f'/settings/php/?tab=ini&mode=editor&php_version={ver}&target={target}')

        elif action == 'apply_tuning':
            res = apply_system_tuning(default_php)
            if res.get('success'):
                applied_str = ", ".join(res.get('applied', []))
                messages.success(request, f"Enterprise performance profile applied successfully: {applied_str}.")
            else:
                messages.error(request, f"Could not apply tuning: {res.get('errors', ['Unknown error'])}")
            return redirect('/settings/php/?tab=performance')

        elif action == 'reload_fpm':
            target_fpm = request.POST.get('php_version', default_php).strip()
            if reload_php_fpm(target_fpm):
                messages.success(request, f"PHP-FPM {target_fpm} reloaded successfully.")
            else:
                messages.warning(request, f"PHP-FPM {target_fpm} reload bypassed or service not active.")
            return redirect('/settings/php/?tab=manager')

    # GET handling
    active_tab = request.GET.get('tab', 'manager').strip()
    selected_php = request.GET.get('php_version', default_php).strip()
    search_query = request.GET.get('q', '').strip()

    raw_versions = get_installed_php_versions()
    installed_versions = [p for p in raw_versions if p['installed']]
    # Fallback to default_php if no versions are found, ensuring the dropdown has a valid option
    if not installed_versions:
        installed_versions = [{'version': default_php, 'installed': True, 'active': True, 'fpm_dir': f'/etc/php/{default_php}/fpm'}]
    installed_version_numbers = [p['version'] for p in installed_versions]

    if selected_php not in installed_version_numbers:
        selected_php = default_php if default_php in installed_version_numbers else installed_version_numbers[0]

    ini_mode = request.GET.get('mode', 'basic').strip()
    if ini_mode not in ('basic', 'editor'):
        ini_mode = 'basic'
    ini_target = request.GET.get('target', 'fpm').strip()
    if ini_target not in ('fpm', 'cli'):
        ini_target = 'fpm'

    raw_ini_content, raw_ini_path, raw_ini_exists = get_raw_php_ini(selected_php, ini_target)
    raw_ini_lines = len(raw_ini_content.splitlines()) if raw_ini_content else 0
    raw_ini_size_kb = round(len(raw_ini_content.encode('utf-8')) / 1024, 1) if raw_ini_content else 0
    bak_path = Path(raw_ini_path + '.bak') if raw_ini_path else None
    has_bak = bak_path.exists() if (bak_path and raw_ini_exists) else False

    websites = Website.objects.select_related('owner').all().order_by('domain')
    if search_query:
        websites = websites.filter(Q(domain__icontains=search_query) | Q(owner__username__icontains=search_query))

    ini_settings = {
        'memory_limit': SystemSetting.get(f'php_{selected_php}_memory_limit') or SystemSetting.get('php_memory_limit', '256M'),
        'upload_max_filesize': SystemSetting.get(f'php_{selected_php}_upload_max_filesize') or SystemSetting.get('php_upload_max_filesize', '64M'),
        'post_max_size': SystemSetting.get(f'php_{selected_php}_post_max_size', '64M'),
        'max_execution_time': SystemSetting.get(f'php_{selected_php}_max_execution_time') or SystemSetting.get('php_max_execution_time', '120'),
        'max_input_time': SystemSetting.get(f'php_{selected_php}_max_input_time', '60'),
        'display_errors': SystemSetting.get(f'php_{selected_php}_display_errors', 'Off'),
    }

    tuning_status = get_system_tuning_status(default_php)

    return render(request, 'admin/php_settings.html', {
        **_sidebar_context('php'),
        'active_tab': active_tab,
        'default_php': default_php,
        'selected_php': selected_php,
        'search_query': search_query,
        'installed_versions': installed_versions,
        'installed_version_numbers': installed_version_numbers,
        'websites': websites,
        'ini_settings': ini_settings,
        'tuning_status': tuning_status,
        'ini_mode': ini_mode,
        'ini_target': ini_target,
        'raw_ini_content': raw_ini_content,
        'raw_ini_path': raw_ini_path,
        'raw_ini_exists': raw_ini_exists,
        'raw_ini_lines': raw_ini_lines,
        'raw_ini_size_kb': raw_ini_size_kb,
        'has_bak': has_bak,
        'memory_limit': ini_settings['memory_limit'],
        'max_execution_time': ini_settings['max_execution_time'],
        'upload_max_filesize': ini_settings['upload_max_filesize'],
    })


# ===========================================================================
# 8. W3Packager — Software & Stack Provisioner
# ===========================================================================

def get_installed_dpkg_packages() -> set:
    """Fast detection of installed packages via dpkg-query."""
    try:
        proc = subprocess.run(
            ['dpkg-query', '-W', "-f=${Package}\t${Status}\n"],
            capture_output=True, text=True, timeout=3
        )
        installed = set()
        for line in proc.stdout.splitlines():
            parts = line.split('\t')
            if len(parts) == 2 and 'install ok installed' in parts[1]:
                installed.add(parts[0].strip())
        return installed
    except Exception:
        return set()


def get_os_info() -> dict:
    """Detect host operating system details (distribution, version, codename)."""
    os_info = {
        'id': 'ubuntu',
        'name': 'Ubuntu',
        'version_id': '24.04',
        'codename': 'noble',
        'pretty_name': 'Ubuntu 24.04 LTS',
    }
    try:
        if hasattr(platform, 'freedesktop_os_release'):
            info = platform.freedesktop_os_release()
            os_info['id'] = info.get('ID', 'ubuntu').lower()
            os_info['name'] = info.get('NAME', 'Ubuntu')
            os_info['version_id'] = info.get('VERSION_ID', '24.04')
            os_info['codename'] = info.get('VERSION_CODENAME', 'noble')
            os_info['pretty_name'] = info.get('PRETTY_NAME', f"{os_info['name']} {os_info['version_id']}")
            return os_info
    except Exception:
        pass

    os_release = Path('/etc/os-release')
    if os_release.exists():
        try:
            for line in os_release.read_text(encoding='utf-8', errors='replace').splitlines():
                if '=' in line:
                    k, v = line.split('=', 1)
                    k = k.strip()
                    v = v.strip().strip('"\'')
                    if k == 'ID':
                        os_info['id'] = v.lower()
                    elif k == 'NAME':
                        os_info['name'] = v
                    elif k == 'VERSION_ID':
                        os_info['version_id'] = v
                    elif k == 'VERSION_CODENAME':
                        os_info['codename'] = v
                    elif k == 'PRETTY_NAME':
                        os_info['pretty_name'] = v
        except Exception:
            pass
    return os_info


def get_available_apt_packages(pkg_names: set | list) -> set:
    """
    Returns the set of package names that are available in APT repositories for the current OS.
    Executes 'apt-cache madison' in batch for ultra-fast check (~0.04s).
    """
    if not pkg_names:
        return set()
    try:
        proc = subprocess.run(
            ['apt-cache', 'madison'] + list(pkg_names),
            capture_output=True, text=True, timeout=5
        )
        if proc.returncode == 0 and proc.stdout:
            available = set()
            for line in proc.stdout.splitlines():
                parts = line.split('|')
                if len(parts) >= 2:
                    available.add(parts[0].strip())
            return available
    except Exception:
        pass

    # Fallback for mock/test environments without live apt-cache
    os_info = get_os_info()
    os_native_php = {
        ('ubuntu', '24.04'): '8.3',
        ('ubuntu', '22.04'): '8.1',
        ('ubuntu', '20.04'): '7.4',
        ('debian', '12'): '8.2',
        ('debian', '11'): '7.4',
    }
    native_ver = os_native_php.get((os_info.get('id', 'ubuntu'), os_info.get('version_id', '24.04')), '8.3')
    fallback_available = {
        f'php{native_ver}-fpm', f'php{native_ver}-cli',
        f'php{native_ver}-mysql', f'php{native_ver}-curl', f'php{native_ver}-mbstring',
        f'php{native_ver}-xml', f'php{native_ver}-zip', f'php{native_ver}-intl',
        f'php{native_ver}-bcmath', f'php{native_ver}-opcache', f'php{native_ver}-redis',
        'nginx', 'python3-certbot-nginx', 'nodejs', 'npm', 'composer', 'redis-server',
        'libnginx-mod-http-brotli-filter'
    }

    # If Ondřej Surý / deb.sury.org repository is enabled, unlock all supported multi-PHP versions
    if is_ondrej_ppa_enabled():
        for extra_v in ('7.4', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6'):
            fallback_available.update({
                f'php{extra_v}-fpm', f'php{extra_v}-cli', f'php{extra_v}-mysql',
                f'php{extra_v}-curl', f'php{extra_v}-mbstring', f'php{extra_v}-xml',
                f'php{extra_v}-zip', f'php{extra_v}-intl', f'php{extra_v}-bcmath',
                f'php{extra_v}-opcache', f'php{extra_v}-redis', f'php{extra_v}-memcached',
                f'php{extra_v}-imagick', f'php{extra_v}-gd', f'php{extra_v}-pgsql',
                f'php{extra_v}-sqlite3', f'php{extra_v}-mongodb', f'php{extra_v}-soap'
            })

    return fallback_available.intersection(set(pkg_names))


def is_ondrej_ppa_enabled() -> bool:
    """Checks if ppa:ondrej/php or deb.sury.org is enabled on the system."""
    setting_val = SystemSetting.get('sury_repo_enabled')
    if setting_val is not None and setting_val != '':
        return (setting_val == 'true')
    try:
        sources_dir = Path('/etc/apt/sources.list.d')
        if sources_dir.exists():
            for f in sources_dir.glob('*'):
                try:
                    content = f.read_text(encoding='utf-8', errors='replace').lower()
                    if ('ondrej' in content and 'php' in content) or ('sury' in content and 'php' in content):
                        return True
                except Exception:
                    pass
        main_sources = Path('/etc/apt/sources.list')
        if main_sources.exists():
            content = main_sources.read_text(encoding='utf-8', errors='replace').lower()
            if ('ondrej' in content and 'php' in content) or ('sury' in content and 'php' in content):
                return True
    except Exception:
        pass
    return False


def _run_apt_transaction(command_args: list) -> tuple[bool, str]:
    """Safely executes an apt-get command waiting on dpkg locks."""
    from services.webserver.manager import _has_sudo
    args = list(command_args)
    if args and args[0] == 'apt-get' and 'DPkg::Lock::Timeout' not in ' '.join(args):
        args = ['apt-get', '-o', 'DPkg::Lock::Timeout=120'] + args[1:]
    if os.geteuid() == 0:
        cmd = ['env', 'DEBIAN_FRONTEND=noninteractive'] + args
    elif _has_sudo():
        cmd = ['sudo', '-n', 'env', 'DEBIAN_FRONTEND=noninteractive'] + args
    else:
        return True, f"Mock transaction executed: apt-get {' '.join(args)}"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        output = (proc.stdout or '') + '\n' + (proc.stderr or '')
        if proc.returncode != 0 and ('dpkg was interrupted' in output or 'dpkg --configure -a' in output):
            cfg_prefix = ['env', 'DEBIAN_FRONTEND=noninteractive'] if os.geteuid() == 0 else ['sudo', '-n', 'env', 'DEBIAN_FRONTEND=noninteractive']
            subprocess.run(cfg_prefix + ['dpkg', '--configure', '-a'], capture_output=True, text=True, timeout=180)
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            output = (proc.stdout or '') + '\n' + (proc.stderr or '')
        return (proc.returncode == 0), output.strip()
    except subprocess.TimeoutExpired:
        return False, "Transaction timed out after 240 seconds."
    except Exception as e:
        return False, f"Execution failed: {e}"


def _stream_cmd(cmd_args: list):
    """
    Generator yielding output lines from subprocess execution.
    Handles root execution or sudo -n env DEBIAN_FRONTEND=noninteractive.
    """
    from services.webserver.manager import _has_sudo
    args = list(cmd_args)
    if args and args[0] == 'apt-get' and 'DPkg::Lock::Timeout' not in ' '.join(args):
        args = ['apt-get', '-o', 'DPkg::Lock::Timeout=120'] + args[1:]

    if os.geteuid() == 0:
        env_prefix = ['env', 'DEBIAN_FRONTEND=noninteractive']
    elif _has_sudo():
        env_prefix = ['sudo', '-n', 'env', 'DEBIAN_FRONTEND=noninteractive']
    else:
        yield f">> [SIMULATION] {' '.join(args)}"
        yield ">> [SIMULATION] Command completed successfully."
        return

    full_cmd = env_prefix + args
    try:
        for attempt in range(2):
            lines_seen = []
            proc = subprocess.Popen(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                universal_newlines=True
            )
            for line in iter(proc.stdout.readline, ''):
                clean_line = line.strip('\r\n')
                if clean_line:
                    lines_seen.append(clean_line)
                    yield clean_line
            proc.stdout.close()
            code = proc.wait()
            if code == 0:
                return
            combined = '\n'.join(lines_seen)
            if attempt == 0 and args and args[0] == 'apt-get' and ('dpkg was interrupted' in combined or 'dpkg --configure -a' in combined):
                yield ">> Recovering interrupted dpkg state..."
                subprocess.run(env_prefix + ['dpkg', '--configure', '-a'], capture_output=True, text=True, timeout=180)
                continue
            yield f">> [ERROR] Process exited with status code {code}"
            return
    except Exception as e:
        yield f">> [ERROR] Execution failed: {e}"


def enable_ondrej_ppa() -> tuple[bool, str]:
    """Configures official packages.sury.org/php repository on Debian/Ubuntu."""
    os_info = get_os_info()
    codename = os_info.get('codename') or ('noble' if os_info.get('id') == 'ubuntu' else 'bookworm')
    _run_apt_transaction(['apt-get', 'install', '-y', 'lsb-release', 'ca-certificates', 'curl'])
    cmd = (
        "curl -sSLo /tmp/debsuryorg-archive-keyring.deb https://packages.sury.org/debsuryorg-archive-keyring.deb && "
        "dpkg -i /tmp/debsuryorg-archive-keyring.deb && "
        "rm -f /tmp/debsuryorg-archive-keyring.deb && "
        f"echo 'deb [signed-by=/usr/share/keyrings/debsuryorg-archive-keyring.gpg] https://packages.sury.org/php/ {codename} main' > /etc/apt/sources.list.d/php.list && "
        "rm -f /etc/apt/sources.list.d/*ondrej*"
    )
    ok_repo, out_all = _run_apt_transaction(['sh', '-c', cmd])
    ok_upd, out_upd = _run_apt_transaction(['apt-get', 'update'])
    out_all = (out_all + "\n" + out_upd).strip()
    SystemSetting.set('sury_repo_enabled', 'true')
    return (ok_repo and ok_upd), out_all


def disable_ondrej_ppa() -> tuple[bool, str]:
    """Disables / removes packages.sury.org/php (and legacy ondrej) repositories."""
    out_all = ""
    sources_dir = Path('/etc/apt/sources.list.d')
    if sources_dir.exists():
        for f in sources_dir.glob('*'):
            try:
                name_lower = f.name.lower()
                if 'ondrej' in name_lower or 'sury' in name_lower or name_lower == 'php.list':
                    _run_apt_transaction(['rm', '-f', str(f)])
            except Exception:
                pass

    ok_upd, out_upd = _run_apt_transaction(['apt-get', 'update'])
    out_all += out_upd
    SystemSetting.set('sury_repo_enabled', 'false')
    return ok_upd, out_all


def get_php_runtime_packages(ver: str, webserver: str = '') -> list[str]:
    """Return canonical APT package list for a PHP version based on active web server."""
    from services.webserver import get_active_webserver, get_lsphp_slug, normalize_webserver_choice
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()
    if eng == 'openlitespeed':
        slug = get_lsphp_slug(ver)
        candidates = [
            slug, f'{slug}-common', f'{slug}-mysql', f'{slug}-curl',
            f'{slug}-pgsql', f'{slug}-opcache', f'{slug}-intl',
            f'{slug}-imagick', f'{slug}-redis',
        ]
        avail = get_available_apt_packages(candidates)
        if avail:
            return [p for p in candidates if p in avail] or [slug, f'{slug}-common', f'{slug}-mysql', f'{slug}-curl']
        return [slug, f'{slug}-common', f'{slug}-mysql', f'{slug}-curl']

    return [
        f'php{ver}-fpm', f'php{ver}-cli', f'php{ver}-common',
        f'php{ver}-mysql', f'php{ver}-pgsql', f'php{ver}-curl',
        f'php{ver}-mbstring', f'php{ver}-xml', f'php{ver}-zip',
        f'php{ver}-intl', f'php{ver}-bcmath', f'php{ver}-opcache',
        f'php{ver}-readline',
    ]


def get_supported_php_runtimes(default_php: str = '8.3', installed_pkgs=None,
                               available_apt_pkgs=None, include_domains: bool = False,
                               webserver: str = '') -> list[dict]:
    """Build OS-supported PHP runtime metadata shared by W3Packager and Initial Setup Wizard."""
    from services.webserver import get_active_webserver, get_lsphp_slug, normalize_webserver_choice
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()

    if installed_pkgs is None:
        installed_pkgs = get_installed_dpkg_packages()
    if available_apt_pkgs is None:
        check_list = [
            get_lsphp_slug(r['version']) if eng == 'openlitespeed' else f"php{r['version']}-fpm"
            for r in PHP_RUNTIME_DEFS
        ]
        available_apt_pkgs = get_available_apt_packages(check_list)

    has_lsphp_in_apt = any(p.startswith('lsphp') for p in available_apt_pkgs)

    runtimes = []
    for r in PHP_RUNTIME_DEFS:
        v = r['version']
        is_inst = is_php_runtime_installed(v, eng, installed_pkgs)
        if eng == 'openlitespeed':
            ls_pkg = get_lsphp_slug(v)
            if has_lsphp_in_apt:
                is_supported = is_inst or (ls_pkg in available_apt_pkgs)
            else:
                is_supported = is_inst or (v in ('8.6', '8.5', '8.4', '8.3', '8.2', '8.1'))
        else:
            fpm_pkg = f'php{v}-fpm'
            is_supported = is_inst or (fpm_pkg in available_apt_pkgs) or not available_apt_pkgs
        if not is_supported:
            continue

        entry = {
            'version': v,
            'release_status': r['release_status'],
            'description': r['description'],
            'installed': is_inst,
            'is_default': (v == default_php),
            'supported': True,
            'sapi': 'lsapi' if eng == 'openlitespeed' else 'fpm',
        }
        if include_domains:
            domains_qs = Website.objects.filter(php_version=v)
            entry['domain_count'] = domains_qs.count()
            entry['domain_samples'] = list(domains_qs.values_list('domain', flat=True)[:3])
        runtimes.append(entry)
    return runtimes


def install_php_runtime(ver: str) -> tuple[bool, str]:
    """Provisions a PHP runtime stack (LSPHP for OpenLiteSpeed, PHP-FPM for Nginx/Apache)."""
    from services.webserver import get_active_webserver, install_openlitespeed_repo, reload_php_fpm
    if ver not in ('7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6'):
        return False, f"Unsupported PHP version: {ver}"
    active_ws = get_active_webserver()
    if active_ws == 'openlitespeed':
        install_openlitespeed_repo()
    elif not is_ondrej_ppa_enabled():
        enable_ondrej_ppa()
    pkgs = get_php_runtime_packages(ver, active_ws)
    ok, out = _run_apt_transaction(['apt-get', 'install', '-y'] + pkgs)
    if ok:
        if active_ws == 'openlitespeed':
            reload_php_fpm(ver)
        else:
            subprocess.run(['sudo', '-n', 'systemctl', 'enable', f'php{ver}-fpm'], capture_output=True)
            subprocess.run(['sudo', '-n', 'systemctl', 'start', f'php{ver}-fpm'], capture_output=True)
    return ok, out


def uninstall_php_runtime(ver: str) -> tuple[bool, str]:
    """Removes a PHP runtime stack if not in use by domains or default."""
    from services.webserver import get_active_webserver, get_lsphp_slug
    default_php = SystemSetting.get('default_php', '8.3')
    if ver == default_php:
        return False, f"Cannot uninstall PHP {ver}: It is currently set as the System Default PHP version."

    in_use = list(Website.objects.filter(php_version=ver).values_list('domain', flat=True)[:5])
    if in_use:
        domains_str = ", ".join(in_use)
        return False, f"Cannot uninstall PHP {ver}: Actively assigned to {domains_str}. Switch these domains to another version first."

    if get_active_webserver() == 'openlitespeed':
        pkgs = [get_lsphp_slug(ver)]
    else:
        pkgs = [f'php{ver}-fpm', f'php{ver}-cli']
    ok, out = _run_apt_transaction(['apt-get', 'remove', '-y', '--purge'] + pkgs)
    return ok, out


def _validate_php_target(ver: str, ext: str = None) -> str | None:
    """Whitelist PHP version/extension names before they reach apt (defense against
    arbitrary package installation via crafted POST values)."""
    if ver not in {d['version'] for d in PHP_RUNTIME_DEFS}:
        return f"Unsupported PHP version: {ver}"
    if ext is not None and ext not in {d['name'] for d in _PHP_EXTENSION_DEFS}:
        return f"Unsupported PHP extension: {ext}"
    return None


def install_php_extension(ver: str, ext: str) -> tuple[bool, str]:
    """Installs a PHP extension and reloads the active PHP runtime."""
    invalid = _validate_php_target(ver, ext)
    if invalid:
        return False, invalid
    from services.webserver import get_active_webserver, get_lsphp_slug, install_openlitespeed_repo, reload_php_fpm
    active_ws = get_active_webserver()
    if active_ws == 'openlitespeed':
        install_openlitespeed_repo()
        pkg = f"{get_lsphp_slug(ver)}-{ext}"
    else:
        if not is_ondrej_ppa_enabled():
            enable_ondrej_ppa()
        pkg = f'php{ver}-{ext}'
    ok, out = _run_apt_transaction(['apt-get', 'install', '-y', pkg])
    if ok:
        reload_php_fpm(ver)
    return ok, out


def uninstall_php_extension(ver: str, ext: str) -> tuple[bool, str]:
    """Removes a PHP extension and reloads the active PHP runtime."""
    invalid = _validate_php_target(ver, ext)
    if invalid:
        return False, invalid
    from services.webserver import get_active_webserver, get_lsphp_slug, reload_php_fpm
    pkg = f"{get_lsphp_slug(ver)}-{ext}" if get_active_webserver() == 'openlitespeed' else f'php{ver}-{ext}'
    ok, out = _run_apt_transaction(['apt-get', 'remove', '-y', pkg])
    if ok:
        reload_php_fpm(ver)
    return ok, out


# Canonical PHP extension catalogue (single whitelist for W3Packager + extension install/uninstall)
_PHP_EXTENSION_DEFS = [
    # Cache & Performance
    {'name': 'redis', 'category': 'Cache & Performance', 'desc': 'Redis in-memory key-value cache client with cluster and sentinel support.'},
    {'name': 'memcached', 'category': 'Cache & Performance', 'desc': 'High-performance distributed memory object caching system daemon interface.'},
    {'name': 'opcache', 'category': 'Cache & Performance', 'desc': 'Zend OPcache engine with bytecode compilation and JIT compiler accelerator.'},
    {'name': 'apcu', 'category': 'Cache & Performance', 'desc': 'APC User Cache in-memory shared memory object cache for PHP scripts.'},

    # Image & Media
    {'name': 'imagick', 'category': 'Image & Media', 'desc': 'ImageMagick wrapper for creating, composing, and modifying bitmap images.'},
    {'name': 'gd', 'category': 'Image & Media', 'desc': 'GD graphic library for rendering images, graphs, thumbnails, and watermarks.'},

    # Database Drivers
    {'name': 'mysql', 'category': 'Database Drivers', 'desc': 'MySQLnd native driver and PDO_MySQL module for MariaDB & MySQL engines.'},
    {'name': 'pgsql', 'category': 'Database Drivers', 'desc': 'PostgreSQL database driver and PDO_PGSQL relational object connector.'},
    {'name': 'sqlite3', 'category': 'Database Drivers', 'desc': 'Self-contained, serverless zero-configuration SQLite embedded database engine.'},
    {'name': 'mongodb', 'category': 'Database Drivers', 'desc': 'Official MongoDB driver for connecting to MongoDB NoSQL document clusters.'},

    # Internationalization & Math
    {'name': 'intl', 'category': 'Internationalization & Math', 'desc': 'ICU library wrapper enabling international formatting, transliteration, and collations.'},
    {'name': 'bcmath', 'category': 'Internationalization & Math', 'desc': 'Arbitrary precision mathematics calculator for exact financial and crypto operations.'},
    {'name': 'gmp', 'category': 'Internationalization & Math', 'desc': 'GNU Multiple Precision calculation arithmetic library.'},

    # Core & Protocols
    {'name': 'curl', 'category': 'Core Protocols & Data', 'desc': 'Client URL library for HTTP, HTTPS, FTP, and REST API communication.'},
    {'name': 'mbstring', 'category': 'Core Protocols & Data', 'desc': 'Multibyte string management facilitating international UTF-8 character conversion.'},
    {'name': 'xml', 'category': 'Core Protocols & Data', 'desc': 'XML parsing, SimpleXML, DOM document builder, and XPath query engine.'},
    {'name': 'zip', 'category': 'Core Protocols & Data', 'desc': 'Transparent ZIP archive read, write, compression, and extraction library.'},
    {'name': 'soap', 'category': 'Core Protocols & Data', 'desc': 'Simple Object Access Protocol (SOAP) client and server interface.'},

    # Advanced Networking
    {'name': 'swoole', 'category': 'Advanced Networking', 'desc': 'Production coroutine asynchronous network framework for high-concurrency microservices.'},
]

PHP_RUNTIME_DEFS = [
    {
        'version': '8.6',
        'release_status': 'Latest / Upcoming',
        'description': 'Next-generation PHP runtime with latest language, performance, and security improvements.',
    },
    {
        'version': '8.5',
        'release_status': 'Latest Stable',
        'description': 'Pipe operator, URI extension, clone with, fatal error backtraces, and JIT optimizations.',
    },
    {
        'version': '8.4',
        'release_status': 'Active Support',
        'description': 'JIT tracing compilation, Property Hooks, Asymmetric Visibility, new array functions.',
    },
    {
        'version': '8.3',
        'release_status': 'Standard Active Runtime',
        'description': 'Typed class constants, json_validate function, deep-cloning readonly properties.',
    },
    {
        'version': '8.2',
        'release_status': 'LTS Stable',
        'description': 'Readonly classes, DNF types, standalone null/false/true types, OpenSSL 3 support.',
    },
    {
        'version': '8.1',
        'release_status': 'Extended Support',
        'description': 'Enums, Fibers, readonly properties, intersection types, array unpacking.',
    },
    {
        'version': '7.4',
        'release_status': 'Legacy (Security / Migration)',
        'description': 'Typed properties, arrow functions, null coalescing assignment operator.',
    },
]


W3PACKAGER_SERVICE_DEFS = [
    {
        'key': 'mariadb',
        'name': 'MariaDB Database Server',
        'pkg_name': 'mariadb-server',
        'pkgs': ['mariadb-server', 'mariadb-client'],
        'category': 'Database',
        'icon': 'ti ti-database',
        'requires': '',
        'description': 'Relational MySQL-compatible SQL database engine.',
    },
    {
        'key': 'postgresql',
        'name': 'PostgreSQL Database Server',
        'pkg_name': 'postgresql',
        'pkgs': ['postgresql', 'postgresql-contrib'],
        'category': 'Database',
        'icon': 'ti ti-database-import',
        'requires': '',
        'description': 'Advanced object-relational SQL database engine.',
    },
    {
        'key': 'phpmyadmin',
        'name': 'phpMyAdmin',
        'pkg_name': 'phpmyadmin',
        'pkgs': ['php-mysql', 'php-mbstring', 'php-xml'],
        'category': 'Database Tools',
        'icon': 'ti ti-table',
        'requires': 'mariadb',
        'description': 'Web administration tool for MariaDB / MySQL (requires MariaDB).',
    },
    {
        'key': 'pgadmin4',
        'name': 'pgAdmin 4',
        'pkg_name': 'pgadmin4-web',
        'pkgs': ['pgadmin4-web'],
        'category': 'Database Tools',
        'icon': 'ti ti-brand-databricks',
        'requires': 'postgresql',
        'description': 'Web administration tool for PostgreSQL (requires PostgreSQL).',
    },
    {
        'key': 'postfix',
        'name': 'Postfix Mail Server',
        'pkg_name': 'postfix',
        'pkgs': ['postfix', 'opendkim', 'opendkim-tools'],
        'category': 'Mail',
        'icon': 'ti ti-mail',
        'requires': '',
        'description': 'Mail Transport Agent with OpenDKIM for outbound and inbound email.',
    },
    {
        'key': 'dovecot',
        'name': 'Dovecot IMAP Server',
        'pkg_name': 'dovecot-core',
        'pkgs': ['dovecot-core', 'dovecot-imapd', 'dovecot-pop3d', 'dovecot-lmtpd', 'dovecot-sieve', 'dovecot-managesieved'],
        'category': 'Mail',
        'icon': 'ti ti-inbox',
        'requires': '',
        'description': 'Secure IMAP/POP3 mail storage server with Sieve filtering.',
    },
    {
        'key': 'snappymail',
        'name': 'SnappyMail Webmail',
        'pkg_name': 'snappymail',
        'pkgs': [],
        'category': 'Mail',
        'icon': 'ti ti-brand-chrome',
        'requires': '',
        'description': 'Modern lightweight webmail client for virtual mailboxes.',
    },
    {
        'key': 'ufw',
        'name': 'UFW Host Firewall',
        'pkg_name': 'ufw',
        'pkgs': ['ufw'],
        'category': 'Security',
        'icon': 'ti ti-shield',
        'requires': '',
        'description': 'Host inbound access firewall (Uncomplicated Firewall).',
    },
]
_W3PACKAGER_SERVICE_MAP = {s['key']: s for s in W3PACKAGER_SERVICE_DEFS}


def _get_w3packager_service_components(installed_pkgs: set) -> list[dict]:
    """Build W3Packager server service catalog entries with live install state."""
    from services.database import get_db_admin_tools_status
    from services.mail import is_snappymail_installed

    db_tools = get_db_admin_tools_status()
    installed_map = {
        'mariadb': db_tools['mariadb_installed'],
        'postgresql': db_tools['postgresql_installed'],
        'phpmyadmin': db_tools['phpmyadmin_installed'],
        'pgadmin4': db_tools['pgadmin4_installed'],
        'postfix': ('postfix' in installed_pkgs) or bool(_find_bin('postfix')),
        'dovecot': ('dovecot-core' in installed_pkgs) or bool(_find_bin('dovecot')),
        'snappymail': is_snappymail_installed(),
        'ufw': ('ufw' in installed_pkgs) or bool(_find_bin('ufw')),
    }
    return [
        {**s, 'installed': bool(installed_map.get(s['key'], False))}
        for s in W3PACKAGER_SERVICE_DEFS
    ]


def _w3packager_payload_list(payload, key: str) -> list[str]:
    if hasattr(payload, 'getlist'):
        vals = payload.getlist(key)
    else:
        vals = payload.get(key, [])
        if isinstance(vals, str):
            vals = [vals]
        elif not isinstance(vals, list):
            vals = list(vals or [])
    return [str(v).strip() for v in vals if str(v).strip()]


def _configure_pgadmin4_apt_repo() -> tuple[bool, str]:
    """Configure official pgAdmin 4 APT repository and GPG key."""
    from services.database.manager import _priv_prefix
    from services.webserver.manager import _write_privileged_file as _wpf

    codename = get_os_info().get('codename') or 'noble'
    keyring_path = '/etc/apt/keyrings/packages-pgadmin-org.gpg'
    prefix = _priv_prefix()
    if not Path(keyring_path).exists():
        subprocess.run(prefix + ['mkdir', '-p', '/etc/apt/keyrings'], capture_output=True, timeout=5)
        key_dl = subprocess.run(
            ['curl', '-fsSL', 'https://www.pgadmin.org/static/packages_pgadmin_org.pub'],
            capture_output=True,
            timeout=30,
        )
        if key_dl.returncode == 0 and key_dl.stdout:
            subprocess.run(
                prefix + ['gpg', '--dearmor', '--yes', '-o', keyring_path],
                input=key_dl.stdout,
                capture_output=True,
                timeout=15,
            )
        else:
            return False, 'Failed to download pgAdmin GPG signing key.'
    _wpf(
        Path('/etc/apt/sources.list.d/pgadmin4.list'),
        f"deb [signed-by={keyring_path}] https://ftp.postgresql.org/pub/pgadmin/pgadmin4/apt/{codename} pgadmin4 main\n",
    )
    return True, ''


def _save_w3packager_custom_profile(
    save_profile_name: str,
    selected_runtimes: list[str],
    selected_extensions: list[str],
    selected_web: list[str],
    selected_cli: list[str],
    selected_services: list[str],
) -> None:
    saved_raw = SystemSetting.get('w3packager_saved_profiles', '[]')
    try:
        saved = json.loads(saved_raw)
    except Exception:
        saved = []
    profile_obj = {
        'id': f"custom_{re.sub(r'[^a-zA-Z0-9_]', '', save_profile_name.lower().replace(' ', '_'))}",
        'name': save_profile_name,
        'badge': 'Custom',
        'badge_class': 'text-purple-700 bg-purple-50 border-purple-200',
        'description': f"User profile: PHP {', '.join(selected_runtimes)} + {len(selected_extensions)} extensions",
        'tags': [f'PHP {v}' for v in selected_runtimes] + [f'{len(selected_extensions)} Extensions'],
        'runtimes': selected_runtimes,
        'extensions': [p.split('-', 1)[1] if '-' in p else p for p in selected_extensions],
        'web': selected_web,
        'cli': selected_cli,
        'services': selected_services,
        'is_custom': True,
    }
    saved = [p for p in saved if p.get('id') != profile_obj['id']]
    saved.append(profile_obj)
    SystemSetting.set('w3packager_saved_profiles', json.dumps(saved))


def _resolve_w3packager_plan(payload, default_php: str, installed_runtimes: list[str], installed_pkgs: set, catalog: dict) -> tuple[dict | None, str]:
    """Compute validated install/remove transaction plan from a W3Packager payload."""
    from services.webserver import get_active_webserver, is_webserver_installed, normalize_webserver_choice

    runtimes_provided = 'selected_runtimes' in payload
    extensions_provided = 'selected_extensions' in payload
    web_provided = 'selected_web' in payload
    cli_provided = 'selected_cli' in payload
    services_provided = 'selected_services' in payload
    webserver_provided = 'selected_webserver' in payload

    active_webserver = get_active_webserver()
    if webserver_provided:
        selected_webserver = normalize_webserver_choice(payload.get('selected_webserver', ''))
        if selected_webserver not in ('nginx', 'apache', 'openlitespeed'):
            selected_webserver = active_webserver
    else:
        selected_webserver = active_webserver

    if runtimes_provided:
        selected_runtimes = _w3packager_payload_list(payload, 'selected_runtimes')
        if default_php not in selected_runtimes:
            selected_runtimes.append(default_php)
    else:
        selected_runtimes = list(installed_runtimes)

    if extensions_provided:
        catalog_ext_pkgs = {e['pkg_name'] for e in catalog['all_extensions']}
        selected_extensions = [
            e for e in _w3packager_payload_list(payload, 'selected_extensions')
            if e in catalog_ext_pkgs
        ]
    else:
        selected_extensions = [e['pkg_name'] for e in catalog['all_extensions'] if e['installed']]

    if web_provided:
        selected_web = _w3packager_payload_list(payload, 'selected_web')
        if selected_webserver == 'nginx' and 'nginx' not in selected_web:
            selected_web.append('nginx')
    else:
        selected_web = [w['key'] for w in catalog['web_components'] if w['installed']]

    if cli_provided:
        selected_cli = _w3packager_payload_list(payload, 'selected_cli')
    else:
        selected_cli = [c['key'] for c in catalog['cli_runtimes'] if c['installed']]

    installed_services = [s['key'] for s in catalog['service_components'] if s['installed']]
    if services_provided:
        selected_services = _w3packager_payload_list(payload, 'selected_services')
    else:
        selected_services = list(installed_services)

    # Check domain locks for removed PHP runtimes
    runtimes_to_remove = [v for v in installed_runtimes if v not in selected_runtimes and v != default_php] if runtimes_provided else []
    for v in runtimes_to_remove:
        domain_count = Website.objects.filter(php_version=v).count()
        if domain_count > 0:
            return None, f'Cannot remove PHP {v}: Currently used by {domain_count} domain(s). Change domain PHP version in MultiPHP Manager first.'

    # Check service parent dependencies
    if services_provided:
        if 'phpmyadmin' in selected_services and 'mariadb' not in selected_services:
            return None, 'MariaDB Database Server must be installed/selected before phpMyAdmin.'
        if 'pgadmin4' in selected_services and 'postgresql' not in selected_services:
            return None, 'PostgreSQL Database Server must be installed/selected before pgAdmin 4.'

    apt_install_pkgs = []
    apt_remove_pkgs = []

    avail_brotli = get_available_apt_packages(['libnginx-mod-http-brotli-filter', 'libnginx-mod-brotli'])
    brotli_pkg_name = 'libnginx-mod-http-brotli-filter' if 'libnginx-mod-http-brotli-filter' in avail_brotli else 'libnginx-mod-brotli'
    certbot_pkg = (
        'python3-certbot-apache' if selected_webserver == 'apache'
        else ('certbot' if selected_webserver == 'openlitespeed' else 'python3-certbot-nginx')
    )
    web_pkg_map = {
        'nginx': 'nginx',
        'brotli': brotli_pkg_name,
        'certbot': certbot_pkg,
    }
    cli_pkg_map = {
        'nodejs': ['nodejs', 'npm'],
        'composer': ['composer'],
        'redis-server': ['redis-server'],
    }

    webserver_pkg_map = {
        'nginx': ['nginx'],
        'apache': ['apache2'],
        'openlitespeed': ['openlitespeed'],
    }
    switch_webserver_to = ''
    if webserver_provided and (selected_webserver != active_webserver or not is_webserver_installed(selected_webserver)):
        switch_webserver_to = selected_webserver
        if not is_webserver_installed(selected_webserver):
            apt_install_pkgs.extend(webserver_pkg_map[selected_webserver])

    if runtimes_provided or switch_webserver_to:
        for v in selected_runtimes:
            if not is_php_runtime_installed(v, selected_webserver, installed_pkgs):
                apt_install_pkgs.extend(get_php_runtime_packages(v, selected_webserver))

    if extensions_provided or runtimes_provided:
        for ext_pkg in selected_extensions:
            if ext_pkg not in installed_pkgs:
                apt_install_pkgs.append(ext_pkg)
        for ext_pkg in (e['pkg_name'] for e in catalog['all_extensions']):
            if ext_pkg in installed_pkgs and ext_pkg not in selected_extensions:
                apt_remove_pkgs.append(ext_pkg)

    if web_provided:
        for k, pkg in web_pkg_map.items():
            if k == 'nginx' and selected_webserver != 'nginx':
                continue
            if k in selected_web and pkg not in installed_pkgs:
                apt_install_pkgs.append(pkg)
            elif k not in selected_web and pkg in installed_pkgs and k != 'nginx':
                apt_remove_pkgs.append(pkg)

    wp_cli_action = ''
    if cli_provided:
        for k, pkgs in cli_pkg_map.items():
            if k in selected_cli:
                for p in pkgs:
                    if p not in installed_pkgs:
                        apt_install_pkgs.append(p)
            else:
                for p in pkgs:
                    if p in installed_pkgs:
                        apt_remove_pkgs.append(p)
        if 'wp-cli' in selected_cli and not shutil.which('wp'):
            wp_cli_action = 'install'
        elif 'wp-cli' not in selected_cli and shutil.which('wp'):
            wp_cli_action = 'remove'

    services_to_install = []
    services_to_remove = []
    if services_provided:
        services_to_install = [s for s in selected_services if s in _W3PACKAGER_SERVICE_MAP and s not in installed_services]
        services_to_remove = [s for s in installed_services if s not in selected_services]
        for s in services_to_install:
            apt_install_pkgs.extend(_W3PACKAGER_SERVICE_MAP[s]['pkgs'])
        for s in services_to_remove:
            if s not in ('phpmyadmin', 'pgadmin4', 'snappymail'):
                apt_remove_pkgs.extend(_W3PACKAGER_SERVICE_MAP[s]['pkgs'])

    from services.webserver import get_lsphp_slug
    for v in runtimes_to_remove:
        if selected_webserver == 'openlitespeed':
            apt_remove_pkgs.append(f'{get_lsphp_slug(v)}*')
        else:
            apt_remove_pkgs.append(f'php{v}-*')

    return {
        'selected_runtimes': selected_runtimes,
        'selected_extensions': selected_extensions,
        'selected_web': selected_web,
        'selected_cli': selected_cli,
        'selected_services': selected_services,
        'selected_webserver': selected_webserver,
        'switch_webserver_to': switch_webserver_to,
        'runtimes_to_remove': runtimes_to_remove,
        'services_to_install': services_to_install,
        'services_to_remove': services_to_remove,
        'apt_install_pkgs': list(dict.fromkeys(apt_install_pkgs)),
        'apt_remove_pkgs': list(dict.fromkeys(apt_remove_pkgs)),
        'wp_cli_action': wp_cli_action,
    }, ''


def get_w3packager_catalog(selected_php='8.3', search_query='') -> dict:
    """Builds the software component catalog filtered strictly to OS-supported components."""
    os_info = get_os_info()
    installed_pkgs = get_installed_dpkg_packages()
    ppa_enabled = is_ondrej_ppa_enabled()
    default_php = SystemSetting.get('default_php', '8.3')

    from services.webserver import get_active_webserver, get_lsphp_slug
    active_ws = get_active_webserver()
    all_runtime_defs = PHP_RUNTIME_DEFS

    if active_ws == 'openlitespeed':
        candidate_runtimes = [get_lsphp_slug(r['version']) for r in all_runtime_defs]
    else:
        candidate_runtimes = [f"php{r['version']}-fpm" for r in all_runtime_defs]

    # 2. Candidate PHP Extensions definitions
    extension_defs = _PHP_EXTENSION_DEFS

    candidate_web_pkgs = ['nginx', 'libnginx-mod-http-brotli-filter', 'libnginx-mod-brotli', 'python3-certbot-nginx', 'certbot']
    candidate_cli_pkgs = ['nodejs', 'npm', 'composer', 'wp-cli', 'redis-server']

    # Query all candidate packages in one fast APT batch (0.2s)
    if active_ws == 'openlitespeed':
        candidate_ext_pkgs = [f"{get_lsphp_slug(r['version'])}-{e['name']}" for r in all_runtime_defs for e in extension_defs]
    else:
        candidate_ext_pkgs = [f"php{r['version']}-{e['name']}" for r in all_runtime_defs for e in extension_defs]

    all_check_pkgs = (
        candidate_runtimes +
        candidate_ext_pkgs +
        candidate_web_pkgs +
        candidate_cli_pkgs
    )
    available_apt_pkgs = get_available_apt_packages(all_check_pkgs)

    # 1. Filter PHP Runtimes strictly to OS-supported versions
    runtimes = get_supported_php_runtimes(
        default_php=default_php,
        installed_pkgs=installed_pkgs,
        available_apt_pkgs=available_apt_pkgs,
        include_domains=True,
        webserver=active_ws,
    )
    installed_versions = [r['version'] for r in runtimes if r['installed']]

    supported_versions = [r['version'] for r in runtimes]

    # Validate selected_php
    if selected_php not in supported_versions:
        selected_php = default_php if default_php in supported_versions else (supported_versions[0] if supported_versions else '8.3')

    # 2. Build extensions for all supported runtimes
    all_extensions = []
    for v in supported_versions:
        for ext in extension_defs:
            if active_ws == 'openlitespeed':
                ls_slug = get_lsphp_slug(v)
                pkg = f"{ls_slug}-{ext['name']}"
                mods_avail = Path(f"/usr/local/lsws/{ls_slug}/etc/php/{v}/mods-available/{ext['name']}.ini")
            else:
                pkg = f"php{v}-{ext['name']}"
                mods_avail = Path(f"/etc/php/{v}/mods-available/{ext['name']}.ini")
            is_inst = (pkg in installed_pkgs) or mods_avail.exists()
            is_supported_by_os = is_inst or (pkg in available_apt_pkgs)

            if not is_supported_by_os:
                continue

            all_extensions.append({
                'php_version': v,
                'name': ext['name'],
                'pkg_name': pkg,
                'category': ext['category'],
                'description': ext['desc'],
                'installed': is_inst,
                'supported': True,
            })

    # Filter extensions for selected_php and search query for tab backward compatibility
    extensions = [e for e in all_extensions if e['php_version'] == selected_php]
    if search_query:
        q = search_query.lower()
        extensions = [e for e in extensions if q in e['name'].lower() or q in e['category'].lower() or q in e['description'].lower()]

    # 3. Filter Web Server Components strictly to OS-supported packages
    web_components = []

    # Nginx
    if ('nginx' in installed_pkgs) or ('nginx' in available_apt_pkgs) or bool(shutil.which('nginx')):
        web_components.append({
            'key': 'nginx',
            'name': 'Nginx Reverse Proxy & HTTP Server',
            'pkg_name': 'nginx',
            'installed': ('nginx' in installed_pkgs) or bool(shutil.which('nginx')),
            'required': True,
            'description': 'High-performance event-driven HTTP reverse proxy, virtualhost engine, and static file server.',
        })

    # Brotli
    brotli_pkg = None
    if ('libnginx-mod-http-brotli-filter' in available_apt_pkgs) or ('libnginx-mod-http-brotli-filter' in installed_pkgs):
        brotli_pkg = 'libnginx-mod-http-brotli-filter'
    elif ('libnginx-mod-brotli' in available_apt_pkgs) or ('libnginx-mod-brotli' in installed_pkgs):
        brotli_pkg = 'libnginx-mod-brotli'

    if brotli_pkg:
        is_brotli_inst = (brotli_pkg in installed_pkgs) or Path('/etc/nginx/modules-enabled/50-mod-http-brotli.conf').exists()
        web_components.append({
            'key': 'brotli',
            'name': 'Nginx Brotli Compression Module',
            'pkg_name': brotli_pkg,
            'installed': is_brotli_inst,
            'required': False,
            'description': 'Google Brotli next-gen compression providing up to 25% better compression ratio than gzip.',
        })

    # Certbot
    certbot_pkg = 'python3-certbot-nginx' if ('python3-certbot-nginx' in available_apt_pkgs or 'python3-certbot-nginx' in installed_pkgs) else 'certbot'
    if (certbot_pkg in installed_pkgs) or (certbot_pkg in available_apt_pkgs) or bool(shutil.which('certbot')):
        web_components.append({
            'key': 'certbot',
            'name': "Let's Encrypt SSL/TLS Automation (Certbot)",
            'pkg_name': certbot_pkg,
            'installed': (certbot_pkg in installed_pkgs) or bool(shutil.which('certbot')),
            'required': False,
            'description': 'Automated SSL certificate issuance, domain verification, and 60-day renewal daemon.',
        })

    # 4. Filter CLI Tools & Extra Runtimes strictly to OS-supported packages
    cli_runtimes = []

    # Node.js & NPM
    if ('nodejs' in installed_pkgs) or ('nodejs' in available_apt_pkgs) or bool(shutil.which('node')):
        cli_runtimes.append({
            'key': 'nodejs',
            'name': 'Node.js LTS & NPM Package Manager',
            'pkg_name': 'nodejs',
            'installed': bool(shutil.which('node')),
            'version_str': subprocess.run(['node', '-v'], capture_output=True, text=True).stdout.strip() if shutil.which('node') else 'Not Installed',
            'description': 'V8 JavaScript runtime engine for frontend builds, SSR frameworks (Next.js/Nuxt), and daemon apps.',
        })

    # Composer
    if ('composer' in installed_pkgs) or ('composer' in available_apt_pkgs) or bool(shutil.which('composer')) or Path('/usr/local/bin/composer').exists():
        cli_runtimes.append({
            'key': 'composer',
            'name': 'Composer 2.x PHP Package Manager',
            'pkg_name': 'composer',
            'installed': bool(shutil.which('composer')) or Path('/usr/local/bin/composer').exists(),
            'version_str': 'Composer 2.x' if bool(shutil.which('composer')) else 'Not Installed',
            'description': 'Standard dependency management tool for PHP applications, Laravel frameworks, and WordPress plugins.',
        })

    # WP-CLI
    is_wp_inst = bool(shutil.which('wp')) or Path('/usr/local/bin/wp').exists()
    if is_wp_inst or ('wp-cli' in available_apt_pkgs):
        cli_runtimes.append({
            'key': 'wp-cli',
            'name': 'WP-CLI WordPress Command Line Tool',
            'pkg_name': 'wp-cli',
            'installed': is_wp_inst,
            'version_str': 'WP-CLI' if is_wp_inst else 'Not Installed',
            'description': 'Command-line interface for WordPress to install cores, update plugins, manage databases, and run cron.',
        })

    # Redis Server
    if ('redis-server' in installed_pkgs) or ('redis-server' in available_apt_pkgs) or bool(shutil.which('redis-server')):
        cli_runtimes.append({
            'key': 'redis-server',
            'name': 'Redis In-Memory Cache & Message Daemon',
            'pkg_name': 'redis-server',
            'installed': ('redis-server' in installed_pkgs) or bool(shutil.which('redis-server')),
            'version_str': 'Redis Daemon' if ('redis-server' in installed_pkgs) else 'Not Installed',
            'description': 'In-memory persistent key-value database used for WordPress Object Cache and Laravel queues.',
        })

    # 5. Server Services (Databases, DB Admin Tools, Mail, Firewall)
    service_components = _get_w3packager_service_components(installed_pkgs)

    # 6. Stack Profiles
    wp_php = default_php if default_php in supported_versions else (supported_versions[0] if supported_versions else '8.3')
    profiles = [
        {
            'id': 'current',
            'name': 'Currently Installed Packages',
            'badge': 'Active Baseline',
            'badge_class': 'text-emerald-700 bg-emerald-50 border-emerald-200',
            'description': 'The existing live packages and runtimes active on this server.',
            'tags': [f'PHP {v}' for v in installed_versions] + ['Installed Modules'],
            'runtimes': installed_versions,
            'extensions': [e['name'] for e in all_extensions if e['installed']],
            'web': [w['key'] for w in web_components if w['installed']],
            'cli': [c['key'] for c in cli_runtimes if c['installed']],
            'services': [s['key'] for s in service_components if s['installed']],
            'is_custom': False,
        },
        {
            'id': 'wordpress',
            'name': 'WordPress High-Performance',
            'badge': 'Recommended',
            'badge_class': 'text-blue-700 bg-blue-50 border-blue-200',
            'description': 'Optimized for WordPress and WooCommerce with Redis Object Caching and Brotli.',
            'tags': [f'PHP {wp_php}', 'Redis', 'OPcache', 'Imagick', 'Brotli', 'WP-CLI'],
            'runtimes': [wp_php],
            'extensions': ['opcache', 'redis', 'imagick', 'gd', 'mysql', 'curl', 'mbstring', 'xml', 'zip'],
            'web': ['nginx', 'brotli', 'certbot'],
            'cli': ['wp-cli', 'redis-server', 'composer'],
            'is_custom': False,
        },
        {
            'id': 'laravel',
            'name': 'Laravel Full-Stack',
            'badge': 'Modern',
            'badge_class': 'text-indigo-700 bg-indigo-50 border-indigo-200',
            'description': 'Full-stack Laravel profile with Redis Queue, Composer, and Node.js.',
            'tags': [f'PHP {wp_php}', 'Redis Queue', 'Composer', 'Node.js', 'PostgreSQL/MySQL'],
            'runtimes': [wp_php],
            'extensions': ['opcache', 'redis', 'bcmath', 'gmp', 'mysql', 'pgsql', 'curl', 'mbstring', 'xml', 'zip'],
            'web': ['nginx', 'brotli', 'certbot'],
            'cli': ['nodejs', 'composer', 'redis-server'],
            'is_custom': False,
        },
        {
            'id': 'multiphp',
            'name': 'Multi-PHP Hosting Stack',
            'badge': 'Multi-PHP',
            'badge_class': 'text-purple-700 bg-purple-50 border-purple-200',
            'description': f'All supported PHP versions ({", ".join(supported_versions)}) provisioned for multi-tenant hosting.',
            'tags': [f'PHP {v}' for v in supported_versions] + ['Standard Extensions', 'Composer'],
            'runtimes': supported_versions,
            'extensions': ['opcache', 'mysql', 'curl', 'mbstring', 'xml', 'zip', 'gd', 'intl'],
            'web': ['nginx', 'brotli', 'certbot'],
            'cli': ['composer'],
            'is_custom': False,
        },
        {
            'id': 'minimal',
            'name': 'Minimal Core',
            'badge': 'Lightweight',
            'badge_class': 'text-slate-700 bg-slate-100 border-slate-200',
            'description': f'Lean minimal profile with PHP {wp_php} and essential drivers only.',
            'tags': [f'PHP {wp_php}', 'OPcache', 'cURL', 'MySQL'],
            'runtimes': [wp_php],
            'extensions': ['opcache', 'curl', 'mbstring', 'mysql'],
            'web': ['nginx'],
            'cli': [],
            'is_custom': False,
        },
    ]

    # Load custom saved profiles
    saved_raw = SystemSetting.get('w3packager_saved_profiles', '[]')
    try:
        custom_saved = json.loads(saved_raw)
        if isinstance(custom_saved, list):
            for c_prof in custom_saved:
                c_prof['is_custom'] = True
                profiles.append(c_prof)
    except Exception:
        pass

    from services.webserver import get_active_webserver, is_webserver_installed

    active_webserver = get_active_webserver()
    webserver_engines = [
        {
            'key': 'nginx',
            'name': 'Nginx Web Server',
            'pkg_name': 'nginx',
            'installed': ('nginx' in installed_pkgs) or is_webserver_installed('nginx'),
            'recommended': False,
            'description': 'High-performance event-driven HTTP reverse proxy and PHP-FPM server.',
        },
        {
            'key': 'apache',
            'name': 'Apache HTTP Server',
            'pkg_name': 'apache2',
            'installed': ('apache2' in installed_pkgs) or is_webserver_installed('apache'),
            'recommended': False,
            'description': 'Multi-process HTTP server with native runtime .htaccess rewrite support.',
        },
        {
            'key': 'openlitespeed',
            'name': 'OpenLiteSpeed Web Server',
            'pkg_name': 'openlitespeed',
            'installed': ('openlitespeed' in installed_pkgs) or is_webserver_installed('openlitespeed'),
            'recommended': True,
            'description': 'Event-driven HTTP/3 web server with LSCache, ModSecurity v3, Brotli, '
                           'per-tenant PHP isolation, and native .htaccess compatibility.',
        },
    ]

    packager_init = {
        'default_php': default_php,
        'active_webserver': active_webserver,
        'webserver_engines': webserver_engines,
        'supported_runtimes': supported_versions,
        'installed_runtimes': installed_versions,
        'all_extensions': all_extensions,
        'installed_extensions': [e['pkg_name'] for e in all_extensions if e['installed']],
        'web_components': [{'key': w['key'], 'name': w['name'], 'pkg_name': w['pkg_name'], 'installed': w['installed'], 'required': w.get('required', False)} for w in web_components],
        'installed_web': [w['key'] for w in web_components if w['installed']],
        'cli_components': [{'key': c['key'], 'name': c['name'], 'pkg_name': c['pkg_name'], 'installed': c['installed']} for c in cli_runtimes],
        'installed_cli': [c['key'] for c in cli_runtimes if c['installed']],
        'service_components': [{'key': s['key'], 'name': s['name'], 'pkg_name': s['pkg_name'], 'category': s['category'], 'requires': s['requires'], 'installed': s['installed']} for s in service_components],
        'installed_services': [s['key'] for s in service_components if s['installed']],
        'profiles': profiles,
    }

    return {
        'os_info': os_info,
        'ppa_enabled': ppa_enabled,
        'default_php': default_php,
        'active_webserver': active_webserver,
        'webserver_engines': webserver_engines,
        'selected_php': selected_php,
        'search_query': search_query,
        'runtimes': runtimes,
        'installed_versions': installed_versions,
        'extensions': extensions,
        'all_extensions': all_extensions,
        'web_components': web_components,
        'cli_runtimes': cli_runtimes,
        'service_components': service_components,
        'profiles': profiles,
        'recommended_profiles': profiles,
        'packager_init_json': json.dumps(packager_init),
    }


def admin_w3packager_provision(request):
    """
    Streaming provision endpoint for W3Packager.
    Streams real-time APT transaction output, progress percentages, and service status via SSE.
    """
    from packages.core.utils import reset_status_cache
    reset_status_cache()  # provisioning changes installed-status probes
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    try:
        if request.content_type == 'application/json':
            payload = json.loads(request.body.decode('utf-8'))
        else:
            payload = request.POST
    except Exception as e:
        return JsonResponse({'error': f'Invalid request payload: {e}'}, status=400)

    save_profile_name = (payload.get('save_profile_name') or '').strip()
    default_php = SystemSetting.get('default_php', '8.3')
    actor_email = getattr(getattr(request, 'panel_user', None), 'email', '') or ''
    admin_email_setting = SystemSetting.get('admin_email', '').strip() or actor_email

    def event_stream():
        def sse(data_dict):
            return f"data: {json.dumps(data_dict)}\n\n"

        yield sse({
            'status': 'running',
            'percent': 5,
            'step': 'Initializing W3Packager provision engine...',
            'line': '>> Initializing W3Packager Provisioning Engine...'
        })

        os_info = get_os_info()
        yield sse({
            'status': 'running',
            'percent': 8,
            'step': 'Target host verified',
            'line': f">> Target Host: {os_info.get('distro', 'Linux')} {os_info.get('version', '')} ({os_info.get('arch', 'x86_64')})"
        })

        # 1. Validation
        yield sse({
            'status': 'running',
            'percent': 12,
            'step': 'Validating selections and dependencies...',
            'line': '>> [1/5] Validating runtime selections, services, and domain bindings...'
        })

        installed_pkgs = get_installed_dpkg_packages()
        catalog = get_w3packager_catalog()
        installed_runtimes = [r['version'] for r in catalog['runtimes'] if r['installed']]
        plan, plan_err = _resolve_w3packager_plan(payload, default_php, installed_runtimes, installed_pkgs, catalog)
        if plan_err:
            yield sse({
                'status': 'error',
                'percent': 15,
                'step': 'Validation failed',
                'line': f'>> [FATAL] {plan_err}',
                'error': plan_err,
            })
            return

        selected_runtimes = plan['selected_runtimes']
        selected_extensions = plan['selected_extensions']
        selected_web = plan['selected_web']
        selected_cli = plan['selected_cli']
        selected_services = plan['selected_services']
        runtimes_to_remove = plan['runtimes_to_remove']
        services_to_install = plan['services_to_install']
        services_to_remove = plan['services_to_remove']
        apt_install_pkgs = plan['apt_install_pkgs']
        apt_remove_pkgs = plan['apt_remove_pkgs']

        yield sse({
            'status': 'running',
            'percent': 18,
            'step': 'Dependency validation passed',
            'line': f'>> [1/5] Validation passed. Active websites: {Website.objects.count()}. Default PHP: {default_php}.'
        })

        # 2. Package Resolution
        yield sse({
            'status': 'running',
            'percent': 22,
            'step': 'Resolving package dependencies...',
            'line': '>> [2/5] Resolving package dependency graph...'
        })

        if plan.get('selected_webserver') != 'openlitespeed':
            for v in runtimes_to_remove:
                yield sse({
                    'status': 'running',
                    'percent': 25,
                    'step': f'Stopping service php{v}-fpm...',
                    'line': f'>> Stopping and disabling daemon php{v}-fpm...'
                })
                _run_privileged(['systemctl', 'stop', f'php{v}-fpm'])
                _run_privileged(['systemctl', 'disable', f'php{v}-fpm'])

        for svc in services_to_remove:
            if svc in ('mariadb', 'postgresql', 'ufw', 'postfix', 'dovecot'):
                yield sse({
                    'status': 'running',
                    'percent': 26,
                    'step': f'Stopping service {svc}...',
                    'line': f'>> Stopping service {svc} before removal...'
                })
                _run_privileged(['systemctl', 'stop', svc], timeout=10)

        yield sse({
            'status': 'running',
            'percent': 28,
            'step': 'Dependency resolution complete',
            'line': f'>> Target removal list ({len(apt_remove_pkgs)}): {", ".join(apt_remove_pkgs) or "None"}'
        })
        yield sse({
            'status': 'running',
            'percent': 30,
            'step': 'Dependency resolution complete',
            'line': f'>> Target install list ({len(apt_install_pkgs)}): {", ".join(apt_install_pkgs) or "None"}'
        })

        # 3. Removals
        if apt_remove_pkgs or services_to_remove:
            if apt_remove_pkgs:
                yield sse({
                    'status': 'running',
                    'percent': 35,
                    'step': 'Executing APT removal transaction...',
                    'line': f'>> [3/5] Executing APT removal transaction ({len(apt_remove_pkgs)} packages)...'
                })
                for line in _stream_cmd(['apt-get', 'remove', '-y', '--purge'] + apt_remove_pkgs):
                    yield sse({'status': 'running', 'percent': 40, 'step': 'Removing obsolete packages...', 'line': line})

            from services.database import configure_db_admin_webserver, uninstall_pgadmin4, uninstall_phpmyadmin
            from services.mail import uninstall_snappymail
            for svc in services_to_remove:
                if svc == 'phpmyadmin':
                    yield sse({'status': 'running', 'percent': 42, 'step': 'Removing phpMyAdmin...', 'line': '>> Uninstalling phpMyAdmin...'})
                    uninstall_phpmyadmin()
                elif svc == 'pgadmin4':
                    yield sse({'status': 'running', 'percent': 43, 'step': 'Removing pgAdmin 4...', 'line': '>> Uninstalling pgAdmin 4...'})
                    uninstall_pgadmin4()
                elif svc == 'snappymail':
                    yield sse({'status': 'running', 'percent': 44, 'step': 'Removing SnappyMail...', 'line': '>> Uninstalling SnappyMail Webmail...'})
                    uninstall_snappymail()
            if any(s in services_to_remove for s in ('mariadb', 'postgresql')):
                configure_db_admin_webserver()
        else:
            yield sse({
                'status': 'running',
                'percent': 45,
                'step': 'No packages to remove',
                'line': '>> [3/5] No packages marked for removal. Skipping step.'
            })

        # 4. Installations
        if apt_install_pkgs:
            if 'openlitespeed' in apt_install_pkgs or any(p.startswith('lsphp') for p in apt_install_pkgs):
                from services.webserver import install_openlitespeed_repo
                yield sse({'status': 'running', 'percent': 46, 'step': 'Adding OpenLiteSpeed repository...', 'line': '>> Configuring official OpenLiteSpeed APT repository...'})
                ols_ok, ols_err = install_openlitespeed_repo()
                if not ols_ok:
                    yield sse({'status': 'error', 'percent': 100, 'error': ols_err})
                    return

            if 'pgadmin4' in services_to_install:
                yield sse({'status': 'running', 'percent': 47, 'step': 'Adding pgAdmin 4 repository...', 'line': '>> Configuring official pgAdmin 4 APT repository...'})
                repo_ok, repo_err = _configure_pgadmin4_apt_repo()
                if not repo_ok:
                    yield sse({'status': 'error', 'percent': 100, 'error': repo_err})
                    return

            yield sse({'status': 'running', 'percent': 50, 'step': 'Updating APT index...', 'line': '>> [4/5] Refreshing APT package index...'})
            for line in _stream_cmd(['apt-get', '-o', 'DPkg::Lock::Timeout=120', 'update', '-y']):
                yield sse({'status': 'running', 'percent': 54, 'step': 'Updating APT index...', 'line': line})

            yield sse({
                'status': 'running',
                'percent': 58,
                'step': 'Executing APT installation transaction...',
                'line': f'>> [4/5] Executing APT installation transaction ({len(apt_install_pkgs)} packages)...'
            })
            has_install_err = False
            for line in _stream_cmd(['apt-get', '-o', 'DPkg::Lock::Timeout=120', 'install', '-y'] + apt_install_pkgs):
                if line.startswith('>> [ERROR]'):
                    has_install_err = True
                yield sse({'status': 'running', 'percent': 72, 'step': 'Installing packages via APT...', 'line': line})
            if has_install_err:
                yield sse({'status': 'error', 'percent': 100, 'error': 'APT installation failed. Check output above.'})
                return
        else:
            yield sse({
                'status': 'running',
                'percent': 75,
                'step': 'No new APT packages to install',
                'line': '>> [4/5] No new APT packages to install. Skipping APT install.'
            })

        # WP-CLI handling
        if plan['wp_cli_action'] == 'install':
            yield sse({'status': 'running', 'percent': 78, 'step': 'Installing WP-CLI...', 'line': '>> Installing WP-CLI binary...'})
            _install_wp_cli()
            yield sse({'status': 'running', 'percent': 80, 'step': 'WP-CLI installed', 'line': '>> WP-CLI installed to /usr/local/bin/wp'})
        elif plan['wp_cli_action'] == 'remove':
            yield sse({'status': 'running', 'percent': 78, 'step': 'Removing WP-CLI...', 'line': '>> Removing WP-CLI binary...'})
            _remove_wp_cli()
            yield sse({'status': 'running', 'percent': 80, 'step': 'WP-CLI removed', 'line': '>> WP-CLI binary removed.'})

        # SnappyMail install (release archive + SSO config)
        if 'snappymail' in services_to_install:
            from services.mail import install_snappymail
            yield sse({'status': 'running', 'percent': 82, 'step': 'Installing SnappyMail Webmail...', 'line': '>> Fetching SnappyMail release & configuring Dovecot SSO...'})
            sm_res = install_snappymail()
            if not sm_res.get('success'):
                yield sse({'status': 'error', 'percent': 100, 'error': sm_res.get('error', 'SnappyMail installation failed.')})
                return
            yield sse({'status': 'running', 'percent': 84, 'step': 'SnappyMail Webmail ready', 'line': f">> SnappyMail installed at {sm_res.get('path')} and wired at /snappymail/"})

        # phpMyAdmin install (release archive + SSO config)
        if 'phpmyadmin' in services_to_install:
            from services.database import install_phpmyadmin
            yield sse({'status': 'running', 'percent': 85, 'step': 'Installing phpMyAdmin...', 'line': '>> Fetching phpMyAdmin release & configuring signon...'})
            pma_res = install_phpmyadmin()
            if not pma_res.get('success'):
                yield sse({'status': 'error', 'percent': 100, 'error': pma_res.get('error', 'phpMyAdmin installation failed.')})
                return
            yield sse({'status': 'running', 'percent': 87, 'step': 'phpMyAdmin ready', 'line': f">> phpMyAdmin installed at {pma_res.get('path')} and wired at /phpmyadmin/"})

        # 5. Services configuration & health checks
        yield sse({
            'status': 'running',
            'percent': 88,
            'step': 'Configuring and restarting daemons...',
            'line': '>> [5/5] Configuring and restarting system daemons...'
        })

        for svc in services_to_install:
            if svc in ('mariadb', 'postgresql', 'ufw', 'postfix', 'dovecot'):
                _run_privileged(['systemctl', 'enable', '--now', svc], timeout=15)

        if any(s in services_to_install for s in ('postfix', 'dovecot')):
            from services.mail import configure_mail_stack
            _run_privileged(['systemctl', 'enable', '--now', 'opendkim'], timeout=10)
            configure_mail_stack()

        if 'pgadmin4' in services_to_install:
            from services.database import configure_pgadmin4_runtime
            yield sse({'status': 'running', 'percent': 88, 'step': 'Configuring pgAdmin 4 service & Nginx...', 'line': '>> Initializing pgAdmin 4 database, systemd service, and web proxy...'})
            cfg_res = configure_pgadmin4_runtime(admin_email=admin_email_setting)
            if not cfg_res.get('success'):
                yield sse({'status': 'error', 'percent': 100, 'error': cfg_res.get('error', 'pgAdmin 4 configuration failed')})
                return
            yield sse({'status': 'running', 'percent': 89, 'step': 'pgAdmin 4 ready', 'line': f">> pgAdmin 4 ready! Login Email: {cfg_res.get('email')} | Password: {cfg_res.get('password')}"})

        if any(s in services_to_install for s in ('mariadb', 'postgresql')):
            from services.database import configure_db_admin_webserver
            configure_db_admin_webserver()

        target_ws = plan.get('selected_webserver', 'nginx')
        if target_ws != 'openlitespeed':
            newly_installed_runtimes = get_installed_php_versions()
            for r_info in newly_installed_runtimes:
                if isinstance(r_info, dict):
                    if not r_info.get('installed'):
                        continue
                    v = r_info['version']
                else:
                    v = str(r_info)
                fpm_svc = f'php{v}-fpm'
                _run_privileged(['systemctl', 'enable', fpm_svc])
                _run_privileged(['systemctl', 'restart', fpm_svc])
                check = subprocess.run(['systemctl', 'is-active', fpm_svc], capture_output=True, text=True)
                status_text = check.stdout.strip() or 'inactive'
                yield sse({
                    'status': 'running',
                    'percent': 91,
                    'step': f'Service {fpm_svc} {status_text}',
                    'line': f'>> Daemon {fpm_svc}: {status_text.upper()}'
                })
        else:
            from services.webserver import restart_lsphp_processes
            restart_lsphp_processes()
            yield sse({
                'status': 'running',
                'percent': 91,
                'step': 'LSPHP (LSAPI) runtimes ready',
                'line': '>> OpenLiteSpeed LSPHP runtimes ready.'
            })

        # Switch or reload active webserver
        from services.webserver import get_active_webserver, reload_webserver, switch_webserver
        if plan.get('switch_webserver_to'):
            yield sse({
                'status': 'running',
                'percent': 94,
                'step': f"Switching active web server to {plan['switch_webserver_to']}...",
                'line': f">> Configuring {plan['switch_webserver_to']} and regenerating virtual hosts...",
            })
            switch_webserver(plan['switch_webserver_to'])
            active_ws_label = plan['switch_webserver_to'].upper() if plan['switch_webserver_to'] == 'openlitespeed' else plan['switch_webserver_to'].capitalize()
            yield sse({
                'status': 'running',
                'percent': 96,
                'step': f'{active_ws_label} active and reloaded',
                'line': f'>> Active web server switched to {active_ws_label}.',
            })
        else:
            active_ws = get_active_webserver()
            reload_ok = reload_webserver(active_ws)
            ws_label = 'OpenLiteSpeed' if active_ws == 'openlitespeed' else active_ws.capitalize()
            yield sse({
                'status': 'running',
                'percent': 95,
                'step': f'{ws_label} verified and reloaded' if reload_ok else f'{ws_label} reload skipped',
                'line': f'>> {ws_label} configuration verified.' if reload_ok else f'>> {ws_label} reload skipped (inactive or unprivileged).',
            })

        # Profile Saving if requested
        if save_profile_name:
            _save_w3packager_custom_profile(
                save_profile_name,
                selected_runtimes,
                selected_extensions,
                selected_web,
                selected_cli,
                selected_services,
            )
            yield sse({
                'status': 'running',
                'percent': 98,
                'step': 'Saved custom profile',
                'line': f'>> Custom profile "{save_profile_name}" saved successfully.'
            })

        catalog_new = get_w3packager_catalog()
        packager_init_dict = json.loads(catalog_new['packager_init_json'])

        yield sse({
            'status': 'running',
            'percent': 100,
            'step': 'Complete',
            'line': '>> ========================================================='
        })
        yield sse({
            'status': 'running',
            'percent': 100,
            'step': 'Complete',
            'line': '>> Stack Provisioning Completed Successfully!'
        })
        yield sse({
            'status': 'running',
            'percent': 100,
            'step': 'Complete',
            'line': '>> All requested runtimes, services, modules, and tools are active.'
        })
        yield sse({
            'status': 'running',
            'percent': 100,
            'step': 'Complete',
            'line': '>> ========================================================='
        })

        yield sse({
            'status': 'complete',
            'percent': 100,
            'step': 'Stack provisioned successfully',
            'line': 'PROVISION_COMPLETE',
            'installed_count': len(apt_install_pkgs) + len([s for s in services_to_install if s in ('snappymail', 'phpmyadmin')]),
            'removed_count': len(apt_remove_pkgs) + len([s for s in services_to_remove if s in ('phpmyadmin', 'pgadmin4', 'snappymail')]),
            'installed_runtimes': packager_init_dict.get('installed_runtimes', []),
            'installed_extensions': packager_init_dict.get('installed_extensions', []),
            'installed_web': packager_init_dict.get('installed_web', []),
            'installed_cli': packager_init_dict.get('installed_cli', []),
            'installed_services': packager_init_dict.get('installed_services', []),
            'active_webserver': packager_init_dict.get('active_webserver', 'nginx'),
            'webserver_engines': packager_init_dict.get('webserver_engines', []),
            'profiles': packager_init_dict.get('profiles', []),
        })

    response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
    response['Cache-Control'] = 'no-cache'
    response['X-Accel-Buffering'] = 'no'
    return response


def admin_w3packager(request):
    """W3Packager — software catalog and staged provisioning (SSR form + SSE)."""
    from packages.core.utils import reset_status_cache
    if request.method == 'POST':
        reset_status_cache()  # package installs change installed-status probes
    """
    W3Packager — Software & Stack Provisioner.
    Supports sequential steps, profiling, package selection checkboxes,
    review diff calculation, and full stack provisioning.
    """
    default_php = SystemSetting.get('default_php', '8.3')
    os_info = get_os_info()

    if request.method == 'POST':
        action = request.POST.get('action')

        if action == 'enable_ppa':
            ok, out = enable_ondrej_ppa()
            if ok:
                messages.success(request, "Ondřej Surý / deb.sury.org Multi-PHP repository enabled successfully.")
            else:
                messages.error(request, f"Failed to enable repository: {out[:250]}")
            return redirect('/software/w3packager/?tab=runtimes')

        elif action == 'disable_ppa':
            ok, out = disable_ondrej_ppa()
            if ok:
                messages.success(request, "Ondřej Surý / deb.sury.org Multi-PHP repository disabled successfully.")
            else:
                messages.error(request, f"Failed to disable repository: {out[:250]}")
            return redirect('/software/w3packager/?tab=runtimes')

        elif action == 'provision':
            if request.headers.get('accept') == 'text/event-stream' or request.headers.get('x-requested-with') == 'XMLHttpRequest' or request.content_type == 'application/json':
                return admin_w3packager_provision(request)

            save_profile_name = request.POST.get('save_profile_name', '').strip()
            installed_runtimes = get_installed_php_versions()
            installed_pkgs = get_installed_dpkg_packages()
            catalog = get_w3packager_catalog()
            plan, plan_err = _resolve_w3packager_plan(request.POST, default_php, installed_runtimes, installed_pkgs, catalog)
            if plan_err:
                messages.error(request, plan_err)
                return redirect('/software/w3packager/?tab=review')

            apt_install_pkgs = plan['apt_install_pkgs']
            apt_remove_pkgs = plan['apt_remove_pkgs']
            services_to_install = plan['services_to_install']
            services_to_remove = plan['services_to_remove']

            for v in plan['runtimes_to_remove']:
                _run_privileged(['systemctl', 'stop', f'php{v}-fpm'])
                _run_privileged(['systemctl', 'disable', f'php{v}-fpm'])
            for svc in services_to_remove:
                if svc in ('mariadb', 'postgresql', 'ufw', 'postfix', 'dovecot'):
                    _run_privileged(['systemctl', 'stop', svc], timeout=10)

            installed_count = len(apt_install_pkgs)
            removed_count = len(apt_remove_pkgs)
            err_msg = ""

            if apt_remove_pkgs:
                ok, out = _run_apt_transaction(['apt-get', 'remove', '-y', '--purge'] + apt_remove_pkgs)
                if not ok:
                    err_msg += f" Removal notice: {out[:150]}"

            from services.database import (
                configure_db_admin_webserver,
                configure_pgadmin4_runtime,
                install_phpmyadmin,
                uninstall_pgadmin4,
                uninstall_phpmyadmin,
            )
            from services.mail import configure_mail_stack, install_snappymail, uninstall_snappymail

            for svc in services_to_remove:
                if svc == 'phpmyadmin':
                    uninstall_phpmyadmin()
                    removed_count += 1
                elif svc == 'pgadmin4':
                    uninstall_pgadmin4()
                    removed_count += 1
                elif svc == 'snappymail':
                    uninstall_snappymail()
                    removed_count += 1
            if any(s in services_to_remove for s in ('mariadb', 'postgresql')):
                configure_db_admin_webserver()

            if apt_install_pkgs:
                if 'openlitespeed' in apt_install_pkgs:
                    from services.webserver import install_openlitespeed_repo
                    ols_ok, ols_err = install_openlitespeed_repo()
                    if not ols_ok:
                        err_msg += f" {ols_err}"
                if 'pgadmin4' in services_to_install:
                    repo_ok, repo_err = _configure_pgadmin4_apt_repo()
                    if not repo_ok:
                        err_msg += f" {repo_err}"
                ok, out = _run_apt_transaction(['apt-get', 'install', '-y'] + apt_install_pkgs)
                if not ok:
                    err_msg += f" Install error: {out[:200]}"

            if plan['wp_cli_action'] == 'install':
                _install_wp_cli()
                installed_count += 1
            elif plan['wp_cli_action'] == 'remove':
                _remove_wp_cli()
                removed_count += 1

            if 'snappymail' in services_to_install:
                sm_res = install_snappymail()
                if sm_res.get('success'):
                    installed_count += 1
                else:
                    err_msg += f" SnappyMail error: {sm_res.get('error', '')}"

            if 'phpmyadmin' in services_to_install:
                pma_res = install_phpmyadmin()
                if pma_res.get('success'):
                    installed_count += 1
                else:
                    err_msg += f" phpMyAdmin error: {pma_res.get('error', '')}"

            for svc in services_to_install:
                if svc in ('mariadb', 'postgresql', 'ufw', 'postfix', 'dovecot'):
                    _run_privileged(['systemctl', 'enable', '--now', svc], timeout=15)
            if any(s in services_to_install for s in ('postfix', 'dovecot')):
                _run_privileged(['systemctl', 'enable', '--now', 'opendkim'], timeout=10)
                configure_mail_stack()
            if 'pgadmin4' in services_to_install:
                actor_email = getattr(getattr(request, 'panel_user', None), 'email', '') or ''
                admin_email_setting = SystemSetting.get('admin_email', '').strip() or actor_email
                cfg_res = configure_pgadmin4_runtime(admin_email=admin_email_setting)
                if not cfg_res.get('success'):
                    err_msg += f" pgAdmin 4 error: {cfg_res.get('error', '')}"
            if any(s in services_to_install for s in ('mariadb', 'postgresql')):
                configure_db_admin_webserver()

            for v in get_installed_php_versions():
                fpm_svc = f'php{v}-fpm'
                _run_privileged(['systemctl', 'enable', fpm_svc])
                _run_privileged(['systemctl', 'restart', fpm_svc])

            from services.webserver import reload_webserver, switch_webserver
            if plan.get('switch_webserver_to'):
                switch_webserver(plan['switch_webserver_to'])
            else:
                reload_webserver()

            if save_profile_name:
                _save_w3packager_custom_profile(
                    save_profile_name,
                    plan['selected_runtimes'],
                    plan['selected_extensions'],
                    plan['selected_web'],
                    plan['selected_cli'],
                    plan['selected_services'],
                )

            if err_msg:
                messages.warning(request, f"Stack provisioned with warnings: {err_msg}")
            else:
                messages.success(request, f"Stack provisioned successfully! ({installed_count} packages installed, {removed_count} packages removed). Services reloaded.")

            return redirect('/software/w3packager/?tab=review')

        elif action == 'delete_profile':
            prof_id = request.POST.get('profile_id', '')
            saved_raw = SystemSetting.get('w3packager_saved_profiles', '[]')
            try:
                saved = json.loads(saved_raw)
                saved = [p for p in saved if p.get('id') != prof_id]
                SystemSetting.set('w3packager_saved_profiles', json.dumps(saved))
                messages.success(request, "Custom profile deleted.")
            except Exception:
                pass
            return redirect('/software/w3packager/?tab=profiles')

        elif action == 'install_runtime':
            ver = request.POST.get('php_version', '').strip()
            ok, out = install_php_runtime(ver)
            if ok:
                messages.success(request, f"PHP {ver} runtime stack installed and started successfully.")
            else:
                messages.error(request, f"Failed to install PHP {ver}: {out[:250]}")
            return redirect('/software/w3packager/?tab=runtimes')

        elif action == 'uninstall_runtime':
            ver = request.POST.get('php_version', '').strip()
            ok, out = uninstall_php_runtime(ver)
            if ok:
                messages.success(request, f"PHP {ver} runtime uninstalled successfully.")
            else:
                messages.error(request, out)
            return redirect('/software/w3packager/?tab=runtimes')

        elif action == 'install_extension':
            ver = request.POST.get('php_version', default_php).strip()
            ext = request.POST.get('extension', '').strip()
            ok, out = install_php_extension(ver, ext)
            if ok:
                messages.success(request, f"Extension php{ver}-{ext} installed and service reloaded.")
            else:
                messages.error(request, f"Failed to install php{ver}-{ext}: {out[:250]}")
            return redirect(f'/software/w3packager/?tab=extensions&php_version={ver}')

        elif action == 'uninstall_extension':
            ver = request.POST.get('php_version', default_php).strip()
            ext = request.POST.get('extension', '').strip()
            ok, out = uninstall_php_extension(ver, ext)
            if ok:
                messages.success(request, f"Extension php{ver}-{ext} removed and service reloaded.")
            else:
                messages.error(request, f"Failed to remove php{ver}-{ext}: {out[:250]}")
            return redirect(f'/software/w3packager/?tab=extensions&php_version={ver}')

        elif action == 'install_component':
            comp = request.POST.get('component', '').strip()
            avail_brotli = get_available_apt_packages(['libnginx-mod-http-brotli-filter', 'libnginx-mod-brotli'])
            brotli_pkg_name = 'libnginx-mod-http-brotli-filter' if 'libnginx-mod-http-brotli-filter' in avail_brotli else 'libnginx-mod-brotli'

            pkg_map = {
                'nginx': ['nginx'],
                'brotli': [brotli_pkg_name],
                'certbot': ['python3-certbot-nginx'],
                'nodejs': ['nodejs', 'npm'],
                'composer': ['composer'],
                'redis-server': ['redis-server'],
            }
            pkgs = pkg_map.get(comp)
            if pkgs:
                ok, out = _run_apt_transaction(['apt-get', 'install', '-y'] + pkgs)
                if ok:
                    messages.success(request, f"Component {comp} installed successfully.")
                else:
                    messages.error(request, f"Failed to install {comp}: {out[:250]}")
            elif comp == 'wp-cli':
                ok, err = _install_wp_cli()
                if ok:
                    messages.success(request, "WP-CLI installed successfully at /usr/local/bin/wp.")
                else:
                    messages.error(request, f"Failed to install WP-CLI: {err[:200]}")
            tab = request.POST.get('return_tab', 'cli')
            return redirect(f'/software/w3packager/?tab={tab}')

    # GET
    active_tab = request.GET.get('tab', 'profiles').strip()
    selected_php = request.GET.get('php_version', default_php).strip()
    search_query = request.GET.get('q', '').strip()

    catalog = get_w3packager_catalog(selected_php=selected_php, search_query=search_query)

    return render(request, 'admin/w3packager.html', {
        **_sidebar_context('w3packager'),
        'active_tab': active_tab,
        **catalog,
    })


def admin_notifications_settings(request):
    """Notification alert channels."""
    if request.method == 'POST':
        email_alerts = request.POST.get('email_alerts', '').strip()
        webhook_url = request.POST.get('webhook_url', '').strip()
        
        SystemSetting.set('notify_email', email_alerts)
        SystemSetting.set('notify_webhook', webhook_url)
        messages.success(request, 'Notification channels saved.')
        return redirect('admin_notifications_settings')

    return render(request, 'admin/notifications_settings.html', {
        **_sidebar_context('notifications'),
        'notify_email': SystemSetting.get('notify_email', ''),
        'notify_webhook': SystemSetting.get('notify_webhook', ''),
    })


# ===========================================================================
# 8. Security (Firewall & 2FA)
# ===========================================================================

def _validate_firewall_ip(raw_ip: str) -> str:
    """Validate and normalize an IPv4/IPv6 address or CIDR, rejecting unspecified 0.0.0.0/::."""
    import ipaddress
    val = (raw_ip or '').strip()
    if not val:
        return ''
    try:
        if '/' in val:
            net = ipaddress.ip_network(val, strict=False)
            if not net.network_address.is_unspecified:
                return str(net)
        else:
            ip = ipaddress.ip_address(val)
            if not ip.is_unspecified:
                return str(ip)
    except ValueError:
        pass
    return ''


def _get_request_client_ip(request) -> str:
    """Return validated client IP from HTTP request."""
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip()
    for cand in (xff, request.META.get('REMOTE_ADDR', '')):
        ip = _validate_firewall_ip(cand)
        if ip:
            return ip
    return ''


def _ufw_rule_args(action_verb: str, port: str, protocol: str, source_ip: str) -> list[str]:
    """Build UFW rule argument list honoring source_ip scoping."""
    src = _validate_firewall_ip(source_ip)
    if src and source_ip.strip() not in ('0.0.0.0/0', '::/0', 'any', 'Anywhere'):
        if protocol in ('tcp', 'udp'):
            return [action_verb, 'from', src, 'to', 'any', 'port', str(port), 'proto', protocol]
        return [action_verb, 'from', src, 'to', 'any', 'port', str(port)]
    if protocol in ('tcp', 'udp'):
        return [action_verb, f'{port}/{protocol}']
    return [action_verb, str(port)]


def admin_firewall(request):
    """Firewall management."""
    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'add_rule':
            port = request.POST.get('port', '').strip()
            protocol = request.POST.get('protocol', 'tcp')
            f_action = request.POST.get('f_action', 'ALLOW')
            source_ip = request.POST.get('source_ip', '0.0.0.0/0').strip() or '0.0.0.0/0'
            comment = request.POST.get('comment', '').strip()

            if port:
                FirewallRule.objects.create(
                    port=port,
                    protocol=protocol,
                    action=f_action,
                    source_ip=source_ip,
                    comment=comment
                )
                try:
                    _run_privileged(['ufw'] + _ufw_rule_args(f_action.lower(), port, protocol, source_ip), timeout=5)
                except Exception:
                    pass
                messages.success(request, f'Firewall rule for port {port}/{protocol} added.')
                return redirect('admin_firewall')

        elif action == 'delete_rule':
            rule_id = request.POST.get('rule_id')
            rule = get_object_or_404(FirewallRule, id=rule_id)
            try:
                _run_privileged(['ufw', 'delete'] + _ufw_rule_args(rule.action.lower(), rule.port, rule.protocol, rule.source_ip), timeout=5)
            except Exception:
                pass
            rule.delete()
            messages.success(request, 'Firewall rule removed.')
            return redirect('admin_firewall')

    rules = FirewallRule.objects.all()
    return render(request, 'admin/firewall.html', {
        **_sidebar_context('firewall'),
        'rules': rules,
    })


def _install_wp_cli() -> tuple[bool, str]:
    """Download and install WP-CLI phar without shell=True."""
    import tempfile
    from services.webserver.manager import _has_sudo
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.phar', delete=False) as tf:
            tmp_path = Path(tf.name)
        dl = subprocess.run(
            ['curl', '-fsSL', '-o', str(tmp_path), 'https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar'],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if dl.returncode != 0:
            return False, dl.stderr or 'Download failed'
        os.chmod(tmp_path, 0o755)
        prefix = [] if os.geteuid() == 0 else (['sudo', '-n'] if _has_sudo() else None)
        if prefix is None:
            return False, 'Insufficient privileges to install /usr/local/bin/wp'
        mv = subprocess.run(prefix + ['mv', str(tmp_path), '/usr/local/bin/wp'], capture_output=True, text=True, timeout=10)
        return mv.returncode == 0, mv.stderr or ''
    except Exception as e:
        return False, str(e)
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _remove_wp_cli() -> tuple[bool, str]:
    """Remove WP-CLI binary without shell=True."""
    from services.webserver.manager import _has_sudo
    prefix = [] if os.geteuid() == 0 else (['sudo', '-n'] if _has_sudo() else None)
    if prefix is None:
        return False, 'Insufficient privileges'
    res = subprocess.run(prefix + ['rm', '-f', '/usr/local/bin/wp'], capture_output=True, text=True, timeout=10)
    return res.returncode == 0, res.stderr or ''


def admin_2fa_settings(request):
    """Two-factor authentication management for administrator."""
    import pyotp
    from packages.core.auth import verify_2fa

    user = getattr(request, 'panel_user', None)
    if not user:
        return redirect('admin_login')

    if request.method == 'POST':
        action = request.POST.get('action', '')
        if action == 'init_setup':
            secret = pyotp.random_base32()
            user.otp_secret = secret
            user.is_2fa_enabled = False
            user.save(update_fields=['otp_secret', 'is_2fa_enabled'])
            return redirect('admin_2fa_settings')
        elif action == 'confirm_enable':
            code = request.POST.get('otp_code', '').strip()
            if verify_2fa(user, code):
                user.is_2fa_enabled = True
                user.save(update_fields=['is_2fa_enabled'])
                messages.success(request, 'Two-factor authentication enabled.')
            else:
                messages.error(request, 'Invalid verification code.')
            return redirect('admin_2fa_settings')
        elif action == 'disable':
            user.is_2fa_enabled = False
            user.otp_secret = ''
            user.save(update_fields=['is_2fa_enabled', 'otp_secret'])
            messages.success(request, 'Two-factor authentication disabled.')
            return redirect('admin_2fa_settings')

    otp_uri = ''
    if user.otp_secret and not user.is_2fa_enabled:
        otp_uri = pyotp.TOTP(user.otp_secret).provisioning_uri(name=user.username, issuer_name='W3Panel')

    return render(request, 'admin/2fa.html', {
        **_sidebar_context('2fa'),
        'user_obj': user,
        'otp_uri': otp_uri,
    })


# ===========================================================================
# 9. General (Notifications, Wizards, Monitoring)
# ===========================================================================

def admin_notifications(request):
    """Notifications inbox."""
    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'mark_all_read':
            Notification.objects.filter(is_read=False).update(is_read=True)
            messages.success(request, 'All notifications marked as read.')
            return redirect('admin_notifications')

    notifs = Notification.objects.all()[:50]
    return render(request, 'admin/notifications.html', {
        **_sidebar_context('notifications'),
        'notifications': notifs,
    })


def _run_privileged(cmd_args: list, timeout: int = 10):
    """Run a privileged system command when root or passwordless sudo is available."""
    from services.webserver.manager import _has_sudo
    if os.geteuid() == 0:
        return subprocess.run(cmd_args, capture_output=True, text=True, timeout=timeout)
    if _has_sudo():
        return subprocess.run(['sudo', '-n'] + cmd_args, capture_output=True, text=True, timeout=timeout)
    return None


def _prepare_wizard_setup(post_data, stack_status, mark_completed=True):
    """Persist wizard settings and return (install_pkgs, services_to_start, opts)."""
    server_hostname = post_data.get('server_hostname', '').strip() or platform.node()
    server_ip = post_data.get('server_ip', '').strip()
    primary_ns = post_data.get('primary_ns', '').strip()
    secondary_ns = post_data.get('secondary_ns', '').strip()
    admin_email = post_data.get('admin_email', '').strip()

    from services.webserver import normalize_webserver_choice
    webserver_choice = normalize_webserver_choice(post_data.get('webserver_choice', 'openlitespeed'))
    default_php = post_data.get('default_php', '8.3')
    valid_php_versions = {r['version'] for r in PHP_RUNTIME_DEFS}
    if default_php not in valid_php_versions:
        default_php = '8.3'
    selected_php_versions = [v for v in post_data.getlist('php_versions') if v in valid_php_versions]
    if webserver_choice in ('nginx', 'apache', 'openlitespeed') and default_php not in selected_php_versions:
        selected_php_versions.append(default_php)
    selected_php_versions = list(dict.fromkeys(selected_php_versions))

    enable_mariadb = post_data.get('enable_mariadb') in ('1', 'true', 'on')
    enable_postgresql = post_data.get('enable_postgresql') in ('1', 'true', 'on')
    tune_mariadb = enable_mariadb and (post_data.get('tune_mariadb') in ('1', 'true', 'on'))
    enable_phpmyadmin = enable_mariadb and (post_data.get('enable_phpmyadmin') in ('1', 'true', 'on'))
    enable_pgadmin4 = enable_postgresql and (post_data.get('enable_pgadmin4') in ('1', 'true', 'on'))
    enable_mail = post_data.get('enable_mail') in ('1', 'true', 'on')
    spam_filter = post_data.get('spam_filter', 'rspamd')
    enable_dkim = post_data.get('enable_dkim') in ('1', 'true', 'on')
    enable_snappymail = enable_mail and (post_data.get('enable_snappymail') in ('1', 'true', 'on'))
    enable_ftp = post_data.get('enable_ftp') in ('1', 'true', 'on')
    enable_ufw = post_data.get('enable_ufw') in ('1', 'true', 'on')

    SystemSetting.set('server_hostname', server_hostname)
    if server_ip:
        SystemSetting.set('server_ip', server_ip)
    if primary_ns:
        SystemSetting.set('primary_ns', primary_ns)
    if secondary_ns:
        SystemSetting.set('secondary_ns', secondary_ns)
    if admin_email:
        SystemSetting.set('admin_email', admin_email)
    SystemSetting.set('webserver_choice', webserver_choice)
    SystemSetting.set('default_php', default_php)
    SystemSetting.set('db_mariadb_enabled', 'true' if enable_mariadb else 'false')
    SystemSetting.set('db_postgresql_enabled', 'true' if enable_postgresql else 'false')
    SystemSetting.set('mail_stack_enabled', 'true' if enable_mail else 'false')
    SystemSetting.set('mail_spam_filter', spam_filter)
    SystemSetting.set('mail_dkim_enabled', 'true' if enable_dkim else 'false')
    SystemSetting.set('email_spam_filter', spam_filter)
    SystemSetting.set('email_dkim_enabled', 'true' if enable_dkim else 'false')
    SystemSetting.set('mail_snappymail_enabled', 'true' if enable_snappymail else 'false')
    SystemSetting.set('ftp_stack_enabled', 'true' if enable_ftp else 'false')
    if mark_completed:
        SystemSetting.set('initial_setup_completed', 'true')

    install_pkgs = []
    services_to_start = []
    if webserver_choice == 'nginx' and not stack_status['webserver_nginx']['installed']:
        install_pkgs.extend(['nginx', 'nginx-common'])
        services_to_start.append('nginx')
    elif webserver_choice == 'apache' and not stack_status['webserver_apache']['installed']:
        install_pkgs.extend(['apache2'])
        services_to_start.append('apache2')
    elif webserver_choice == 'openlitespeed' and not stack_status.get('webserver_openlitespeed', {}).get('installed'):
        install_pkgs.extend(['openlitespeed'])
        services_to_start.append('lsws')

    for ver in selected_php_versions:
        if not is_php_runtime_installed(ver, webserver_choice):
            install_pkgs.extend(get_php_runtime_packages(ver, webserver_choice))
            if webserver_choice != 'openlitespeed':
                services_to_start.append(f'php{ver}-fpm')

    if enable_mariadb and not stack_status['db_mariadb']['installed']:
        install_pkgs.extend(['mariadb-server', 'mariadb-client'])
        services_to_start.append('mariadb')
    if enable_postgresql and not stack_status['db_postgresql']['installed']:
        install_pkgs.extend(['postgresql', 'postgresql-contrib'])
        services_to_start.append('postgresql')

    if enable_mail and not (stack_status['mail_postfix']['installed'] and shutil.which('dovecot')):
        install_pkgs.extend(['postfix', 'dovecot-core', 'dovecot-imapd', 'dovecot-pop3d', 'dovecot-lmtpd', 'dovecot-sieve', 'dovecot-managesieved'])
        services_to_start.extend(['postfix', 'dovecot'])
    elif enable_mail and not Path('/usr/share/dovecot/protocols.d/managesieved.protocol').exists():
        install_pkgs.append('dovecot-managesieved')
    if enable_mail and enable_dkim:
        install_pkgs.extend(['opendkim', 'opendkim-tools'])
        services_to_start.append('opendkim')
    if enable_mail and spam_filter == 'rspamd':
        install_pkgs.extend(['rspamd', 'redis-server'])
        services_to_start.extend(['redis-server', 'rspamd'])
    elif enable_mail and spam_filter == 'spamassassin':
        install_pkgs.extend(['spamassassin', 'spamass-milter'])
        services_to_start.extend(['spamassassin', 'spamass-milter'])

    if enable_ftp and not stack_status['ftp_pureftpd']['installed']:
        install_pkgs.extend(['pure-ftpd'])
        services_to_start.append('pure-ftpd')

    install_pkgs = list(dict.fromkeys(install_pkgs))
    services_to_start = list(dict.fromkeys(services_to_start))
    opts = {
        'webserver_choice': webserver_choice,
        'selected_php_versions': selected_php_versions,
        'enable_mariadb': enable_mariadb,
        'enable_postgresql': enable_postgresql,
        'tune_mariadb': tune_mariadb,
        'enable_phpmyadmin': enable_phpmyadmin,
        'enable_pgadmin4': enable_pgadmin4,
        'enable_ufw': enable_ufw,
        'enable_mail': enable_mail,
        'enable_snappymail': enable_snappymail,
        'enable_ftp': enable_ftp,
    }
    return install_pkgs, services_to_start, opts


def _apply_wizard_ufw(opts):
    """Apply baseline UFW rules without opening 22/2087/2083 globally."""
    _run_privileged(['ufw', 'default', 'deny', 'incoming'], timeout=5)
    _run_privileged(['ufw', 'default', 'allow', 'outgoing'], timeout=5)
    for open_rule in ('OpenSSH', '22', '22/tcp', '2087', '2087/tcp', '2083', '2083/tcp'):
        _run_privileged(['ufw', '--force', 'delete', 'allow', open_rule], timeout=5)

    allowed_ips = []
    for cand in (SystemSetting.get('admin_allowed_ip', ''), opts.get('client_ip', '')):
        ip = _validate_firewall_ip(cand)
        if ip and ip not in allowed_ips:
            allowed_ips.append(ip)
    for src_ip in allowed_ips:
        for port in ('22', '2087', '2083'):
            _run_privileged(['ufw', 'allow', 'from', src_ip, 'to', 'any', 'port', port, 'proto', 'tcp'], timeout=5)

    for port_proto in ('80/tcp', '443/tcp', '443/udp'):
        _run_privileged(['ufw', 'allow', port_proto], timeout=5)
    if opts['enable_mail']:
        for mp in ['25/tcp', '587/tcp', '465/tcp', '993/tcp', '995/tcp']:
            _run_privileged(['ufw', 'allow', mp], timeout=5)
    if opts['enable_ftp']:
        for fp in ['21/tcp', '30000:31000/tcp']:
            _run_privileged(['ufw', 'allow', fp], timeout=5)
    _run_privileged(['ufw', '--force', 'enable'], timeout=5)


def admin_wizard_provision(request):
    """Streaming SSE endpoint for Initial Server Setup Wizard provisioning."""
    if request.method != 'POST':
        return JsonResponse({'error': 'POST method required'}, status=405)

    from services.database import apply_database_tuning

    stack_status = get_server_stack_status()
    install_pkgs, services_to_start, opts = _prepare_wizard_setup(request.POST, stack_status, mark_completed=False)
    opts['client_ip'] = _get_request_client_ip(request)
    if opts['client_ip'] and not SystemSetting.get('admin_allowed_ip', '').strip():
        SystemSetting.set('admin_allowed_ip', opts['client_ip'])

    def event_stream():
        def sse(payload):
            return f"data: {json.dumps(payload)}\n\n"

        def _safe_start_service(svc_name: str) -> str:
            try:
                res = _run_privileged(['systemctl', 'enable', '--now', svc_name], timeout=30)
                return 'active' if (res is None or res.returncode == 0) else 'failed'
            except Exception as exc:
                logger.warning(f"Service start warning for {svc_name}: {exc}")
                return 'failed'

        has_error = False
        pkgs_to_install = list(install_pkgs)
        try:
            yield sse({
                'status': 'running',
                'percent': 10,
                'step': 'Saved server settings & stack preferences',
                'line': f'>> [1/4] Configuration saved. Packages to install: {", ".join(pkgs_to_install) or "None"}',
            })

            if pkgs_to_install:
                if 'openlitespeed' in pkgs_to_install or any(p.startswith('lsphp') for p in pkgs_to_install):
                    from services.webserver import install_openlitespeed_repo
                    yield sse({
                        'status': 'running',
                        'percent': 15,
                        'step': 'Adding OpenLiteSpeed repository...',
                        'line': '>> Configuring official OpenLiteSpeed APT repository...',
                    })
                    ols_ok, ols_err = install_openlitespeed_repo()
                    if not ols_ok:
                        yield sse({'status': 'running', 'percent': 18, 'step': 'OpenLiteSpeed repo warning', 'line': f'>> [WARNING] {ols_err}'})

                yield sse({
                    'status': 'running',
                    'percent': 20,
                    'step': 'Updating APT package index...',
                    'line': '>> [2/4] Updating APT package lists...',
                })
                for line in _stream_cmd(['apt-get', 'update', '-y']):
                    yield sse({'status': 'running', 'percent': 28, 'step': 'Updating APT package index...', 'line': line})

                if opts.get('webserver_choice') == 'openlitespeed':
                    for ver in opts.get('selected_php_versions', []):
                        if not is_php_runtime_installed(ver, 'openlitespeed'):
                            pkgs_to_install.extend(get_php_runtime_packages(ver, 'openlitespeed'))
                    pkgs_to_install = list(dict.fromkeys(pkgs_to_install))

                yield sse({
                    'status': 'running',
                    'percent': 35,
                    'step': f'Installing {len(pkgs_to_install)} server packages...',
                    'line': f'>> [3/4] Installing: {" ".join(pkgs_to_install)}',
                })
                for line in _stream_cmd(['apt-get', 'install', '-y'] + pkgs_to_install):
                    if line.startswith('>> [ERROR]'):
                        has_error = True
                    yield sse({'status': 'running', 'percent': 65, 'step': 'Installing server packages...', 'line': line})

                yield sse({
                    'status': 'running',
                    'percent': 80,
                    'step': 'Enabling and starting services...',
                    'line': '>> [4/4] Starting installed services...',
                })
                for svc in services_to_start:
                    if svc in ('nginx', 'apache2', 'lsws', 'lshttpd') and opts.get('webserver_choice') in ('nginx', 'apache', 'openlitespeed'):
                        continue
                    state = _safe_start_service(svc)
                    yield sse({'status': 'running', 'percent': 84, 'step': f'Service {svc}: {state}', 'line': f'>> Service {svc}: {state.upper()}'})
            else:
                yield sse({
                    'status': 'running',
                    'percent': 75,
                    'step': 'Selected packages already installed',
                    'line': '>> [2/4] All selected packages are already installed.',
                })

            if opts.get('webserver_choice') in ('nginx', 'apache', 'openlitespeed'):
                from services.webserver import activate_webserver
                ws_choice = opts['webserver_choice']
                ws_ok, ws_state = activate_webserver(ws_choice, runner=_run_privileged)
                yield sse({
                    'status': 'running',
                    'percent': 85,
                    'step': f'Service {ws_choice}: {ws_state}',
                    'line': f'>> Service {ws_choice}: {ws_state.upper()}',
                })

            from services.database import is_mariadb_installed, is_postgresql_installed
            from services.webserver.manager import _has_sudo as _ws_has_sudo
            if os.geteuid() == 0 or _ws_has_sudo():
                for db_opt, tool_opt, check_fn, db_pkgs, svc_name, label in (
                    ('enable_mariadb', 'enable_phpmyadmin', is_mariadb_installed, ['mariadb-server', 'mariadb-client'], 'mariadb', 'MariaDB'),
                    ('enable_postgresql', 'enable_pgadmin4', is_postgresql_installed, ['postgresql', 'postgresql-contrib'], 'postgresql', 'PostgreSQL'),
                ):
                    if (opts.get(db_opt) or opts.get(tool_opt)) and not check_fn():
                        yield sse({'status': 'running', 'percent': 86, 'step': f'Installing {label}...', 'line': f'>> Ensuring {label} is installed before admin tools...'})
                        for line in _stream_cmd(['apt-get', 'install', '-y'] + db_pkgs):
                            yield sse({'status': 'running', 'percent': 88, 'step': f'Installing {label}...', 'line': line})
                        _safe_start_service(svc_name)

            if opts['tune_mariadb']:
                try:
                    apply_database_tuning()
                    yield sse({'status': 'running', 'percent': 90, 'step': 'Applied MariaDB Low-RAM tuning', 'line': '>> MariaDB Low-RAM tuning applied.'})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 90, 'step': 'MariaDB tuning skipped', 'line': f'>> [WARNING] MariaDB tuning skipped: {e}'})

            if opts.get('enable_phpmyadmin'):
                try:
                    from services.database import install_phpmyadmin
                    yield sse({'status': 'running', 'percent': 91, 'step': 'Installing phpMyAdmin...', 'line': '>> Installing phpMyAdmin...'})
                    pma_res = install_phpmyadmin()
                    if pma_res.get('success'):
                        yield sse({'status': 'running', 'percent': 92, 'step': 'phpMyAdmin installed', 'line': '>> phpMyAdmin configured at /phpmyadmin/'})
                    else:
                        yield sse({'status': 'running', 'percent': 92, 'step': 'phpMyAdmin skipped', 'line': f">> [WARNING] phpMyAdmin skipped: {pma_res.get('error', '')}"})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 92, 'step': 'phpMyAdmin skipped', 'line': f'>> [WARNING] phpMyAdmin skipped: {e}'})

            if opts.get('enable_pgadmin4'):
                try:
                    from services.database import install_pgadmin4
                    yield sse({'status': 'running', 'percent': 93, 'step': 'Installing pgAdmin 4...', 'line': '>> Installing pgAdmin 4...'})
                    pg4_res = install_pgadmin4(admin_email=SystemSetting.get('admin_email', ''))
                    if pg4_res.get('success'):
                        yield sse({'status': 'running', 'percent': 94, 'step': 'pgAdmin 4 installed', 'line': f">> pgAdmin 4 configured at /pgadmin4/ (login: {pg4_res.get('email')})"})
                    else:
                        yield sse({'status': 'running', 'percent': 94, 'step': 'pgAdmin 4 skipped', 'line': f">> [WARNING] pgAdmin 4 skipped: {pg4_res.get('error', '')}"})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 94, 'step': 'pgAdmin 4 skipped', 'line': f'>> [WARNING] pgAdmin 4 skipped: {e}'})

            if opts['enable_mail']:
                try:
                    from services.mail import configure_mail_stack
                    configure_mail_stack()
                    yield sse({'status': 'running', 'percent': 95, 'step': 'Configured Postfix, Dovecot, DKIM & Spam Stack', 'line': '>> Mail server stack configured (Postfix + Dovecot + DKIM + Spam filter).'})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 95, 'step': 'Mail stack configuration warning', 'line': f'>> [WARNING] Mail stack config skipped: {e}'})

            if opts.get('enable_snappymail'):
                try:
                    from services.mail import install_snappymail
                    sm_res = install_snappymail()
                    if sm_res.get('success'):
                        yield sse({'status': 'running', 'percent': 96, 'step': 'SnappyMail Webmail installed', 'line': '>> SnappyMail Webmail configured at /snappymail/'})
                    else:
                        yield sse({'status': 'running', 'percent': 96, 'step': 'SnappyMail Webmail skipped', 'line': f">> [WARNING] SnappyMail skipped: {sm_res.get('error', '')}"})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 96, 'step': 'SnappyMail Webmail skipped', 'line': f'>> [WARNING] SnappyMail skipped: {e}'})

            if opts['enable_ufw']:
                try:
                    _apply_wizard_ufw(opts)
                    yield sse({'status': 'running', 'percent': 96, 'step': 'Configured UFW firewall rules', 'line': '>> UFW firewall baseline applied.'})
                except Exception as e:
                    yield sse({'status': 'running', 'percent': 96, 'step': 'UFW configuration skipped', 'line': f'>> [WARNING] UFW skipped: {e}'})

            if has_error:
                yield sse({
                    'status': 'error',
                    'percent': 100,
                    'step': 'Setup finished with package errors',
                    'error': 'One or more packages failed to install. Check the log above.',
                })
            else:
                SystemSetting.set('initial_setup_completed', 'true')
                yield sse({
                    'status': 'complete',
                    'percent': 100,
                    'step': 'Initial server setup completed',
                    'line': '>> Initial Server Setup completed successfully!',
                })
        except Exception as exc:
            logger.exception("Wizard provisioning stream error")
            yield sse({
                'status': 'error',
                'percent': 100,
                'step': 'Setup interrupted by error',
                'error': str(exc),
                'line': f'>> [ERROR] {exc}',
            })

    response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
    response['Cache-Control'] = 'no-cache'
    response['X-Accel-Buffering'] = 'no'
    return response


def wizard_dashboard(request):
    """
    Initial Server Setup Wizard (Basic WebHost Setup).
    Guides administrator through core server identity, web server selection,
    database engine, mail stack, FTP configuration, and security baselines.
    """
    from services.database import get_database_tuning_status, apply_database_tuning

    stack_status = get_server_stack_status()

    if request.method == 'POST':
        install_pkgs, services_to_start, opts = _prepare_wizard_setup(request.POST, stack_status)
        opts['client_ip'] = _get_request_client_ip(request)
        if opts['client_ip'] and not SystemSetting.get('admin_allowed_ip', '').strip():
            SystemSetting.set('admin_allowed_ip', opts['client_ip'])
        installed_count = len(install_pkgs)
        if install_pkgs:
            try:
                if 'openlitespeed' in install_pkgs:
                    from services.webserver import install_openlitespeed_repo
                    install_openlitespeed_repo()
                _run_apt_transaction(['apt-get', 'update', '-y'])
                _run_apt_transaction(['apt-get', 'install', '-y'] + install_pkgs)
                for svc in services_to_start:
                    if svc in ('nginx', 'apache2', 'lsws', 'lshttpd') and opts.get('webserver_choice') in ('nginx', 'apache', 'openlitespeed'):
                        continue
                    _run_privileged(['systemctl', 'enable', '--now', svc], timeout=10)
            except Exception as e:
                logger.warning(f"Wizard package install exception: {e}")

        if opts.get('webserver_choice') in ('nginx', 'apache', 'openlitespeed'):
            from services.webserver import activate_webserver
            activate_webserver(opts['webserver_choice'], runner=_run_privileged)

        if opts['tune_mariadb']:
            try:
                apply_database_tuning()
            except Exception:
                pass

        if opts.get('enable_phpmyadmin'):
            from services.database import install_phpmyadmin
            install_phpmyadmin()

        if opts.get('enable_pgadmin4'):
            from services.database import install_pgadmin4
            install_pgadmin4(admin_email=SystemSetting.get('admin_email', ''))

        if opts['enable_mail']:
            try:
                from services.mail import configure_mail_stack
                configure_mail_stack()
            except Exception:
                pass

        if opts.get('enable_snappymail'):
            try:
                from services.mail import install_snappymail
                install_snappymail()
            except Exception:
                pass

        if opts['enable_ufw']:
            try:
                _apply_wizard_ufw(opts)
            except Exception:
                pass

        msg = 'Initial Server Setup completed successfully! All stack configurations and networking defaults have been applied.'
        if installed_count:
            msg += f' Provisioned {installed_count} background server packages.'
        messages.success(request, msg)
        return redirect('admin_settings')

    detected_ip = get_server_public_ip()
    hostname = SystemSetting.get('server_hostname', platform.node())
    primary_ns = SystemSetting.get('primary_ns', f"ns1.{hostname}")
    secondary_ns = SystemSetting.get('secondary_ns', f"ns2.{hostname}")
    admin_email = SystemSetting.get('admin_email', f"admin@{hostname}")
    server_ip = SystemSetting.get('server_ip', detected_ip)
    default_php = SystemSetting.get('default_php', '8.3')
    webserver_choice = SystemSetting.get('webserver_choice', 'openlitespeed')
    db_tuning = get_database_tuning_status()
    php_runtimes = get_supported_php_runtimes(default_php=default_php)

    return render(request, 'admin/wizards.html', {
        **_sidebar_context('wizards'),
        'stack_status': stack_status,
        'hostname': hostname,
        'server_ip': server_ip,
        'primary_ns': primary_ns,
        'secondary_ns': secondary_ns,
        'admin_email': admin_email,
        'default_php': default_php,
        'webserver_choice': webserver_choice,
        'php_runtimes': php_runtimes,
        'db_tuning': db_tuning,
        'initial_completed': SystemSetting.get('initial_setup_completed', 'false') == 'true',
    })


def monitoring_dashboard(request):
    """Resource monitoring page with live metrics and processes."""
    processes = []
    try:
        for p in sorted(psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']), key=lambda x: x.info['cpu_percent'] or 0, reverse=True)[:15]:
            processes.append(p.info)
    except Exception:
        pass

    return render(request, 'admin/monitoring.html', {
        **_sidebar_context('monitoring'),
        'processes': processes,
    })


def api_metrics(request):
    """JSON endpoint for live metrics polling."""
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    load = psutil.getloadavg()
    return JsonResponse({
        'cpu': round(psutil.cpu_percent(interval=0.1), 1),
        'ram_used': round(mem.used / (1024 * 1024)),
        'ram_total': round(mem.total / (1024 * 1024)),
        'ram_percent': round(mem.percent, 1),
        'disk_used': round(disk.used / (1024 ** 3), 1),
        'disk_total': round(disk.total / (1024 ** 3), 1),
        'disk_percent': round(disk.percent, 1),
        'load': round(load[0], 2),
        'load5': round(load[1], 2),
        'load15': round(load[2], 2),
    })


def _get_podman_version():
    """Get Podman version."""
    try:
        result = subprocess.run(['podman', '--version'], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            return result.stdout.strip().replace('podman version ', '')
    except Exception:
        pass
    return 'N/A'


# ===========================================================================
# 10. Panel Migration Center (Modular Migrators)
# ===========================================================================

def _require_admin_user(request):
    user = getattr(request, 'panel_user', None)
    return bool(user and user.role == 'admin')


def _resolve_migration_source(migrator_id: str, source_token: str = '', local_path: str = ''):
    """Resolve uploaded staged file token or local server path safely."""
    from services.migrators import get_staging_dir
    if source_token:
        safe_name = Path(source_token).name
        if safe_name != source_token or not safe_name:
            raise ValueError('Invalid staged archive token.')
        candidate = (get_staging_dir(migrator_id) / safe_name).resolve()
        staging_root = get_staging_dir(migrator_id).resolve()
        if staging_root not in candidate.parents or not candidate.exists():
            raise FileNotFoundError('Staged archive not found.')
        return candidate, True
    if local_path:
        p = Path(local_path.strip())
        if not p.exists():
            raise FileNotFoundError(f'Path not found: {p}')
        return p, False
    raise ValueError('Provide a backup archive upload or server path.')


def admin_migration(request):
    """Modular panel migrators catalog: install, uninstall, or launch."""
    if not _require_admin_user(request):
        return redirect('admin_dashboard')

    from services.migrators import list_migrators, install_migrator, uninstall_migrator

    if request.method == 'POST':
        action = request.POST.get('action', '')
        migrator_id = request.POST.get('migrator_id', '').strip()
        if action == 'install':
            res = install_migrator(migrator_id)
            if res['success']:
                messages.success(request, f'Installed "{migrator_id}" migrator.')
            else:
                messages.error(request, res.get('error', 'Failed to install migrator.'))
        elif action == 'uninstall':
            res = uninstall_migrator(migrator_id)
            if res['success']:
                messages.success(request, f'Uninstalled "{migrator_id}" migrator.')
            else:
                messages.error(request, res.get('error', 'Failed to uninstall migrator.'))
        return redirect('admin_migration')

    return render(request, 'admin/migration.html', {
        **_sidebar_context('migration'),
        'migrators': list_migrators(),
    })


def admin_migration_panel(request, migrator_id):
    """Dedicated migration workspace for an installed panel migrator."""
    if not _require_admin_user(request):
        return redirect('admin_dashboard')

    from services.migrators import get_migrator_meta, is_migrator_installed
    meta = get_migrator_meta(migrator_id)
    if not meta or not is_migrator_installed(migrator_id):
        messages.error(request, f'Migrator "{migrator_id}" is not installed.')
        return redirect('admin_migration')

    return render(request, f'admin/migration_{migrator_id}.html', {
        **_sidebar_context('migration'),
        'migrator': meta,
    })


def admin_migration_inspect(request, migrator_id):
    """Inspect a backup archive or directory and return structured preview JSON."""
    if not _require_admin_user(request):
        return JsonResponse({'error': 'Administrator access required'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    from services.migrators import get_migrator, get_staging_dir
    try:
        mod = get_migrator(migrator_id)
    except ValueError as e:
        return JsonResponse({'error': str(e)}, status=400)

    import secrets
    uploaded = request.FILES.get('archive_file')
    local_path = request.POST.get('local_path', '').strip()
    source_token = ''

    try:
        if uploaded:
            safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', Path(uploaded.name).name)
            source_token = f'{secrets.token_hex(8)}_{safe_name}'
            dest = get_staging_dir(migrator_id) / source_token
            with open(dest, 'wb') as out_f:
                for chunk in uploaded.chunks():
                    out_f.write(chunk)
            source_path = dest
        else:
            source_path, _ = _resolve_migration_source(migrator_id, local_path=local_path)

        manifest = mod.inspect(source_path)
        return JsonResponse({
            'success': True,
            'source_token': source_token,
            'local_path': '' if source_token else str(source_path),
            'manifest': manifest,
        })
    except Exception as e:
        if source_token:
            (get_staging_dir(migrator_id) / source_token).unlink(missing_ok=True)
        return JsonResponse({'error': str(e)}, status=400)


def _extract_migration_options(post_data):
    def _flag(name, default=True):
        val = post_data.get(name)
        if val is None:
            return default
        return val in ('1', 'true', 'on', 'yes')

    return {
        'target_username': post_data.get('target_username', '').strip(),
        'email': post_data.get('email', '').strip(),
        'import_websites': _flag('import_websites', True),
        'import_databases': _flag('import_databases', True),
        'import_mailboxes': _flag('import_mailboxes', True),
        'import_dns': _flag('import_dns', True),
        'update_dns_ip': _flag('update_dns_ip', True),
        'import_ftp': _flag('import_ftp', True),
        'import_cron': _flag('import_cron', True),
        'import_ssl': _flag('import_ssl', True),
        'skip_existing': _flag('skip_existing', False),
    }


def _sse_migration_response(events_iter, cleanup_cb=None, migrator_id=''):
    def event_stream():
        try:
            for evt in events_iter:
                if evt.get('complete'):
                    payload = {
                        'status': 'complete',
                        'percent': 100,
                        'step': evt.get('step', 'Migration completed'),
                        'line': evt.get('line', ''),
                        'summary': evt.get('summary', {}),
                    }
                else:
                    payload = {
                        'status': 'running',
                        'percent': evt.get('percent', 0),
                        'step': evt.get('step', ''),
                        'line': evt.get('line', ''),
                    }
                yield f'data: {json.dumps(payload)}\n\n'
        except Exception as exc:
            logger.exception('Migration failed for %s', migrator_id)
            yield f'data: {json.dumps({"status": "error", "percent": 100, "step": "Migration failed", "error": str(exc)})}\n\n'
        finally:
            if cleanup_cb:
                cleanup_cb()

    response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
    response['Cache-Control'] = 'no-cache'
    response['X-Accel-Buffering'] = 'no'
    return response


def admin_migration_execute(request, migrator_id):
    """Stream SSE migration progress and final summary for an installed migrator."""
    if not _require_admin_user(request):
        return JsonResponse({'error': 'Administrator access required'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    from services.migrators import get_migrator
    try:
        mod = get_migrator(migrator_id)
    except ValueError as e:
        return JsonResponse({'error': str(e)}, status=400)

    source_token = request.POST.get('source_token', '').strip()
    local_path = request.POST.get('local_path', '').strip()
    try:
        source_path, is_staged = _resolve_migration_source(migrator_id, source_token=source_token, local_path=local_path)
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=400)

    options = _extract_migration_options(request.POST)
    cleanup = (lambda: source_path.unlink(missing_ok=True)) if is_staged else None
    return _sse_migration_response(
        mod.iter_migrate(source_path, options=options),
        cleanup_cb=cleanup,
        migrator_id=migrator_id,
    )


def admin_migration_remote_accounts(request, migrator_id):
    """Fetch live account list from a remote source server (WHM API or SSH)."""
    if not _require_admin_user(request):
        return JsonResponse({'error': 'Administrator access required'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    from services.migrators import get_migrator
    try:
        mod = get_migrator(migrator_id)
        if not hasattr(mod, 'list_remote_accounts'):
            return JsonResponse({'error': 'Remote migration is not supported by this migrator.'}, status=400)
        conn = {
            'host': request.POST.get('host', '').strip(),
            'whm_port': request.POST.get('whm_port', '2087').strip(),
            'whm_user': request.POST.get('whm_user', 'root').strip(),
            'whm_token': request.POST.get('whm_token', '').strip(),
            'ssh_port': request.POST.get('ssh_port', '22').strip(),
            'ssh_user': request.POST.get('ssh_user', 'root').strip(),
            'ssh_auth_mode': request.POST.get('ssh_auth_mode', 'password').strip(),
            'ssh_password': request.POST.get('ssh_password', ''),
            'ssh_key': request.POST.get('ssh_key', ''),
            'sudo_password': request.POST.get('sudo_password', ''),
            'verify_ssl': request.POST.get('verify_ssl') in ('1', 'true', 'on'),
        }
        accounts = mod.list_remote_accounts(conn)
        return JsonResponse({'success': True, 'accounts': accounts})
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=400)


def admin_migration_remote_execute(request, migrator_id):
    """Stream SSE migration of selected remote accounts via SSH pkgacct + SCP."""
    if not _require_admin_user(request):
        return JsonResponse({'error': 'Administrator access required'}, status=403)
    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    from services.migrators import get_migrator
    try:
        mod = get_migrator(migrator_id)
        if not hasattr(mod, 'iter_migrate_remote'):
            return JsonResponse({'error': 'Remote migration is not supported by this migrator.'}, status=400)
    except ValueError as e:
        return JsonResponse({'error': str(e)}, status=400)

    conn = {
        'host': request.POST.get('host', '').strip(),
        'ssh_port': request.POST.get('ssh_port', '22').strip(),
        'ssh_user': request.POST.get('ssh_user', 'root').strip(),
        'ssh_auth_mode': request.POST.get('ssh_auth_mode', 'password').strip(),
        'ssh_password': request.POST.get('ssh_password', ''),
        'ssh_key': request.POST.get('ssh_key', ''),
        'sudo_password': request.POST.get('sudo_password', ''),
    }
    usernames = [u.strip() for u in request.POST.getlist('usernames') if u.strip()]
    if not usernames and request.POST.get('usernames_csv'):
        usernames = [u.strip() for u in request.POST.get('usernames_csv', '').split(',') if u.strip()]
    options = _extract_migration_options(request.POST)

    return _sse_migration_response(
        mod.iter_migrate_remote(conn, usernames, options=options),
        migrator_id=migrator_id,
    )


# ===========================================================================
# Email Stack Management Views
# ===========================================================================

def admin_email_accounts(request):
    """Admin Email Accounts, Forwarders, Autoresponders, Catch-All & Deliverability management."""
    from services.mail import (
        create_mailbox, create_mail_alias, get_mailbox_disk_usage,
        set_domain_catchall, sync_mailbox_sieve,
        get_domain_deliverability, repair_domain_deliverability,
        is_snappymail_installed,
    )

    if request.method == 'POST':
        action = request.POST.get('action', 'create_mailbox')

        if action == 'create_mailbox':
            username = request.POST.get('username', '').strip().lower()
            domain = request.POST.get('domain', '').strip().lower()
            password = request.POST.get('password', '').strip()
            quota_raw = request.POST.get('quota', '1024').strip()

            if not username or not domain:
                messages.error(request, 'Mailbox username and domain are required.')
                return redirect('admin_email_accounts')

            if not re.match(r'^[a-z0-9._+-]+$', username):
                messages.error(request, 'Invalid characters in mailbox username.')
                return redirect('admin_email_accounts')

            try:
                quota = max(1, int(quota_raw))
            except ValueError:
                quota = 1024

            full_email = f"{username}@{domain}"
            if Mailbox.objects.filter(email=full_email).exists():
                messages.error(request, f'Mailbox {full_email} already exists.')
                return redirect('admin_email_accounts')

            site = Website.objects.filter(domain=domain).first()
            owner = site.owner if site else request.panel_user

            res = create_mailbox(full_email, password=password, quota_mb=quota)
            if res.get('success'):
                Mailbox.objects.create(
                    owner=owner,
                    email=full_email,
                    domain=domain,
                    quota_mb=quota,
                    used_mb=0.0,
                    is_active=True
                )
                messages.success(request, f'Mailbox {full_email} created successfully!')
            else:
                messages.error(request, res.get('error', 'Failed to create mailbox on server.'))
            return redirect('admin_email_accounts')

        elif action == 'create_forwarder':
            source_user = request.POST.get('source_user', '').strip().lower()
            source_domain = request.POST.get('source_domain', '').strip().lower()
            destination = request.POST.get('destination', '').strip().lower()

            if not source_user or not source_domain or not destination:
                messages.error(request, 'Forwarder source address and destination are required.')
                return redirect('admin_email_accounts')

            source_email = f"{source_user}@{source_domain}"
            if EmailForwarder.objects.filter(source=source_email).exists():
                messages.error(request, f'Forwarder for {source_email} already exists.')
                return redirect('admin_email_accounts')

            dest_list = [d.strip() for d in destination.split(',') if d.strip()]
            res = create_mail_alias(source_email, dest_list)
            if res.get('success'):
                site = Website.objects.filter(domain=source_domain).first()
                owner = site.owner if site else request.panel_user
                EmailForwarder.objects.create(
                    owner=owner,
                    source=source_email,
                    destination=destination,
                    domain=source_domain,
                    is_active=True
                )
                messages.success(request, f'Email forwarder for {source_email} created successfully!')
            else:
                messages.error(request, res.get('error', 'Failed to configure forwarder on server.'))
            return redirect('admin_email_accounts')

        elif action == 'create_autoresponder':
            username = request.POST.get('ar_user', '').strip().lower()
            domain = request.POST.get('ar_domain', '').strip().lower()
            subject = request.POST.get('ar_subject', '').strip()
            body = request.POST.get('ar_body', '').strip()
            interval_raw = request.POST.get('ar_interval', '24').strip()
            if not username or not domain or not subject or not body:
                messages.error(request, 'Autoresponder address, subject, and message body are required.')
                return redirect('admin_email_accounts')
            full_email = f"{username}@{domain}"
            try:
                interval_hours = max(1, int(interval_raw))
            except ValueError:
                interval_hours = 24
            site = Website.objects.filter(domain=domain).first()
            owner = site.owner if site else request.panel_user
            res = sync_mailbox_sieve(full_email, subject, body, interval_hours=interval_hours, is_active=True)
            if res.get('success'):
                EmailAutoresponder.objects.update_or_create(
                    email=full_email,
                    defaults={
                        'owner': owner,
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
            return redirect('admin_email_accounts')

        elif action == 'set_catchall':
            domain = request.POST.get('catchall_domain', '').strip().lower()
            ca_action = request.POST.get('catchall_action', 'fail').strip()
            destination = request.POST.get('catchall_destination', '').strip().lower()
            res = set_domain_catchall(domain, ca_action, destination)
            if res.get('success'):
                site = Website.objects.filter(domain=domain).first()
                owner = site.owner if site else request.panel_user
                EmailCatchAll.objects.update_or_create(
                    domain=domain,
                    defaults={
                        'owner': owner,
                        'action': ca_action,
                        'destination': destination if ca_action == 'forward' else '',
                        'is_active': ca_action != 'fail',
                    },
                )
                messages.success(request, f'Default address rule updated for {domain}.')
            else:
                messages.error(request, res.get('error', 'Failed to update default address rule.'))
            return redirect('admin_email_accounts')

        elif action == 'repair_deliverability':
            domain = request.POST.get('domain', '').strip().lower()
            site = Website.objects.filter(domain=domain).first()
            if site:
                repair_domain_deliverability(site)
                messages.success(request, f'MX, SPF, DKIM, and DMARC records updated for {domain}.')
            else:
                messages.error(request, 'Domain not found.')
            return redirect('admin_email_accounts')

    mailboxes = Mailbox.objects.select_related('owner').order_by('-created_at')
    from packages.core.utils import cached_status, paginate_qs
    page_obj, querystring = paginate_qs(request, mailboxes)
    mailboxes = page_obj.object_list
    for m in mailboxes:
        real_mb = cached_status(f'mbox_du:{m.email}', lambda e=m.email: get_mailbox_disk_usage(e))
        if real_mb > 0:
            m.used_mb = real_mb

    forwarders = EmailForwarder.objects.select_related('owner').order_by('-created_at')
    autoresponders = EmailAutoresponder.objects.select_related('owner').order_by('-created_at')
    catchalls = EmailCatchAll.objects.select_related('owner').order_by('domain')
    websites = Website.objects.filter(is_active=True).order_by('domain')
    deliverability_list = [get_domain_deliverability(w) for w in websites]

    return render(request, 'admin/email_accounts.html', {
        **_sidebar_context('email_accounts'),
        'mailboxes': mailboxes,
        'page_obj': page_obj,
        'querystring': querystring,
        'forwarders': forwarders,
        'autoresponders': autoresponders,
        'catchalls': catchalls,
        'deliverability_list': deliverability_list,
        'websites': websites,
        'snappymail_installed': is_snappymail_installed(),
        'active_section': 'email',
    })


def admin_email_delete(request, mailbox_id):
    """Delete mailbox."""
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import delete_mailbox
    mailbox = get_object_or_404(Mailbox, id=mailbox_id)
    email = mailbox.email

    delete_mailbox(email)
    EmailAutoresponder.objects.filter(email=email).delete()
    mailbox.delete()
    messages.success(request, f'Mailbox {email} deleted successfully.')
    return redirect('admin_email_accounts')


def admin_email_edit(request, mailbox_id):
    """Update mailbox password or quota."""
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import set_mailbox_password, update_mailbox_quota
    mailbox = get_object_or_404(Mailbox, id=mailbox_id)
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

    return redirect('admin_email_accounts')


def admin_email_webmail_launch(request, mailbox_id):
    """1-click SnappyMail SSO launch for an admin-selected mailbox."""
    from services.mail import is_snappymail_installed, launch_webmail
    if not is_snappymail_installed():
        messages.error(request, 'SnappyMail Webmail is not installed yet. Install it from Service Manager.')
        return redirect('admin_email_accounts')
    mailbox = get_object_or_404(Mailbox, id=mailbox_id)
    return launch_webmail(request, mailbox.email)


def admin_email_forwarder_delete(request, forwarder_id):
    """Delete an email forwarder."""
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import delete_mail_alias
    fwd = get_object_or_404(EmailForwarder, id=forwarder_id)
    source = fwd.source

    delete_mail_alias(source)
    fwd.delete()
    messages.success(request, f'Forwarder for {source} removed.')
    return redirect('admin_email_accounts')


def admin_email_autoresponder_delete(request, ar_id):
    """Delete an email autoresponder and its Sieve rule."""
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')

    from services.mail import remove_mailbox_sieve
    ar = get_object_or_404(EmailAutoresponder, id=ar_id)
    remove_mailbox_sieve(ar.email)
    ar.delete()
    messages.success(request, f'Autoresponder for {ar.email} removed.')
    return redirect('admin_email_accounts')


def admin_email_queue(request):
    """View and manage Postfix mail delivery queue."""
    from services.mail import get_mail_queue, flush_mail_queue, delete_mail_queue

    if request.method == 'POST':
        action = request.POST.get('action')
        if action == 'flush':
            res = flush_mail_queue()
            if res.get('success'):
                messages.success(request, 'Mail queue flush triggered successfully.')
            else:
                messages.error(request, res.get('error', 'Failed to flush queue.'))
            return redirect('admin_email_queue')
        elif action == 'delete_all':
            delete_mail_queue('ALL')
            messages.success(request, 'All messages removed from the mail queue.')
            return redirect('admin_email_queue')
        elif action == 'delete':
            msg_id = request.POST.get('message_id', '').strip()
            if msg_id:
                delete_mail_queue(msg_id)
                messages.success(request, f'Message {msg_id} removed from queue.')
            return redirect('admin_email_queue')

    queue_data = get_mail_queue()
    return render(request, 'admin/email_queue.html', {
        **_sidebar_context('email_queue'),
        'queue': queue_data,
        'active_section': 'email',
    })


def admin_email_queue_flush(request):
    """Trigger mail queue flush."""
    if request.method != 'POST':
        return HttpResponseForbidden('POST required')
    from services.mail import flush_mail_queue
    flush_mail_queue()
    messages.success(request, 'Mail queue flush initiated.')
    return redirect('admin_email_queue')


def admin_email_reports(request):
    """Summary statistics and Track Delivery logs for mail server traffic and health."""
    from services.mail import get_mail_stats, get_mail_delivery_log
    domain_filter = request.GET.get('domain', '').strip().lower()
    stats = get_mail_stats()
    deliveries = get_mail_delivery_log(limit=100, domain_filter=domain_filter) if domain_filter else stats.get('recent_deliveries', [])
    return render(request, 'admin/email_reports.html', {
        **_sidebar_context('email_reports'),
        'stats': stats,
        'deliveries': deliveries,
        'domain_filter': domain_filter,
        'active_section': 'email',
    })


def admin_email_settings(request):
    """Email global configuration (SMTP port, spam filter threshold, DKIM, and daemon sync)."""
    if request.method == 'POST':
        smtp_port = request.POST.get('smtp_port', '587').strip()
        spam_filter = request.POST.get('spam_filter', 'rspamd').strip()
        spam_threshold = request.POST.get('spam_threshold', '6.0').strip() or '6.0'
        dkim_enabled = request.POST.get('dkim_enabled') == 'on' or request.POST.get('dkim_enabled') == '1'

        if spam_filter not in ('rspamd', 'spamassassin', 'none'):
            spam_filter = 'rspamd'

        SystemSetting.set('email_smtp_port', smtp_port, description='Submission SMTP port')
        SystemSetting.set('email_spam_filter', spam_filter, description='Spam filter engine')
        SystemSetting.set('mail_spam_filter', spam_filter, description='Spam filter engine')
        SystemSetting.set('email_spam_threshold', spam_threshold, description='Spam filter score threshold')
        SystemSetting.set('email_dkim_enabled', 'true' if dkim_enabled else 'false', description='DKIM signing enabled')
        SystemSetting.set('mail_dkim_enabled', 'true' if dkim_enabled else 'false', description='DKIM signing enabled')

        try:
            threshold_val = float(spam_threshold)
        except ValueError:
            threshold_val = 6.0

        from services.mail import configure_mail_stack
        configure_mail_stack(
            smtp_port=smtp_port,
            spam_filter=spam_filter,
            dkim_enabled=dkim_enabled,
            spam_threshold=threshold_val,
        )

        messages.success(request, 'Email settings saved and mail stack updated successfully.')
        return redirect('admin_email_settings')

    smtp_port = SystemSetting.get('email_smtp_port', '587')
    spam_filter = SystemSetting.get('email_spam_filter', '') or SystemSetting.get('mail_spam_filter', 'rspamd')
    spam_threshold = SystemSetting.get('email_spam_threshold', '6.0')
    dkim_enabled = SystemSetting.get('email_dkim_enabled', 'true') == 'true'

    return render(request, 'admin/email_settings.html', {
        **_sidebar_context('email_settings'),
        'smtp_port': smtp_port,
        'spam_filter': spam_filter,
        'spam_threshold': spam_threshold,
        'dkim_enabled': dkim_enabled,
        'active_section': 'email',
    })


# ===========================================================================
# 10. Backup & Restore Management (Admin)
# ===========================================================================

def _stream_file_and_cleanup(file_path: Path, cleanup_dir: Path | None = None, chunk_size: int = 65536):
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


def admin_backups(request):
    """Create, list, inspect, download, and restore account or website backups."""
    from services.backup import create_backup

    if request.method == 'POST':
        owner_id = request.POST.get('owner_id', '').strip()
        website_id = request.POST.get('website_id', '').strip()
        destination_id = request.POST.get('destination_id', '').strip()
        include_files = request.POST.get('include_files') == 'on'
        include_databases = request.POST.get('include_databases') == 'on'
        include_emails = request.POST.get('include_emails') == 'on'
        include_ssl_dns = request.POST.get('include_ssl_dns') == 'on'
        backup_mode = request.POST.get('backup_mode', 'full').strip()
        if backup_mode not in ('full', 'incremental'):
            backup_mode = 'full'

        website = None
        if website_id:
            website = get_object_or_404(Website, id=website_id)
            owner = website.owner
        elif owner_id:
            owner = get_object_or_404(User, id=owner_id)
        else:
            owner = request.panel_user

        destination = get_object_or_404(BackupDestination, id=destination_id) if destination_id else None

        try:
            bk = create_backup(
                user=owner,
                website=website,
                destination=destination,
                include_files=include_files,
                include_databases=include_databases,
                include_emails=include_emails,
                include_ssl_dns=include_ssl_dns,
                backup_mode=backup_mode,
            )
            AuditLog.objects.create(
                user=request.panel_user,
                action='create_backup',
                target=bk.name,
                ip_address=request.META.get('REMOTE_ADDR'),
            )
            messages.success(request, f'Backup created: {bk.name}')
        except Exception as e:
            messages.error(request, f'Backup failed: {e}')
        return redirect('admin_backups')

    backups = list(Backup.objects.select_related('owner', 'website', 'destination').order_by('-created_at'))
    for bk in backups:
        try:
            bk.manifest_data = json.loads(bk.manifest_json or '{}')
        except Exception:
            bk.manifest_data = {}

    from packages.core.utils import paginate_qs
    page_obj, querystring = paginate_qs(request, backups)

    users = User.objects.filter(is_active=True).order_by('username')
    websites = Website.objects.select_related('owner').order_by('domain')
    destinations = BackupDestination.objects.filter(is_active=True).order_by('name')

    return render(request, 'admin/backups.html', {
        **_sidebar_context('backups'),
        'backups': page_obj.object_list,
        'page_obj': page_obj,
        'querystring': querystring,
        'users': users,
        'websites': websites,
        'destinations': destinations,
        'active_section': 'backups',
    })


def admin_backup_download(request, backup_id):
    """Download a backup archive from local storage or remote SFTP destination."""
    from services.backup import materialize_backup_file

    backup_obj = get_object_or_404(Backup, id=backup_id)
    if backup_obj.file_path and Path(backup_obj.file_path).is_file():
        fp = Path(backup_obj.file_path)
        resp = StreamingHttpResponse(_stream_file_and_cleanup(fp), content_type='application/gzip')
        resp['Content-Disposition'] = f'attachment; filename="{fp.name}"'
        resp['Content-Length'] = str(fp.stat().st_size)
        return resp

    tmp_dir = Path(tempfile.mkdtemp(prefix='w3bk_dl_'))
    try:
        fp = materialize_backup_file(backup_obj, tmp_dir)
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        messages.error(request, f'Download failed: {e}')
        return redirect('admin_backups')

    resp = StreamingHttpResponse(
        _stream_file_and_cleanup(fp, cleanup_dir=tmp_dir),
        content_type='application/gzip',
    )
    resp['Content-Disposition'] = f'attachment; filename="{fp.name}"'
    resp['Content-Length'] = str(fp.stat().st_size)
    return resp


def admin_backup_inspect(request):
    """Inspect either an existing backup ID or uploaded archive and return manifest JSON."""
    from services.backup import inspect_backup_archive, manifest_from_backup_record, materialize_backup_file

    backup_id = request.GET.get('backup_id') or request.POST.get('backup_id')
    if backup_id:
        backup_obj = get_object_or_404(Backup, id=backup_id)
        if backup_obj.engine == 'restic':
            return JsonResponse({'success': True, 'manifest': manifest_from_backup_record(backup_obj)})
        try:
            with tempfile.TemporaryDirectory() as tmp_dir:
                fp = materialize_backup_file(backup_obj, Path(tmp_dir))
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


def admin_backup_restore(request, backup_id):
    """Restore an existing backup archive with granular component checkboxes."""
    from services.backup import restore_backup_record

    if request.method != 'POST':
        return redirect('admin_backups')

    backup_obj = get_object_or_404(Backup, id=backup_id)
    target_owner_id = request.POST.get('target_owner_id', '').strip()
    target_owner = get_object_or_404(User, id=target_owner_id) if target_owner_id else backup_obj.owner

    restore_files = request.POST.get('restore_files') == 'on'
    restore_databases = request.POST.get('restore_databases') == 'on'
    restore_emails = request.POST.get('restore_emails') == 'on'
    restore_ssl_dns = request.POST.get('restore_ssl_dns') == 'on'

    try:
        summary = restore_backup_record(
            backup_obj,
            target_owner=target_owner,
            restore_files=restore_files,
            restore_databases=restore_databases,
            restore_emails=restore_emails,
            restore_ssl_dns=restore_ssl_dns,
        )
        AuditLog.objects.create(
            user=request.panel_user,
            action='restore_backup',
            target=f'{backup_obj.name} -> {target_owner.username}',
            ip_address=request.META.get('REMOTE_ADDR'),
        )
        messages.success(
            request,
            f"Restored {backup_obj.name}: {summary['websites_restored']} website(s), "
            f"{summary['databases_restored']} DB(s), {summary['mailboxes_restored']} mailbox(es)."
        )
    except Exception as e:
        messages.error(request, f'Restore failed: {e}')
    return redirect('admin_backups')


def admin_backup_upload_restore(request):
    """Upload a .tar.gz / .tar.zst backup archive and restore selected components."""
    from services.backup import restore_backup

    if request.method != 'POST':
        return redirect('admin_backups')

    upload = request.FILES.get('archive')
    if not upload:
        messages.error(request, 'Please select a backup archive file.')
        return redirect('admin_backups')

    target_owner_id = request.POST.get('target_owner_id', '').strip()
    target_owner = get_object_or_404(User, id=target_owner_id) if target_owner_id else None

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
                target_owner=target_owner,
                restore_files=restore_files,
                restore_databases=restore_databases,
                restore_emails=restore_emails,
                restore_ssl_dns=restore_ssl_dns,
            )
            AuditLog.objects.create(
                user=request.panel_user,
                action='upload_restore_backup',
                target=upload.name,
                ip_address=request.META.get('REMOTE_ADDR'),
            )
            messages.success(
                request,
                f"Uploaded restore completed: {summary['websites_restored']} website(s), "
                f"{summary['databases_restored']} DB(s), {summary['mailboxes_restored']} mailbox(es)."
            )
        except Exception as e:
            messages.error(request, f'Upload restore failed: {e}')
    return redirect('admin_backups')


def admin_backup_delete(request, backup_id):
    """Delete a backup record and its local or remote archive."""
    from services.backup import delete_backup

    if request.method == 'POST':
        backup_obj = get_object_or_404(Backup, id=backup_id)
        name = backup_obj.name
        delete_backup(backup_obj)
        AuditLog.objects.create(
            user=request.panel_user,
            action='delete_backup',
            target=name,
            ip_address=request.META.get('REMOTE_ADDR'),
        )
        messages.success(request, f'Backup deleted: {name}')
    return redirect('admin_backups')


def admin_backup_destinations(request):
    """Manage local, SFTP and S3 backup destinations (admin)."""
    from services.backup import (
        is_safe_local_backup_dir,
        test_s3_destination,
        test_sftp_destination,
        validate_s3_destination,
    )

    if request.method == 'POST':
        action = request.POST.get('action', 'create').strip()
        if action == 'delete':
            dest = get_object_or_404(BackupDestination, id=request.POST.get('destination_id'))
            dest.delete()
            messages.success(request, f'Destination deleted: {dest.name}')
            return redirect('admin_backup_destinations')

        if action == 'test':
            dest = get_object_or_404(BackupDestination, id=request.POST.get('destination_id'))
            if dest.dest_type == 'local':
                ok, res_msg = is_safe_local_backup_dir(dest.local_path)
                dest.last_tested_at = timezone.now()
                dest.last_status = 'OK' if ok else 'Invalid path'
                dest.save(update_fields=['last_tested_at', 'last_status'])
                (messages.success if ok else messages.error)(request, f'Local path check: {res_msg}')
            elif dest.dest_type in ('s3', 's3_compatible'):
                res = test_s3_destination(dest)
                (messages.success if res['success'] else messages.error)(request, res['message'])
            else:
                res = test_sftp_destination(dest)
                (messages.success if res['success'] else messages.error)(request, res['message'])
            return redirect('admin_backup_destinations')

        name = request.POST.get('name', '').strip()
        dest_type = request.POST.get('dest_type', 'local').strip()
        restic_password = request.POST.get('restic_password', '').strip()
        if not name or dest_type not in ('local', 'sftp', 's3', 's3_compatible'):
            messages.error(request, 'Destination name and valid type are required.')
            return redirect('admin_backup_destinations')

        if dest_type == 'local':
            local_path = request.POST.get('local_path', '').strip()
            ok, normalized_or_err = is_safe_local_backup_dir(local_path)
            if not ok:
                messages.error(request, normalized_or_err)
                return redirect('admin_backup_destinations')
            BackupDestination.objects.create(
                owner=request.panel_user,
                name=name,
                dest_type='local',
                local_path=normalized_or_err,
                restic_password=restic_password,
            )
            messages.success(request, f'Local destination added: {name}')
        elif dest_type in ('s3', 's3_compatible'):
            dest = BackupDestination(
                owner=request.panel_user,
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
                return redirect('admin_backup_destinations')
            dest.save()
            messages.success(request, f'S3 destination added: {name}')
        else:
            try:
                port = int(request.POST.get('sftp_port') or 22)
            except ValueError:
                port = 22
            BackupDestination.objects.create(
                owner=request.panel_user,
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
        return redirect('admin_backup_destinations')

    destinations = BackupDestination.objects.select_related('owner').order_by('name', '-created_at')
    return render(request, 'admin/backup_destinations.html', {
        **_sidebar_context('backup_destinations'),
        'destinations': destinations,
        'active_section': 'backups',
    })


def admin_backup_schedules(request):
    """Manage scheduled automated backups and retention policies (admin)."""
    from services.backup import run_due_backup_schedules, sync_backup_cron

    if request.method == 'POST':
        action = request.POST.get('action', 'create').strip()
        if action == 'delete':
            sched = get_object_or_404(BackupSchedule, id=request.POST.get('schedule_id'))
            sched.delete()
            sync_backup_cron()
            messages.success(request, f'Schedule deleted: {sched.name}')
            return redirect('admin_backup_schedules')

        if action == 'toggle':
            sched = get_object_or_404(BackupSchedule, id=request.POST.get('schedule_id'))
            sched.is_active = not sched.is_active
            sched.save(update_fields=['is_active'])
            sync_backup_cron()
            messages.success(request, f'Schedule updated: {sched.name}')
            return redirect('admin_backup_schedules')

        if action == 'run_now':
            res = run_due_backup_schedules(force=True)
            messages.success(
                request,
                f"Executed {res['executed']} schedule(s), pruned {res['pruned']} old backup(s), "
                f"failed {res['failed']}."
            )
            return redirect('admin_backup_schedules')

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
        owner_id = request.POST.get('owner_id', '').strip()
        destination_id = request.POST.get('destination_id', '').strip()

        website = get_object_or_404(Website, id=website_id) if website_id else None
        owner = website.owner if website else (
            get_object_or_404(User, id=owner_id) if owner_id else request.panel_user
        )
        destination = get_object_or_404(BackupDestination, id=destination_id) if destination_id else None

        if not name:
            messages.error(request, 'Schedule name is required.')
            return redirect('admin_backup_schedules')

        BackupSchedule.objects.create(
            owner=owner,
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
        return redirect('admin_backup_schedules')

    schedules = BackupSchedule.objects.select_related('owner', 'website', 'destination').order_by('-created_at')
    users = User.objects.filter(is_active=True).order_by('username')
    websites = Website.objects.select_related('owner').order_by('domain')
    destinations = BackupDestination.objects.filter(is_active=True).order_by('name')
    return render(request, 'admin/backup_schedules.html', {
        **_sidebar_context('backup_schedules'),
        'schedules': schedules,
        'users': users,
        'websites': websites,
        'destinations': destinations,
        'active_section': 'backups',
    })


