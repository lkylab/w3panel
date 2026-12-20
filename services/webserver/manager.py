"""
W3Panel v2 — Web Server & VirtualHost Manager
Generates VirtualHost configurations (Nginx / OpenLiteSpeed) and provisions document roots.
Phase 1: Dedicated per-user PHP-FPM pools, OS kernel tuning, and Nginx Real-IP restoration.
"""
import os
import re
import shutil
import subprocess
import logging
from pathlib import Path

logger = logging.getLogger('w3panel.webserver')

NGINX_AVAILABLE = Path('/etc/nginx/sites-available')
NGINX_ENABLED = Path('/etc/nginx/sites-enabled')
SUPPORTED_WEBSERVERS = ('nginx', 'apache', 'openlitespeed')


def normalize_webserver_choice(choice: str) -> str:
    """Normalize webserver identifier to 'nginx', 'apache', 'openlitespeed', or 'none'."""
    val = (choice or '').strip().lower()
    if val in ('apache', 'apache2', 'httpd'):
        return 'apache'
    if val in ('openlitespeed', 'ols', 'lsws', 'litespeed'):
        return 'openlitespeed'
    if val == 'none':
        return 'none'
    return 'nginx'


def _get_nginx_sites_dir() -> Path:
    return Path(os.environ.get('W3PANEL_NGINX_SITES_DIR', str(NGINX_AVAILABLE)))


def _get_nginx_enabled_dir() -> Path:
    return Path(os.environ.get('W3PANEL_NGINX_ENABLED_DIR', str(NGINX_ENABLED)))


def _get_apache_sites_dir() -> Path:
    return Path(os.environ.get('W3PANEL_APACHE_SITES_DIR', '/etc/apache2/sites-available'))


def _get_apache_enabled_dir() -> Path:
    return Path(os.environ.get('W3PANEL_APACHE_ENABLED_DIR', '/etc/apache2/sites-enabled'))


def _get_ols_conf_dir() -> Path:
    return Path(os.environ.get('W3PANEL_OLS_CONF_DIR', '/usr/local/lsws/conf'))


def _get_ols_vhosts_dir() -> Path:
    return Path(os.environ.get('W3PANEL_OLS_VHOSTS_DIR', str(_get_ols_conf_dir() / 'vhosts')))


def _get_ols_modules_dir() -> Path:
    return Path(os.environ.get('W3PANEL_OLS_MODULES_DIR', str(_get_lsws_base_dir() / 'modules')))


def _ols_htaccess_source_dir() -> Path:
    return Path(__file__).resolve().parent / 'ols_htaccess'


def build_ols_htaccess_module() -> tuple[bool, str]:
    """Compile w3p_htaccess.so from bundled C++ LSIAPI sources."""
    src_dir = _ols_htaccess_source_dir()
    so_path = src_dir / 'w3p_htaccess.so'
    if not (src_dir / 'Makefile').exists():
        return False, f'Module source not found at {src_dir}'
    if not shutil.which('make') or not shutil.which('g++'):
        if so_path.exists():
            return True, str(so_path)
        return False, 'g++ and make are required to compile w3p_htaccess.so'
    try:
        res = subprocess.run(['make', '-C', str(src_dir), 'all'], capture_output=True, text=True, timeout=60)
        if res.returncode == 0 and so_path.exists():
            return True, str(so_path)
        return False, (res.stderr or res.stdout or 'Build failed').strip()
    except Exception as e:
        return False, str(e)


def install_ols_htaccess_module(build_if_missing: bool = True) -> dict:
    """Install compiled w3p_htaccess.so into OpenLiteSpeed modules directory."""
    src_dir = _ols_htaccess_source_dir()
    so_src = src_dir / 'w3p_htaccess.so'
    if not so_src.exists() and build_if_missing:
        ok, msg = build_ols_htaccess_module()
        if not ok:
            return {'success': False, 'error': msg}
    if not so_src.exists():
        return {'success': False, 'error': f'Compiled module not found at {so_src}'}

    modules_dir = _get_ols_modules_dir()
    target_so = modules_dir / 'w3p_htaccess.so'
    try:
        modules_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(so_src), str(target_so))
        os.chmod(str(target_so), 0o755)
        return {'success': True, 'module_path': str(target_so)}
    except (PermissionError, OSError) as exc:
        if os.geteuid() != 0 and _has_sudo():
            try:
                subprocess.run(['sudo', '-n', 'mkdir', '-p', str(modules_dir)], capture_output=True, timeout=5)
                cp_res = subprocess.run(
                    ['sudo', '-n', 'cp', str(so_src), str(target_so)],
                    capture_output=True, text=True, timeout=10,
                )
                if cp_res.returncode == 0:
                    subprocess.run(['sudo', '-n', 'chmod', '755', str(target_so)], capture_output=True, timeout=5)
                    return {'success': True, 'module_path': str(target_so)}
                return {'success': False, 'error': cp_res.stderr or cp_res.stdout}
            except Exception as e:
                return {'success': False, 'error': str(e)}
        return {'success': False, 'error': str(exc)}


def get_ols_htaccess_module_status() -> dict:
    """Return build, install, and httpd_config.conf registration status for w3p_htaccess."""
    src_so = _ols_htaccess_source_dir() / 'w3p_htaccess.so'
    installed_so = _get_ols_modules_dir() / 'w3p_htaccess.so'
    httpd_conf = _get_ols_conf_dir() / 'httpd_config.conf'
    enabled = False
    if _path_exists_privileged(httpd_conf):
        enabled = 'module w3p_htaccess' in _read_privileged_file(httpd_conf)
    return {
        'built': src_so.exists(),
        'installed': _path_exists_privileged(installed_so),
        'enabled': enabled,
        'source_so': str(src_so),
        'installed_so': str(installed_so),
    }


_RESTRICTED_PHP_USER_INI_KEYS = frozenset({
    'open_basedir', 'disable_functions', 'disable_classes', 'extension',
    'zend_extension', 'auto_prepend_file', 'auto_append_file', 'allow_url_include',
    'doc_root', 'user_dir', 'sendmail_path', 'engine', 'cgi.force_redirect',
    'session.save_path', 'upload_tmp_dir', 'user_ini.filename',
})


def sync_htaccess_php_user_ini(website) -> dict:
    """
    Sync safe php_value / php_flag directives from <doc_root>/.htaccess into <doc_root>/.user.ini
    so OpenLiteSpeed LSPHP (with LSPHP_ENABLE_USER_INI=on) applies them per-directory.
    """
    import shlex

    username = website.owner.username if website.owner else 'w3panel'
    doc_root = Path(website.doc_root) if website.doc_root else get_doc_root(username, website.domain, website.framework)
    htaccess_file = doc_root / '.htaccess'
    user_ini_file = doc_root / '.user.ini'
    begin_marker = '; BEGIN W3PANEL HTACCESS PHP'
    end_marker = '; END W3PANEL HTACCESS PHP'

    entries = {}
    if _path_exists_privileged(htaccess_file):
        raw = _read_privileged_file(htaccess_file)
        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#') or line.startswith('<'):
                continue
            try:
                toks = shlex.split(line, comments=True)
            except ValueError:
                toks = line.split()
            if len(toks) < 3:
                continue
            cmd = toks[0].lower()
            if cmd not in ('php_value', 'php_flag'):
                continue
            key = toks[1].strip()
            val = toks[2].replace('\r', '').replace('\n', '').strip()
            if not re.match(r'^[A-Za-z0-9_.]+$', key):
                continue
            if key.lower() in _RESTRICTED_PHP_USER_INI_KEYS:
                continue
            if cmd == 'php_flag':
                val = 'On' if val.lower() in ('on', '1', 'true', 'yes') else 'Off'
            entries[key] = val

    existing_ini = _read_privileged_file(user_ini_file) if _path_exists_privileged(user_ini_file) else ''
    pattern = re.compile(rf"\n?{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?", flags=re.DOTALL)
    cleaned = pattern.sub('\n', existing_ini).rstrip()

    if not entries:
        if begin_marker in existing_ini:
            if cleaned.strip():
                _write_privileged_file(user_ini_file, cleaned + '\n')
            else:
                _remove_privileged_file(user_ini_file)
        return {'success': True, 'synced_count': 0}

    block_lines = [begin_marker] + [f'{k} = {v}' for k, v in entries.items()] + [end_marker]
    new_content = (cleaned + '\n\n' if cleaned else '') + '\n'.join(block_lines) + '\n'
    ok = _write_privileged_file(user_ini_file, new_content)
    if ok and _has_sudo() and username and username != 'w3panel':
        try:
            subprocess.run(['sudo', '-n', 'chown', f'{username}:{username}', str(user_ini_file)], capture_output=True, timeout=3)
        except Exception:
            pass
    return {'success': ok, 'synced_count': len(entries), 'path': str(user_ini_file)}


def is_webserver_installed(engine: str) -> bool:
    """Return True if the specified webserver binary is installed on the host."""
    eng = normalize_webserver_choice(engine)
    if eng == 'nginx':
        return bool(shutil.which('nginx'))
    if eng == 'apache':
        return bool(shutil.which('apache2') or shutil.which('apache2ctl') or Path('/usr/sbin/apache2').exists())
    if eng == 'openlitespeed':
        return bool(
            shutil.which('openlitespeed')
            or shutil.which('lswsctrl')
            or Path('/usr/local/lsws/bin/openlitespeed').exists()
            or Path('/usr/local/lsws/bin/lswsctrl').exists()
        )
    return False


def get_active_webserver() -> str:
    """Return active configured webserver ('nginx', 'apache', or 'openlitespeed')."""
    env_override = os.environ.get('W3PANEL_WEBSERVER_CHOICE', '').strip()
    if env_override:
        norm = normalize_webserver_choice(env_override)
        return norm if norm in SUPPORTED_WEBSERVERS else 'nginx'
    try:
        from packages.core.models import SystemSetting
        configured = SystemSetting.get('webserver_choice', '').strip()
        if configured:
            norm = normalize_webserver_choice(configured)
            if norm in SUPPORTED_WEBSERVERS:
                return norm
    except Exception:
        pass
    for candidate in SUPPORTED_WEBSERVERS:
        if is_webserver_installed(candidate):
            return candidate
    return 'nginx'


def _ols_bin_path() -> str | None:
    return (
        shutil.which('openlitespeed')
        or ('/usr/local/lsws/bin/openlitespeed' if Path('/usr/local/lsws/bin/openlitespeed').exists() else None)
    )


def _ols_ctrl_path() -> str | None:
    return (
        shutil.which('lswsctrl')
        or ('/usr/local/lsws/bin/lswsctrl' if Path('/usr/local/lsws/bin/lswsctrl').exists() else None)
    )


def install_openlitespeed_repo() -> tuple[bool, str]:
    """Configure official OpenLiteSpeed APT repository safely."""
    import tempfile
    if Path('/etc/apt/sources.list.d/lst_debian_repo.list').exists():
        return True, 'OpenLiteSpeed repository already configured'
    if os.geteuid() != 0 and not _has_sudo():
        return False, 'Insufficient privileges to add OpenLiteSpeed repository'
    prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
    tmp_script = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.sh', delete=False) as tf:
            tmp_script = Path(tf.name)
        dl = subprocess.run(
            ['curl', '-fsSL', '-o', str(tmp_script), 'https://repo.litespeed.sh'],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if dl.returncode != 0:
            return False, dl.stderr or 'Failed to download repo.litespeed.sh'
        res = subprocess.run(prefix + ['bash', str(tmp_script)], capture_output=True, text=True, timeout=60)
        return res.returncode == 0, (res.stdout or '') + (res.stderr or '')
    except Exception as e:
        return False, str(e)
    finally:
        if tmp_script and tmp_script.exists():
            try:
                tmp_script.unlink()
            except OSError:
                pass


def _has_sudo() -> bool:
    """Check if passwordless sudo is available."""
    try:
        res = subprocess.run(['sudo', '-n', 'true'], capture_output=True, timeout=2)
        return res.returncode == 0
    except Exception:
        return False


def _get_users_base_dir() -> Path:
    """Return base directory for user home directories: /home by default."""
    env_dir = os.environ.get('W3PANEL_USERS_DIR')
    if env_dir:
        p = Path(env_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p
    target = Path('/home')
    if target.exists():
        return target
    fallback = Path('/tmp/w3panel/users')
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _get_vhost_dir() -> Path:
    """Return directory for generated virtual hosts."""
    target = Path(os.environ.get('W3PANEL_VHOST_DIR', '/etc/w3panel/vhosts'))
    try:
        target.mkdir(parents=True, exist_ok=True)
        return target
    except Exception:
        fallback = Path('/tmp/w3panel/vhosts')
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _get_php_pool_dir(php_version: str = '8.3') -> Path:
    """Return directory for PHP-FPM pool configurations."""
    env_dir = os.environ.get('W3PANEL_PHP_POOL_DIR')
    if env_dir:
        p = Path(env_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p
    target = Path(f"/etc/php/{php_version}/fpm/pool.d")
    if target.exists() and (os.access(str(target), os.W_OK) or _has_sudo()):
        return target
    fallback = Path(f"/tmp/w3panel/php/{php_version}/pools")
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _read_privileged_file(target_path: Path) -> str:
    """Read file directly or escalate with sudo -n cat if permission denied."""
    try:
        return target_path.read_text(encoding='utf-8', errors='ignore')
    except FileNotFoundError:
        return ''
    except (PermissionError, OSError):
        if os.geteuid() == 0 or not _has_sudo():
            return ''
        try:
            proc = subprocess.run(['sudo', '-n', 'cat', str(target_path)], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0:
                return proc.stdout
        except Exception as e:
            logger.debug(f"Failed to read privileged file {target_path}: {e}")
    return ''


def _path_exists_privileged(target_path: Path) -> bool:
    """Check whether path exists directly or via sudo -n test -e when directory is restricted."""
    try:
        if target_path.exists():
            return True
    except OSError:
        pass
    if os.geteuid() != 0 and _has_sudo():
        try:
            return subprocess.run(['sudo', '-n', 'test', '-e', str(target_path)], capture_output=True, timeout=3).returncode == 0
        except Exception:
            pass
    return False


def _resolve_ols_service_unit() -> str:
    """Return the primary OpenLiteSpeed systemd unit ('lshttpd' on Ubuntu/Debian or 'lsws')."""
    for unit_path in (
        Path('/etc/systemd/system/lshttpd.service'),
        Path('/lib/systemd/system/lshttpd.service'),
        Path('/usr/lib/systemd/system/lshttpd.service'),
    ):
        if unit_path.exists():
            return 'lshttpd'
    try:
        chk = subprocess.run(['systemctl', 'cat', 'lshttpd'], capture_output=True, timeout=2)
        if chk.returncode == 0:
            return 'lshttpd'
    except Exception:
        pass
    return 'lsws'


def resolve_webserver_unit(engine: str = '') -> str:
    """Return systemd unit name for the target web server."""
    eng = normalize_webserver_choice(engine) if engine else get_active_webserver()
    if eng == 'apache':
        return 'apache2'
    if eng == 'openlitespeed':
        return _resolve_ols_service_unit()
    return 'nginx'


def _write_privileged_file(target_path: Path, content: str) -> bool:
    """Write file directly or escalate with sudo -n tee if permission denied."""
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(content)
        return True
    except (PermissionError, OSError):
        if not _has_sudo():
            return False
        try:
            subprocess.run(['sudo', '-n', 'mkdir', '-p', str(target_path.parent)], capture_output=True, timeout=3)
            proc = subprocess.run(
                ['sudo', '-n', 'tee', str(target_path)],
                input=content,
                text=True,
                capture_output=True,
                timeout=3
            )
            return proc.returncode == 0
        except Exception as e:
            logger.error(f"Failed to write privileged file {target_path}: {e}")
            return False


def _remove_privileged_file(target_path: Path) -> bool:
    """Remove file directly or escalate with sudo -n rm if permission denied."""
    try:
        if not target_path.exists():
            return True
        target_path.unlink()
        return True
    except (PermissionError, OSError):
        # Unreadable parent dir or unlink failure — escalate when possible
        if not _has_sudo():
            return False
        try:
            proc = subprocess.run(['sudo', '-n', 'rm', '-f', str(target_path)], capture_output=True, timeout=3)
            return proc.returncode == 0
        except Exception as e:
            logger.error(f"Failed to remove privileged file {target_path}: {e}")
            return False


_RESERVED_HOSTING_USERNAMES = frozenset({
    'root', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail',
    'news', 'uucp', 'proxy', 'www-data', 'backup', 'list', 'irc', 'gnats',
    'nobody', 'systemd-network', 'systemd-resolve', 'syslog', 'messagebus',
    'sshd', 'postfix', 'dovecot', 'dovenull', 'vmail', 'opendkim', 'rspamd',
    '_rspamd', 'redis', 'mysql', 'mariadb', 'postgres', 'ftp', 'pure-ftpd',
    'w3panel', 'admin',
})


def check_hosting_username_conflict(username: str) -> str | None:
    """Return an error message if username conflicts with an existing panel user, OS user/group, or home dir."""
    import grp
    import pwd
    from packages.core.models import User

    clean = (username or '').strip()
    if not clean:
        return 'Username is required.'

    if User.objects.filter(username__iexact=clean).exists():
        return f'Username "{clean}" already exists.'

    lowered = clean.lower()
    if lowered in _RESERVED_HOSTING_USERNAMES:
        return f'Username "{clean}" is reserved by the system and cannot be used.'

    for candidate in (clean, lowered) if lowered != clean else (clean,):
        try:
            pwd.getpwnam(candidate)
            return f'System user "{candidate}" already exists on the server.'
        except KeyError:
            pass
        try:
            grp.getgrnam(candidate)
            return f'System group "{candidate}" already exists on the server.'
        except KeyError:
            pass

    home_path = _get_users_base_dir() / clean
    if home_path.exists() or home_path.is_symlink():
        return f'Home directory "{home_path}" already exists on the server.'

    return None


def _ensure_system_user(username: str, home_dir: Path) -> str:
    """
    Ensure a Linux user exists for the tenant.
    Returns username if exists/created, or fallback user ('w3panel', 'www-data', or current process user).
    """
    import pwd
    try:
        pwd.getpwnam(username)
        return username
    except KeyError:
        pass

    if _has_sudo() and not os.environ.get('W3PANEL_USERS_DIR'):
        try:
            home_existed = home_dir.exists()
            cmd = ['sudo', '-n', 'useradd', '-m', '-s', '/bin/false', '-d', str(home_dir), username]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if res.returncode == 0:
                logger.info(f"Created system user {username}")
                if home_existed:
                    try:
                        pw = pwd.getpwnam(username)
                        if home_dir.stat().st_uid != pw.pw_uid:
                            ch = subprocess.run(
                                ['sudo', '-n', 'chown', '-RP', f'{username}:{username}', str(home_dir)],
                                capture_output=True, text=True, timeout=10,
                            )
                            if ch.returncode != 0:
                                logger.warning(f"Failed to chown existing home dir {home_dir} for {username}: {ch.stderr.strip()}")
                    except Exception as e:
                        logger.warning(f"Could not verify ownership of existing home dir {home_dir} for {username}: {e}")
                return username
            logger.warning(f"Failed to create system user {username} (rc={res.returncode}): {res.stderr.strip()}")
        except Exception as e:
            logger.warning(f"Could not create system user {username}: {e}")

    for fallback in ['w3panel', 'www-data']:
        try:
            pwd.getpwnam(fallback)
            return fallback
        except KeyError:
            pass

    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return 'nobody'


def _get_user_group(user: str) -> str:
    """Get group for user or fallback."""
    import grp
    try:
        grp.getgrnam(user)
        return user
    except KeyError:
        pass
    for fallback in ['w3panel', 'www-data']:
        try:
            grp.getgrnam(fallback)
            return fallback
        except KeyError:
            pass
    return user


def sync_system_user_shell(username: str, shell_enabled: bool) -> bool:
    """Update POSIX shell for tenant user (/bin/bash if enabled, /bin/false if disabled).
    Creates the missing tenant POSIX account first when running with sudo outside test overrides.
    """
    clean = (username or '').strip()
    if not clean or not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', clean):
        return False
    if clean.lower() in _RESERVED_HOSTING_USERNAMES:
        return False
    shell = '/bin/bash' if shell_enabled else '/bin/false'
    if _has_sudo():
        try:
            ensured = _ensure_system_user(clean, _get_users_base_dir() / clean)
            if ensured != clean:
                return False
            res = subprocess.run(['sudo', '-n', 'usermod', '-s', shell, clean], capture_output=True, text=True, timeout=3)
            if res.returncode != 0:
                logger.warning(f"Failed to update shell for {clean} (rc={res.returncode}): {res.stderr.strip()}")
            return res.returncode == 0
        except Exception as e:
            logger.warning(f"Could not update shell for {clean}: {e}")
    return False


def sync_system_user_password(username: str, password: str) -> bool:
    """Sync POSIX system password for user (for SSH/SFTP/Terminal access)."""
    if _has_sudo() and password:
        try:
            proc = subprocess.run(
                ['sudo', '-n', 'chpasswd'],
                input=f"{username}:{password}\n",
                text=True,
                capture_output=True,
                timeout=5
            )
            return proc.returncode == 0
        except Exception as e:
            logger.debug(f"Could not sync system password for {username}: {e}")
    return False


def sync_system_user_status(username: str, is_active: bool) -> bool:
    """Lock or unlock system account (usermod -L / -U)."""
    flag = '-U' if is_active else '-L'
    if _has_sudo():
        try:
            res = subprocess.run(['sudo', '-n', 'usermod', flag, username], capture_output=True, timeout=3)
            return res.returncode == 0
        except Exception as e:
            logger.debug(f"Could not toggle system user lock for {username}: {e}")
    return False


def delete_system_user(username: str, remove_home: bool = True) -> bool:
    """Delete a tenant's Linux POSIX account (stopping its processes) and optionally its home directory."""
    import pwd

    clean = (username or '').strip()
    if not clean or not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', clean):
        return False
    if clean.lower() in _RESERVED_HOSTING_USERNAMES:
        return False
    if not (_has_sudo() and not os.environ.get('W3PANEL_USERS_DIR')):
        return False

    users_base = _get_users_base_dir()
    home_dir = users_base / clean
    ok = True

    try:
        pwd.getpwnam(clean)
        user_exists = True
    except KeyError:
        user_exists = False

    if user_exists:
        try:
            pk = subprocess.run(['sudo', '-n', 'pkill', '-u', clean], capture_output=True, text=True, timeout=5)
            if pk.returncode not in (0, 1):
                logger.warning(f"pkill -u {clean} exited {pk.returncode}: {pk.stderr.strip()}")
        except Exception as e:
            logger.warning(f"Could not stop processes for {clean}: {e}")

        cmd = ['sudo', '-n', 'userdel', '-r', clean] if remove_home else ['sudo', '-n', 'userdel', clean]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if res.returncode != 0:
                ok = False
                logger.warning(f"Failed to delete system user {clean} (rc={res.returncode}): {res.stderr.strip()}")
        except Exception as e:
            ok = False
            logger.warning(f"Could not delete system user {clean}: {e}")

    if remove_home:
        try:
            if home_dir.is_symlink():
                res = subprocess.run(['sudo', '-n', 'unlink', str(home_dir)], capture_output=True, text=True, timeout=5)
                if res.returncode != 0:
                    ok = False
                    logger.warning(f"Failed to unlink home symlink {home_dir}: {res.stderr.strip()}")
            elif home_dir.exists():
                base_real = users_base.resolve()
                home_real = home_dir.resolve()
                if home_real != base_real and home_real.is_relative_to(base_real):
                    res = subprocess.run(['sudo', '-n', 'rm', '-rf', str(home_real)], capture_output=True, text=True, timeout=30)
                    if res.returncode != 0:
                        ok = False
                        logger.warning(f"Failed to remove home dir {home_real} for {clean}: {res.stderr.strip()}")
        except Exception as e:
            ok = False
            logger.warning(f"Could not remove home dir {home_dir} for {clean}: {e}")

    return ok



def _php_ver_nodot(php_version: str = '8.3') -> str:
    raw = str(php_version or '8.3').strip().replace('.', '')
    return raw if raw.isdigit() else '83'


def _get_lsws_base_dir() -> Path:
    return Path(os.environ.get('W3PANEL_LSWS_DIR', '/usr/local/lsws'))


def get_lsphp_slug(php_version: str = '8.3') -> str:
    """Return OpenLiteSpeed LSPHP package/directory name, e.g. 'lsphp83'."""
    return f"lsphp{_php_ver_nodot(php_version)}"


def get_lsphp_bin(php_version: str = '8.3') -> str:
    """Return expected LSPHP binary path for OpenLiteSpeed."""
    return str(_get_lsws_base_dir() / get_lsphp_slug(php_version) / 'bin' / 'lsphp')


def detect_installed_lsphp_bin(preferred: tuple = ('8.3', '8.4', '8.5', '8.6', '8.2', '8.1', '8.0', '7.4')) -> str | None:
    """Return path to first installed lsphp binary, if any."""
    for ver in preferred:
        candidate = Path(get_lsphp_bin(ver))
        if candidate.exists():
            return str(candidate)
    return shutil.which('lsphp')


def restart_lsphp_processes(php_version: str = '') -> bool:
    """Terminate detached LSPHP workers so OpenLiteSpeed respawns them cleanly."""
    if os.geteuid() != 0 and not _has_sudo():
        return False
    prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
    target = get_lsphp_slug(php_version) if php_version else 'lsphp'
    try:
        subprocess.run(prefix + ['pkill', '-f', target], capture_output=True, timeout=3)
        return True
    except Exception:
        return False


def get_user_php_socket(username: str, php_version: str = '8.3') -> str:
    """Return UNIX socket path for user's PHP-FPM pool."""
    if not username or username == 'w3panel':
        return f"unix:/run/php/php{php_version}-fpm.sock"
    return f"unix:/run/php/php{php_version}-fpm-{username}.sock"


def get_doc_root(username: str, domain: str, framework: str = 'none') -> Path:
    """
    Determine document root directory for a website:
    /home/<username>/<domain>/public_html
    If multidomain for same user:
    /home/<username>/<domain2>/public_html
    """
    base = _get_users_base_dir() / username / domain / 'public_html'
    if framework == 'laravel':
        return base / 'public'
    return base


def create_user_php_pool(
    username: str,
    php_version: str = '8.3',
    max_children: int = 20,
    start_servers: int = 4,
    min_spare_servers: int = 2,
    max_spare_servers: int = 8,
    memory_limit: str = '256M',
    upload_max_filesize: str = '64M'
) -> dict:
    """
    Generate and provision dedicated per-tenant PHP-FPM pool configuration.
    Enforces open_basedir jailing, dedicated session/tmp paths, and user isolation.
    """
    if not username:
        return {'success': False, 'error': 'Username is required'}

    user_base = _get_users_base_dir() / username
    user_tmp = user_base / 'tmp'
    user_sessions = user_base / 'sessions'

    # 1. Create isolation directories
    try:
        user_base.mkdir(parents=True, exist_ok=True)
        user_tmp.mkdir(parents=True, exist_ok=True)
        user_sessions.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        logger.warning(f"Could not create user pool directories: {e}")

    # 2. Determine pool execution user and group
    pool_user = _ensure_system_user(username, user_base)
    pool_group = _get_user_group(pool_user)

    # Listen ownership: www-data if available
    listen_owner = 'www-data'
    try:
        import grp
        grp.getgrnam('www-data')
    except KeyError:
        listen_owner = pool_user

    sock_path = f"/run/php/php{php_version}-fpm-{username}.sock"

    # Fix ownership and permissions of tenant directories
    if _has_sudo():
        try:
            subprocess.run(['sudo', '-n', 'mkdir', '-p', str(user_base), str(user_tmp), str(user_sessions)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chown', f"{pool_user}:{pool_group}", str(user_base)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chmod', '755', str(user_base)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chown', '-R', f"{pool_user}:{pool_group}", str(user_sessions), str(user_tmp)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chmod', '700', str(user_sessions)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chmod', '700', str(user_tmp)], capture_output=True, timeout=3)
            if listen_owner == 'www-data':
                subprocess.run(['sudo', '-n', 'usermod', '-aG', pool_group, 'www-data'], capture_output=True, timeout=3)
        except Exception:
            pass

    # 3. Generate pool config
    pool_config = f"""; ==============================================================================
; W3Panel Dedicated PHP-FPM Pool: {username}
; ==============================================================================
[{username}]
user = {pool_user}
group = {pool_group}

listen = {sock_path}
listen.owner = {listen_owner}
listen.group = {listen_owner}
listen.mode = 0660
listen.backlog = 65535

pm = dynamic
pm.max_children = {max_children}
pm.start_servers = {start_servers}
pm.min_spare_servers = {min_spare_servers}
pm.max_spare_servers = {max_spare_servers}
pm.max_requests = 1000

; Per-tenant isolation & security
php_admin_value[open_basedir] = {user_base}:/tmp
php_admin_value[upload_tmp_dir] = {user_tmp}
php_admin_value[session.save_path] = {user_sessions}
php_admin_value[memory_limit] = {memory_limit}
php_admin_value[max_execution_time] = 120
php_admin_value[upload_max_filesize] = {upload_max_filesize}
php_admin_value[post_max_size] = {upload_max_filesize}
"""

    # 4. Write pool file
    pool_dir = _get_php_pool_dir(php_version)
    pool_file = pool_dir / f"{username}.conf"
    if not _write_privileged_file(pool_file, pool_config):
        return {'success': False, 'error': f"Failed to write pool file {pool_file}"}

    # Also mirror into system /etc/php/{ver}/fpm/pool.d if it exists and differs
    if _has_sudo():
        etc_dir = Path(f"/etc/php/{php_version}/fpm/pool.d")
        if etc_dir.exists() and pool_dir.resolve() != etc_dir.resolve():
            _write_privileged_file(etc_dir / f"{username}.conf", pool_config)

    # 5. Reload PHP-FPM
    reloaded = reload_php_fpm(php_version)
    return {
        'success': True,
        'pool_path': str(pool_file),
        'socket': sock_path,
        'reloaded': reloaded
    }


def remove_user_php_pool(username: str, php_version: str = '8.3') -> dict:
    """Remove user's PHP-FPM pool and reload service."""
    pool_dir = _get_php_pool_dir(php_version)
    pool_file = pool_dir / f"{username}.conf"
    _remove_privileged_file(pool_file)

    if _has_sudo():
        etc_file = Path(f"/etc/php/{php_version}/fpm/pool.d/{username}.conf")
        if etc_file.exists():
            _remove_privileged_file(etc_file)

    reloaded = reload_php_fpm(php_version)
    return {'success': True, 'reloaded': reloaded}


def reload_php_fpm(php_version: str = '8.3') -> bool:
    """Reload PHP runtime workers (LSPHP/LSWS when OpenLiteSpeed is active, else PHP-FPM)."""
    ok = False
    if get_active_webserver() == 'openlitespeed':
        ok = restart_lsphp_processes(php_version)
        if reload_webserver('openlitespeed'):
            ok = True
    service_name = f"php{php_version}-fpm"
    try:
        res = subprocess.run(['systemctl', 'is-active', service_name], capture_output=True, text=True, timeout=3)
        if res.stdout.strip() == 'active' and (_has_sudo() or os.geteuid() == 0):
            prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
            reload_res = subprocess.run(prefix + ['systemctl', 'reload', service_name], capture_output=True, timeout=5)
            if reload_res.returncode == 0:
                logger.info(f"Reloaded {service_name}")
                return True
            subprocess.run(prefix + ['systemctl', 'restart', service_name], timeout=5)
            return True
    except Exception as e:
        logger.debug(f"PHP-FPM reload bypassed: {e}")
    return ok


def apply_system_tuning(php_version: str = '8.3') -> dict:
    """
    Apply DiamondWish-grade kernel and OS tuning:
    1. /etc/sysctl.d/99-w3panel.conf (somaxconn, file-max, tcp tuning)
    2. /etc/security/limits.d/99-w3panel.conf (1M nofile)
    3. Production OPcache tuning with JIT tracing
    4. Nginx Real-IP restoration configuration
    """
    results = {'applied': [], 'errors': []}

    # Ensure log directory permissions for Nginx logging
    if _has_sudo():
        log_dir = Path('/var/log/w3panel')
        if log_dir.exists():
            try:
                subprocess.run(['sudo', '-n', 'chgrp', 'www-data', str(log_dir)], capture_output=True, timeout=3)
                subprocess.run(['sudo', '-n', 'chmod', '775', str(log_dir)], capture_output=True, timeout=3)
            except Exception:
                pass

    # 1. Sysctl Kernel Tuning
    sysctl_content = """# W3Panel Production High-Performance Kernel Tuning
fs.file-max = 2097152
fs.nr_open = 2097152
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65535
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
"""
    sysctl_path = Path('/etc/sysctl.d/99-w3panel.conf')
    if _write_privileged_file(sysctl_path, sysctl_content):
        results['applied'].append('sysctl')
        if _has_sudo():
            try:
                subprocess.run(['sudo', '-n', 'sysctl', '-p', str(sysctl_path)], capture_output=True, timeout=5)
            except Exception:
                pass
    else:
        results['errors'].append('sysctl')

    # 2. Security Limits
    limits_content = """# W3Panel Production File Descriptor Limits
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
w3panel soft nofile 1048576
w3panel hard nofile 1048576
www-data soft nofile 1048576
www-data hard nofile 1048576
"""
    limits_path = Path('/etc/security/limits.d/99-w3panel.conf')
    if _write_privileged_file(limits_path, limits_content):
        results['applied'].append('limits')
    else:
        results['errors'].append('limits')

    # 3. Production OPcache with JIT tracing
    opcache_content = """; W3Panel Production OPcache Configuration
[opcache]
opcache.enable=1
opcache.enable_cli=0
opcache.memory_consumption=256
opcache.interned_strings_buffer=32
opcache.max_accelerated_files=50000
opcache.validate_timestamps=1
opcache.revalidate_freq=2
opcache.fast_shutdown=1
opcache.save_comments=1
opcache.jit=tracing
opcache.jit_buffer_size=64M
"""
    opcache_dir = Path(f"/etc/php/{php_version}/fpm/conf.d")
    if opcache_dir.exists():
        opcache_file = opcache_dir / '10-w3panel-opcache.ini'
        if _write_privileged_file(opcache_file, opcache_content):
            results['applied'].append('opcache')
            reload_php_fpm(php_version)

    # 4. Remove any global real-ip configuration (Real-IP is scoped per site)
    global_real_ip = Path('/etc/nginx/conf.d/w3panel-real-ip.conf')
    if global_real_ip.exists():
        _remove_privileged_file(global_real_ip)
        reload_webserver()

    results['success'] = len(results['applied']) > 0
    return results


def get_system_tuning_status(php_version: str = '8.3') -> dict:
    """Check current status of OS kernel tuning, limits, OPcache, and user pools."""
    sysctl_ok = Path('/etc/sysctl.d/99-w3panel.conf').exists()
    limits_ok = Path('/etc/security/limits.d/99-w3panel.conf').exists()
    opcache_ok = Path(f"/etc/php/{php_version}/fpm/conf.d/10-w3panel-opcache.ini").exists()

    pool_dir = Path(f"/etc/php/{php_version}/fpm/pool.d")
    pool_count = 0
    if pool_dir.exists():
        pool_count = len(list(pool_dir.glob('*.conf')))

    return {
        'sysctl': sysctl_ok,
        'limits': limits_ok,
        'opcache': opcache_ok,
        'pool_count': pool_count,
        'fully_tuned': all([sysctl_ok, limits_ok, opcache_ok]),
    }


def create_vhost(website, ssl_cert: str = '', ssl_key: str = '', aliases: list = None, extra_nginx_rules: str = '', webserver: str = '') -> dict:
    """
    Create or update VirtualHost configuration and document root for a domain.
    Provisions dedicated per-tenant PHP-FPM pool for isolated execution and renders
    native configuration for the active web server (Nginx, Apache, or OpenLiteSpeed).
    """
    domain = website.domain
    username = website.owner.username if website.owner else 'w3panel'
    framework = website.framework
    php_version = website.php_version or '8.3'
    doc_root = Path(website.doc_root) if website.doc_root else get_doc_root(username, domain, framework)
    active_engine = normalize_webserver_choice(webserver) if webserver else get_active_webserver()

    # 1. Create document root directory
    try:
        user_base = _get_users_base_dir() / username
        domain_dir = user_base / domain
        own_target = domain_dir if (doc_root == domain_dir or domain_dir in doc_root.parents) else doc_root
        if _has_sudo():
            subprocess.run(['sudo', '-n', 'mkdir', '-p', str(doc_root)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chmod', '755', str(user_base)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chown', '-R', f"{username}:{username}", str(own_target)], capture_output=True, timeout=3)
            subprocess.run(['sudo', '-n', 'chmod', '-R', '755', str(own_target)], capture_output=True, timeout=3)
        else:
            doc_root.mkdir(parents=True, exist_ok=True)

        # Create default index.php if directory is empty
        index_file = doc_root / 'index.php'
        if not index_file.exists() and not (doc_root / 'index.html').exists():
            index_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Welcome to {domain}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@latest/tabler-icons.min.css">
</head>
<body class="min-h-screen bg-slate-50 flex items-center justify-center p-6 text-slate-800">
    <div class="max-w-lg w-full bg-white rounded-2xl shadow-sm border border-slate-200 p-8 text-center">
        <div class="size-16 rounded-2xl bg-blue-600 text-white flex items-center justify-center text-3xl mx-auto mb-4 shadow-md shadow-blue-500/20">
            <i class="ti ti-world"></i>
        </div>
        <h1 class="text-2xl font-bold text-slate-900">{domain}</h1>
        <p class="text-sm text-slate-500 mt-2">Your new website is successfully created and live on W3Panel v2!</p>
        
        <div class="mt-6 p-4 rounded-xl bg-slate-50 border border-slate-200 text-left text-xs font-mono text-slate-600 space-y-1.5">
            <div><span class="text-slate-400 font-sans font-semibold">Document Root:</span> {doc_root}</div>
            <div><span class="text-slate-400 font-sans font-semibold">PHP Version:</span> <?php echo phpversion(); ?></div>
            <div><span class="text-slate-400 font-sans font-semibold">Tenant Pool:</span> {username}</div>
            <div><span class="text-slate-400 font-sans font-semibold">Framework:</span> {framework.capitalize()}</div>
        </div>

        <div class="mt-6 pt-4 border-t border-slate-100 flex items-center justify-center gap-4 text-xs text-slate-400">
            <span>Powered by W3Panel v2</span>
        </div>
    </div>
</body>
</html>
"""
            if not _write_privileged_file(index_file, index_content):
                try:
                    index_file.write_text(index_content)
                except Exception:
                    pass
            if _has_sudo():
                subprocess.run(['sudo', '-n', 'chown', f"{username}:{username}", str(index_file)], capture_output=True, timeout=3)
    except Exception as e:
        logger.warning(f"Could not create doc_root or default index: {e}")

    # 2. Provision dedicated per-user PHP-FPM pool when running Nginx or Apache
    pool_res = {}
    if framework != 'nodejs' and username and active_engine in ('nginx', 'apache'):
        try:
            pool_res = create_user_php_pool(username=username, php_version=php_version)
        except Exception as e:
            logger.warning(f"Failed to provision PHP pool for {username}: {e}")

    proxy_real_ip = getattr(website, 'proxy_real_ip', False)
    port = getattr(website, 'port', 3000) or 3000
    ssl_dir = Path(os.environ.get('W3PANEL_SSL_DIR', '/etc/w3panel/ssl'))
    if getattr(website, 'ssl_enabled', False) and not (ssl_cert and ssl_key):
        le_cert = Path(f"/etc/letsencrypt/live/{domain}/fullchain.pem")
        le_key = Path(f"/etc/letsencrypt/live/{domain}/privkey.pem")
        self_cert = ssl_dir / f"{domain}.crt"
        self_key = ssl_dir / f"{domain}.key"
        if le_cert.exists() and le_key.exists():
            ssl_cert, ssl_key = str(le_cert), str(le_key)
        elif self_cert.exists() and self_key.exists():
            ssl_cert, ssl_key = str(self_cert), str(self_key)

    vhost_dir = _get_vhost_dir()

    if active_engine == 'apache':
        vhost_config = _generate_apache_config(
            domain=domain,
            doc_root=str(doc_root),
            php_version=php_version,
            framework=framework,
            username=username,
            port=port,
            ssl_enabled=website.ssl_enabled,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            proxy_real_ip=proxy_real_ip,
            aliases=aliases,
            extra_rules=extra_nginx_rules,
        )
        vhost_path = vhost_dir / f"{domain}.apache.conf"
        if not _write_privileged_file(vhost_path, vhost_config):
            logger.error(f"Failed to write Apache vhost config for {domain}")
            return {'success': False, 'error': f"Failed to write vhost config for {domain}"}

        apache_sites = _get_apache_sites_dir()
        apache_enabled = _get_apache_enabled_dir()
        if apache_sites.exists() or os.environ.get('W3PANEL_APACHE_SITES_DIR'):
            target_avail = apache_sites / f"{domain}.conf"
            target_enabled = apache_enabled / f"{domain}.conf"
            _write_privileged_file(target_avail, vhost_config)
            try:
                apache_enabled.mkdir(parents=True, exist_ok=True)
                if not target_enabled.exists() and not target_enabled.is_symlink():
                    os.symlink(str(target_avail), str(target_enabled))
            except (PermissionError, OSError):
                if _has_sudo():
                    subprocess.run(['sudo', '-n', 'ln', '-sf', str(target_avail), str(target_enabled)], capture_output=True)

    elif active_engine == 'openlitespeed':
        vhost_config = _generate_openlitespeed_vhost_config(
            domain=domain,
            doc_root=str(doc_root),
            php_version=php_version,
            framework=framework,
            username=username,
            port=port,
            ssl_enabled=website.ssl_enabled,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            aliases=aliases,
            extra_rules=extra_nginx_rules,
        )
        vhost_path = vhost_dir / f"{domain}.ols.conf"
        if not _write_privileged_file(vhost_path, vhost_config):
            logger.error(f"Failed to write OpenLiteSpeed vhost config for {domain}")
            return {'success': False, 'error': f"Failed to write vhost config for {domain}"}

        ols_vhosts = _get_ols_vhosts_dir()
        ols_conf = _get_ols_conf_dir()
        if ols_conf.exists() or os.environ.get('W3PANEL_OLS_CONF_DIR'):
            ols_vhost_file = ols_vhosts / _ols_vhost_name(domain) / 'vhconf.conf'
            _write_privileged_file(ols_vhost_file, vhost_config)
            _sync_openlitespeed_httpd_config(
                domain=domain,
                doc_root=str(doc_root),
                aliases=aliases,
                ssl_cert=ssl_cert,
                ssl_key=ssl_key,
            )
        if framework != 'nodejs':
            if not _ensure_ols_stderr_log(domain, username):
                logger.debug(f"Could not pre-create LSAPI stderr log for {domain}")
            try:
                sync_htaccess_php_user_ini(website)
            except Exception as e:
                logger.debug(f"Could not sync .user.ini for {domain}: {e}")

    else:
        vhost_config = _generate_nginx_config(
            domain=domain,
            doc_root=str(doc_root),
            php_version=php_version,
            framework=framework,
            username=username,
            port=port,
            ssl_enabled=website.ssl_enabled,
            ssl_cert=ssl_cert,
            ssl_key=ssl_key,
            proxy_real_ip=proxy_real_ip,
            aliases=aliases,
            extra_nginx_rules=extra_nginx_rules,
        )
        vhost_path = vhost_dir / f"{domain}.conf"
        if not _write_privileged_file(vhost_path, vhost_config):
            logger.error(f"Failed to write vhost config for {domain}")
            return {'success': False, 'error': f"Failed to write vhost config for {domain}"}

        nginx_sites = _get_nginx_sites_dir()
        nginx_enabled = _get_nginx_enabled_dir()
        if nginx_sites.exists() or os.environ.get('W3PANEL_NGINX_SITES_DIR'):
            try:
                target_avail = nginx_sites / f"{domain}.conf"
                target_enabled = nginx_enabled / f"{domain}.conf"
                _write_privileged_file(target_avail, vhost_config)
                nginx_enabled.mkdir(parents=True, exist_ok=True)
                if not target_enabled.exists() and not target_enabled.is_symlink():
                    try:
                        os.symlink(str(target_avail), str(target_enabled))
                    except (PermissionError, OSError):
                        if _has_sudo():
                            subprocess.run(['sudo', '-n', 'ln', '-sf', str(target_avail), str(target_enabled)], capture_output=True)
            except Exception as e:
                logger.warning(f"Could not link to Nginx sites dir: {e}")

    reload_res = reload_webserver(active_engine)
    return {
        'success': True,
        'webserver': active_engine,
        'vhost_path': str(vhost_path),
        'reload': reload_res,
        'pool': pool_res
    }


def remove_vhost(domain: str) -> dict:
    """Remove VirtualHost configuration across configured web servers and reload active server."""
    vhost_dir = _get_vhost_dir()
    for p in (
        vhost_dir / f"{domain}.conf",
        vhost_dir / f"{domain}.apache.conf",
        vhost_dir / f"{domain}.ols.conf",
        _get_nginx_enabled_dir() / f"{domain}.conf",
        _get_nginx_sites_dir() / f"{domain}.conf",
        _get_apache_enabled_dir() / f"{domain}.conf",
        _get_apache_sites_dir() / f"{domain}.conf",
        _get_ols_vhosts_dir() / _ols_vhost_name(domain) / 'vhconf.conf',
    ):
        _remove_privileged_file(p)

    _sync_openlitespeed_httpd_config(remove_domain=domain)
    reload_webserver()
    return {'success': True}


def _test_webserver_config(engine: str) -> tuple[bool, str]:
    """Validate active webserver syntax when binary and privileges exist."""
    eng = normalize_webserver_choice(engine)
    prefix = [] if os.geteuid() == 0 else (['sudo', '-n'] if _has_sudo() else None)
    if prefix is None:
        return True, ''
    try:
        if eng == 'nginx' and shutil.which('nginx'):
            res = subprocess.run(prefix + ['nginx', '-t'], capture_output=True, text=True, timeout=5)
            return res.returncode == 0, res.stderr or res.stdout
        if eng == 'apache' and (shutil.which('apache2ctl') or shutil.which('apache2')):
            cmd_bin = shutil.which('apache2ctl') or 'apache2ctl'
            res = subprocess.run(prefix + [cmd_bin, '-t'], capture_output=True, text=True, timeout=5)
            return res.returncode == 0, res.stderr or res.stdout
        if eng == 'openlitespeed':
            ols_bin = _ols_bin_path()
            if ols_bin:
                res = subprocess.run(prefix + [ols_bin, '-t'], capture_output=True, text=True, timeout=5)
                out = (res.stderr or '') + (res.stdout or '')
                if res.returncode == 0:
                    return True, out
                # OLS -t exits 1 when the test-conf log is non-empty even for
                # benign WARN-only entries (lshttpdmain.cpp: exit 1 = log content,
                # exit 2 = "[ERROR]" present). Treat WARN-only as pass; rc 1 with
                # empty stdout means init() itself failed, so keep that as fail.
                if res.returncode == 1 and (res.stdout or '').strip() and '[ERROR]' not in out:
                    logger.debug(f"OpenLiteSpeed config test warnings: {out.strip()}")
                    return True, out
                return False, out
    except Exception as e:
        logger.debug(f"Webserver syntax test skipped for {eng}: {e}")
    return True, ''


def reload_webserver(engine: str = None) -> bool:
    """Test and reload the active web server (Nginx, Apache, or OpenLiteSpeed)."""
    eng = normalize_webserver_choice(engine) if engine else get_active_webserver()
    if os.geteuid() != 0 and not _has_sudo():
        return False
    prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
    try:
        if eng == 'apache':
            res = subprocess.run(['systemctl', 'is-active', 'apache2'], capture_output=True, text=True, timeout=3)
            if res.stdout.strip() == 'active':
                ok, err = _test_webserver_config('apache')
                if not ok:
                    logger.error(f"Apache config test failed: {err}")
                    return False
                rel = subprocess.run(prefix + ['systemctl', 'reload', 'apache2'], capture_output=True, timeout=5)
                return rel.returncode == 0
            return False

        if eng == 'openlitespeed':
            unit = _resolve_ols_service_unit()
            res = subprocess.run(['systemctl', 'is-active', unit], capture_output=True, text=True, timeout=3)
            if res.stdout.strip() != 'active' and unit != 'lsws':
                res = subprocess.run(['systemctl', 'is-active', 'lsws'], capture_output=True, text=True, timeout=3)
            ctrl = _ols_ctrl_path()
            if res.stdout.strip() == 'active' or ctrl:
                ok, err = _test_webserver_config('openlitespeed')
                if not ok:
                    logger.error(f"OpenLiteSpeed config test failed: {err}")
                    return False
                if ctrl:
                    # lswsctrl reload = graceful (zero-downtime) restart (SIGUSR1)
                    rel = subprocess.run(prefix + [ctrl, 'reload'], capture_output=True, timeout=10)
                    return rel.returncode == 0
                rel = subprocess.run(prefix + ['systemctl', 'reload', unit], capture_output=True, timeout=10)
                return rel.returncode == 0
            return False

        res = subprocess.run(['systemctl', 'is-active', 'nginx'], capture_output=True, text=True, timeout=3)
        if res.stdout.strip() == 'active':
            ok, err = _test_webserver_config('nginx')
            if not ok:
                logger.error(f"Nginx config test failed: {err}")
                return False
            rel = subprocess.run(prefix + ['systemctl', 'reload', 'nginx'], capture_output=True, timeout=5)
            return rel.returncode == 0
    except Exception as e:
        logger.debug(f"Webserver reload bypassed for {eng}: {e}")
    return False


def get_vhost_path(domain: str, webserver: str = '') -> Path:
    """Return primary vhost path on disk for the active web server."""
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()
    if eng == 'apache':
        avail = _get_apache_sites_dir() / f"{domain}.conf"
        if avail.exists():
            return avail
        return _get_vhost_dir() / f"{domain}.apache.conf"
    if eng == 'openlitespeed':
        vh = _get_ols_vhosts_dir() / _ols_vhost_name(domain) / 'vhconf.conf'
        if _path_exists_privileged(vh):
            return vh
        return _get_vhost_dir() / f"{domain}.ols.conf"
    avail = _get_nginx_sites_dir() / f"{domain}.conf"
    if _path_exists_privileged(avail):
        return avail
    return _get_vhost_dir() / f"{domain}.conf"


def get_vhost_content(website, webserver: str = '') -> str:
    """Read the current VirtualHost configuration or generate default for the active web server."""
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()
    vhost_file = get_vhost_path(website.domain, webserver=eng)
    if _path_exists_privileged(vhost_file):
        existing = _read_privileged_file(vhost_file)
        if existing:
            return existing

    domain = website.domain
    username = website.owner.username if website.owner else 'w3panel'
    framework = website.framework
    php_version = website.php_version or '8.3'
    doc_root = Path(website.doc_root) if website.doc_root else get_doc_root(username, domain, framework)
    port = getattr(website, 'port', 3000) or 3000
    proxy_real_ip = getattr(website, 'proxy_real_ip', False)
    if eng == 'apache':
        return _generate_apache_config(
            domain=domain,
            doc_root=str(doc_root),
            php_version=php_version,
            framework=framework,
            username=username,
            port=port,
            ssl_enabled=website.ssl_enabled,
            proxy_real_ip=proxy_real_ip,
        )
    if eng == 'openlitespeed':
        return _generate_openlitespeed_vhost_config(
            domain=domain,
            doc_root=str(doc_root),
            php_version=php_version,
            framework=framework,
            username=username,
            port=port,
            ssl_enabled=website.ssl_enabled,
        )
    return _generate_nginx_config(
        domain=domain,
        doc_root=str(doc_root),
        php_version=php_version,
        framework=framework,
        username=username,
        port=port,
        ssl_enabled=website.ssl_enabled,
        proxy_real_ip=proxy_real_ip,
    )


def save_custom_vhost(website, content: str) -> dict:
    """
    Save custom VirtualHost config for the active web server, validate syntax,
    and reload safely. Rolls back to previous config if validation fails.
    """
    domain = website.domain
    eng = get_active_webserver()
    prev_content = get_vhost_content(website, webserver=eng)
    vhost_dir = _get_vhost_dir()

    if eng == 'apache':
        vhost_path = vhost_dir / f"{domain}.apache.conf"
        avail_file = _get_apache_sites_dir() / f"{domain}.conf" if (_get_apache_sites_dir().exists() or os.environ.get('W3PANEL_APACHE_SITES_DIR')) else None
        enabled_link = _get_apache_enabled_dir() / f"{domain}.conf" if (_get_apache_enabled_dir().exists() or os.environ.get('W3PANEL_APACHE_ENABLED_DIR')) else None
    elif eng == 'openlitespeed':
        vhost_path = vhost_dir / f"{domain}.ols.conf"
        avail_file = _get_ols_vhosts_dir() / _ols_vhost_name(domain) / 'vhconf.conf' if (_get_ols_conf_dir().exists() or os.environ.get('W3PANEL_OLS_CONF_DIR')) else None
        enabled_link = None
    else:
        vhost_path = vhost_dir / f"{domain}.conf"
        avail_file = _get_nginx_sites_dir() / f"{domain}.conf" if (_get_nginx_sites_dir().exists() or os.environ.get('W3PANEL_NGINX_SITES_DIR')) else None
        enabled_link = _get_nginx_enabled_dir() / f"{domain}.conf" if (_get_nginx_enabled_dir().exists() or os.environ.get('W3PANEL_NGINX_ENABLED_DIR')) else None

    if not _write_privileged_file(vhost_path, content):
        return {'success': False, 'error': f"Failed to write configuration to {vhost_path}"}

    if avail_file:
        _write_privileged_file(avail_file, content)
        if enabled_link and not enabled_link.exists() and not enabled_link.is_symlink():
            try:
                enabled_link.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(str(avail_file), str(enabled_link))
            except Exception:
                if _has_sudo():
                    subprocess.run(['sudo', '-n', 'ln', '-sf', str(avail_file), str(enabled_link)], capture_output=True)

    ok, err = _test_webserver_config(eng)
    if not ok:
        logger.warning(f"Syntax error in custom {eng} vhost for {domain}: {err}. Rolling back.")
        _write_privileged_file(vhost_path, prev_content)
        if avail_file:
            _write_privileged_file(avail_file, prev_content)
        return {
            'success': False,
            'error': f"{eng.capitalize()} syntax check failed:\n{err}\nChanges rolled back safely."
        }

    reloaded = reload_webserver(eng)
    return {
        'success': True,
        'message': f"VirtualHost for {domain} saved and validated successfully.",
        'reloaded': reloaded
    }


def reset_vhost_to_default(website) -> dict:
    """Regenerate default virtual host configuration for website."""
    return create_vhost(website)


def _website_log_file(domain: str, log_type: str) -> Path:
    """Per-domain log file path (never a global webserver log).

    W3PANEL_LOG_DIR overrides the base directory for isolated testing.
    """
    log_dir = Path(os.environ.get('W3PANEL_LOG_DIR', '/var/log/w3panel'))
    return log_dir / f"{domain}_{log_type}.log"


def _ensure_ols_stderr_log(domain: str, username: str = '') -> bool:
    """Pre-create the per-domain LSAPI stderr log so lsphp (LSAPI_STDERR_LOG)
    can write it: the log directory is not writable by tenant extUser accounts.

    Ownership: tenant sites run lsphp as extUser {username}; system sites run
    it as nobody (member of www-data via ensure_webserver_configured). Best
    effort — if ownership cannot be set, lsphp falls back to the server
    stderr.log and nothing breaks.
    """
    log_file = _website_log_file(domain, 'stderr')
    if not _write_privileged_file(log_file, ''):
        return False

    owner = username if username and username != 'w3panel' else 'nobody'
    group = username if username and username != 'w3panel' else 'www-data'
    try:
        import pwd
        pwd.getpwnam(owner)
        import grp
        grp.getgrnam(group)
    except KeyError:
        return True  # Log file created; owner account not present on this host.

    if os.geteuid() == 0:
        prefix = []
    elif _has_sudo():
        prefix = ['sudo', '-n']
    else:
        return True  # Cannot chown without privileges; keep the created file.
    try:
        subprocess.run(prefix + ['chown', f'{owner}:{group}', str(log_file)], capture_output=True, timeout=3)
        subprocess.run(prefix + ['chmod', '664', str(log_file)], capture_output=True, timeout=3)
        return True
    except Exception as e:
        logger.debug(f"Could not set ownership of stderr log {log_file}: {e}")
        return True


def get_domain_bandwidth_mb(domain: str) -> float:
    """Bytes served for this domain (access log %b field) in MB. Delegates to
    services.metering for the sudo awk / python fallback logic."""
    from services.metering import get_domain_bandwidth_mb as _impl
    return _impl(domain)


def get_website_logs(website, log_type: str = 'error', lines: int = 100) -> str:
    """Read recent domain access or error logs.

    Reads strictly the site's own per-domain log: falling back to the global
    webserver log would expose other tenants' URLs and client IPs.
    """
    domain = website.domain
    log_file = _website_log_file(domain, log_type)
    if not log_file.exists():
        return f"No {log_type} log entries recorded yet for {domain}."

    try:
        cmd = ['tail', '-n', str(lines), str(log_file)]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        return res.stdout if res.returncode == 0 and res.stdout.strip() else f"No recent {log_type} log entries."
    except Exception as e:
        return f"Could not read log file: {e}"


def _generate_nginx_config(
    domain: str,
    doc_root: str,
    php_version: str,
    framework: str,
    username: str = '',
    port: int = 3000,
    ssl_enabled: bool = False,
    ssl_cert: str = '',
    ssl_key: str = '',
    proxy_real_ip: bool = False,
    aliases: list = None,
    extra_nginx_rules: str = '',
) -> str:
    """Build Nginx vhost block with per-user socket, security headers, static caching, and reverse proxy support."""
    php_sock = get_user_php_socket(username, php_version)
    
    # Real-IP restoration (only injected if this specific website is behind a reverse proxy)
    real_ip_block = ""
    if proxy_real_ip:
        real_ip_block = """
    # Real-IP restoration behind reverse proxies & Cloudflare (Per-site enabled)
    set_real_ip_from 10.0.0.0/8;
    set_real_ip_from 172.16.0.0/12;
    set_real_ip_from 192.168.0.0/16;
    set_real_ip_from 127.0.0.1;
    set_real_ip_from 173.245.48.0/20;
    set_real_ip_from 103.21.244.0/22;
    set_real_ip_from 103.22.200.0/22;
    set_real_ip_from 103.31.4.0/22;
    set_real_ip_from 141.101.64.0/18;
    set_real_ip_from 108.162.192.0/18;
    set_real_ip_from 190.93.240.0/20;
    set_real_ip_from 188.114.96.0/20;
    set_real_ip_from 197.234.240.0/22;
    set_real_ip_from 198.41.128.0/17;
    set_real_ip_from 162.158.0.0/15;
    set_real_ip_from 104.16.0.0/13;
    set_real_ip_from 104.24.0.0/14;
    set_real_ip_from 172.64.0.0/13;
    set_real_ip_from 131.0.72.0/22;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;
"""

    if framework == 'nodejs':
        routes_and_backend = f"""
    # High-Performance Static Asset Caching with Node Proxy Fallback
    location ~* \\.(jpg|jpeg|gif|png|webp|svg|ico|css|js|woff|woff2|ttf|eot)$ {{
        expires 30d;
        add_header Cache-Control "public, no-transform";
        access_log off;
        try_files $uri @node_backend;
    }}

    location / {{
        try_files $uri @node_backend;
    }}

    location @node_backend {{
        proxy_pass http://127.0.0.1:{port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
    }}
"""
    else:
        if framework in ('wordpress', 'laravel'):
            route_location = """    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }"""
        else:
            route_location = """    location / {
        try_files $uri $uri/ =404;
    }"""

        routes_and_backend = f"""
    # High-Performance Static Asset Caching
    location ~* \\.(jpg|jpeg|gif|png|webp|svg|ico|css|js|woff|woff2|ttf|eot)$ {{
        expires 30d;
        add_header Cache-Control "public, no-transform";
        access_log off;
        try_files $uri =404;
    }}

{route_location}

    location ~ \\.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass {php_sock};
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTP_X_FORWARDED_PROTO $http_x_forwarded_proto if_not_empty;
        fastcgi_param HTTP_X_FORWARDED_FOR $proxy_add_x_forwarded_for;
        include fastcgi_params;
    }}
"""

    ssl_block = ""
    if ssl_enabled and ssl_cert and ssl_key:
        ssl_block = f"""
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    ssl_certificate {ssl_cert};
    ssl_certificate_key {ssl_key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
"""

    server_names = [domain, f"www.{domain}"]
    for alias in (aliases or []):
        alias = str(alias).strip().lower()
        if alias and alias not in server_names:
            server_names.append(alias)
            if not alias.startswith('www.'):
                server_names.append(f"www.{alias}")
    server_name_line = " ".join(server_names)
    extra_rules_block = f"\n{extra_nginx_rules.rstrip()}\n" if extra_nginx_rules and extra_nginx_rules.strip() else ""

    config = f"""# W3Panel VirtualHost Configuration for {domain}
# Tenant: {username or 'system'} | Mode: {framework} | Reverse Proxy Real-IP: {'Enabled' if proxy_real_ip else 'Disabled (Direct)'}
server {{
    listen 80;
    listen [::]:80;
    server_name {server_name_line};
    root {doc_root};
    index index.php index.html index.htm;
{ssl_block}
    access_log /var/log/w3panel/{domain}_access.log;
    error_log /var/log/w3panel/{domain}_error.log;

    # Defense-in-depth Security Headers
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
{real_ip_block}
    # Sensitive file protection - return 404 to avoid information disclosure
    location ~* /(\\.(git|env|user\\.ini|htaccess|htpasswd)|composer\\.(json|lock)|auth\\.json|package(-lock)?\\.json) {{
        deny all;
        return 404;
    }}
{extra_rules_block}{routes_and_backend}
}}
"""
    return config


def _collect_server_names(domain: str, aliases: list = None) -> list[str]:
    names = [domain, f"www.{domain}"]
    for alias in (aliases or []):
        alias = str(alias).strip().lower()
        if alias and alias not in names:
            names.append(alias)
            if not alias.startswith('www.'):
                names.append(f"www.{alias}")
    return names


def _generate_apache_config(
    domain: str,
    doc_root: str,
    php_version: str,
    framework: str,
    username: str = '',
    port: int = 3000,
    ssl_enabled: bool = False,
    ssl_cert: str = '',
    ssl_key: str = '',
    proxy_real_ip: bool = False,
    aliases: list = None,
    extra_rules: str = '',
) -> str:
    """Build Apache VirtualHost configuration with PHP-FPM proxy_fcgi, .htaccess support, and Node.js proxy."""
    php_sock = get_user_php_socket(username, php_version)
    sock_path = php_sock[5:] if php_sock.startswith('unix:') else php_sock
    server_names = _collect_server_names(domain, aliases)
    alias_line = " ".join(server_names[1:]) if len(server_names) > 1 else f"www.{domain}"
    extra_block = f"\n{extra_rules.rstrip()}\n" if extra_rules and extra_rules.strip() else ""

    real_ip_block = ""
    if proxy_real_ip:
        real_ip_block = """
    <IfModule mod_remoteip.c>
        RemoteIPHeader X-Forwarded-For
        RemoteIPInternalProxy 127.0.0.1
        RemoteIPTrustedProxy 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
    </IfModule>"""

    if framework == 'nodejs':
        backend_block = f"""
    ProxyPreserveHost On
    ProxyPass /.well-known/acme-challenge !
    ProxyPass / http://127.0.0.1:{port}/
    ProxyPassReverse / http://127.0.0.1:{port}/
    <IfModule mod_rewrite.c>
        RewriteEngine On
        RewriteCond %{{HTTP:Upgrade}} =websocket [NC]
        RewriteCond %{{HTTP:Connection}} upgrade [NC]
        RewriteRule ^/(.*)$ ws://127.0.0.1:{port}/$1 [P,L]
    </IfModule>"""
    else:
        backend_block = f"""
    <FilesMatch "\\.php$">
        SetHandler "proxy:unix:{sock_path}|fcgi://localhost/"
    </FilesMatch>"""

    def _vhost_body(ssl_directives: str = "") -> str:
        return f"""    ServerName {domain}
    ServerAlias {alias_line}
    DocumentRoot {doc_root}
    DirectoryIndex index.php index.html index.htm
{ssl_directives}
    CustomLog /var/log/w3panel/{domain}_access.log combined
    ErrorLog /var/log/w3panel/{domain}_error.log

    <Directory {doc_root}>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    <IfModule mod_headers.c>
        Header always set X-Frame-Options "SAMEORIGIN"
        Header always set X-Content-Type-Options "nosniff"
        Header always set X-XSS-Protection "1; mode=block"
        Header always set Referrer-Policy "strict-origin-when-cross-origin"
    </IfModule>
{real_ip_block}
    <FilesMatch "^(\\.(git|env|user\\.ini|htaccess|htpasswd)|composer\\.(json|lock)|auth\\.json|package(-lock)?\\.json)$">
        Require all denied
    </FilesMatch>
{extra_block}{backend_block}"""

    blocks = [
        f"""# W3Panel Apache VirtualHost Configuration for {domain}
# Tenant: {username or 'system'} | Mode: {framework} | Reverse Proxy Real-IP: {'Enabled' if proxy_real_ip else 'Disabled (Direct)'}
<VirtualHost *:80>
{_vhost_body()}
</VirtualHost>"""
    ]

    if ssl_enabled and ssl_cert and ssl_key:
        ssl_directives = f"""    SSLEngine on
    SSLCertificateFile {ssl_cert}
    SSLCertificateKeyFile {ssl_key}
    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"""
        blocks.append(f"""<VirtualHost *:443>
{_vhost_body(ssl_directives)}
</VirtualHost>""")

    return "\n\n".join(blocks) + "\n"


def _ols_vhost_name(domain: str) -> str:
    return re.sub(r'[^A-Za-z0-9._-]', '_', (domain or '').strip()) or 'default'


def _generate_openlitespeed_vhost_config(
    domain: str,
    doc_root: str,
    php_version: str,
    framework: str,
    username: str = '',
    port: int = 3000,
    ssl_enabled: bool = False,
    ssl_cert: str = '',
    ssl_key: str = '',
    aliases: list = None,
    extra_rules: str = '',
) -> str:
    """Build OpenLiteSpeed vhconf.conf with native LSPHP (LSAPI) or Node.js proxy + .htaccess rewrite support."""
    slug = _ols_vhost_name(domain)
    extra_block = f"\n{extra_rules.rstrip()}\n" if extra_rules and extra_rules.strip() else ""

    if framework == 'nodejs':
        handler_block = f"""extprocessor w3p_node_{slug} {{
  type                    proxy
  address                 http://127.0.0.1:{port}
  maxConns                100
  pcKeepAliveTimeout      60
  initTimeout             60
  retryTimeout            0
  respBuffer              0
}}

context / {{
  type                    proxy
  handler                 w3p_node_{slug}
  addDefaultCharset       off
}}

websocketProxy {{
  uri                     /
  address                 127.0.0.1:{port}
}}"""
    else:
        proc_name = f"w3p_lsphp_{slug}"
        lsphp_bin = get_lsphp_bin(php_version)
        # Per-domain stderr so LSAPI messages ("Reached max children process
        # limit", PHP errors) land in the site's own log instead of the shared
        # /usr/local/lsws/logs/stderr.log (forum.openlitespeed.org #3895).
        stderr_log = _website_log_file(domain, 'stderr')
        suexec_block = ""
        if username and username != 'w3panel':
            suexec_block = f"\n  extUser                 {username}\n  extGroup                {username}"
        # Per-tenant PHP isolation mirroring create_user_php_pool() values
        php_ini_override_block = ""
        if username and username != 'w3panel':
            user_base = _get_users_base_dir() / username
            php_ini_override_block = f"""
phpIniOverride  {{
  php_admin_value log_errors on
  php_admin_value open_basedir "{user_base}:/tmp"
  php_admin_value upload_tmp_dir {user_base}/tmp
  php_admin_value session.save_path {user_base}/sessions
  php_admin_value memory_limit 256M
  php_admin_value max_execution_time 120
  php_admin_value upload_max_filesize 64M
  php_admin_value post_max_size 64M
}}"""
        framework_rules = ""
        if framework in ('wordpress', 'laravel'):
            framework_rules = """
  rewriteCond             %{REQUEST_FILENAME} !-f
  rewriteCond             %{REQUEST_FILENAME} !-d
  rewriteRule             ^/(.*)$ /index.php/$1 [L]"""
        handler_block = f"""extprocessor {proc_name} {{
  type                    lsapi
  address                 uds://tmp/lshttpd/{proc_name}.sock
  maxConns                35
  env                     PHP_LSAPI_CHILDREN=35
  env                     LSAPI_AVOID_FORK=200M
  env                     LSPHP_ENABLE_USER_INI=on
  env                     LSAPI_STDERR_LOG={stderr_log}
  initTimeout             60
  retryTimeout            0
  persistConn             1
  pcKeepAliveTimeout      60
  respBuffer              0
  autoStart               1
  path                    {lsphp_bin}
  backlog                 100
  instances               1{suexec_block}
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           1400
  procHardLimit           1500
}}

scripthandler {{
  add                     lsapi:{proc_name} php
}}
{php_ini_override_block}
rewrite {{
  enable                  1
  autoLoadHtaccess        1
  rewriteRule             ^/(\\.(git|env|user\\.ini|htaccess|htpasswd)|composer\\.(json|lock)|auth\\.json|package(-lock)?\\.json)$ - [F,L]{framework_rules}
}}"""

    ssl_block = ""
    if ssl_enabled and ssl_cert and ssl_key:
        ssl_block = f"""
vhssl {{
  keyFile                 {ssl_key}
  certFile                {ssl_cert}
  certChain               1
  sslProtocol             24
}}"""

    # Per-site LSCache (server toggle or per-domain override)
    from packages.core.models import SystemSetting
    lscache_enabled = SystemSetting.get('ols_lscache_enabled', 'false') == 'true' or \
        SystemSetting.get(f'ols_lscache:{domain}', 'false') == 'true'
    lscache_block = ""
    if lscache_enabled:
        lscache_block = """
modulelist  {
  module cache  {
    ls_enabled              1
    enableCache             1
    storagepath             /usr/local/lsws/cachedata/{slug}
  }
}"""

    return f"""# W3Panel OpenLiteSpeed VirtualHost Configuration for {domain}
# Tenant: {username or 'system'} | Mode: {framework}
docRoot                   {doc_root}
enableGzip                1

index {{
  useServer               0
  indexFiles              index.php, index.html, index.htm
}}

errorlog /var/log/w3panel/{domain}_error.log {{
  useServer               0
  logLevel                ERROR
  rollingSize             10M
}}

accessLog /var/log/w3panel/{domain}_access.log {{
  useServer               0
  rollingSize             10M
  keepDays                30
}}

{handler_block}
{lscache_block}
{extra_block}{ssl_block}
"""


def _upsert_ols_managed_block(tag: str, block_body: str) -> bool:
    """Insert, replace, or remove a `# BEGIN <tag>` ... `# END <tag>` section in OLS httpd_config.conf."""
    ols_conf_dir = _get_ols_conf_dir()
    if not _path_exists_privileged(ols_conf_dir) and not os.environ.get('W3PANEL_OLS_CONF_DIR'):
        return False
    httpd_conf = ols_conf_dir / 'httpd_config.conf'
    existing = _read_privileged_file(httpd_conf) if _path_exists_privileged(httpd_conf) else ''
    begin_marker = f'# BEGIN {tag}'
    end_marker = f'# END {tag}'
    pattern = re.compile(rf"\n?{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?", flags=re.DOTALL)
    cleaned = pattern.sub('\n', existing).rstrip()
    if block_body.strip():
        managed_block = f"\n\n{begin_marker}\n{block_body.strip()}\n{end_marker}\n"
    else:
        managed_block = "\n"
    return _write_privileged_file(httpd_conf, (cleaned + managed_block).lstrip('\n'))


def _sync_openlitespeed_httpd_config(
    domain: str = '',
    doc_root: str = '',
    aliases: list = None,
    ssl_cert: str = '',
    ssl_key: str = '',
    remove_domain: str = '',
) -> None:
    """Update W3Panel-managed listeners and virtualHost entries in OpenLiteSpeed httpd_config.conf."""
    import json

    ols_conf_dir = _get_ols_conf_dir()
    if not _path_exists_privileged(ols_conf_dir) and not os.environ.get('W3PANEL_OLS_CONF_DIR'):
        return

    index_file = ols_conf_dir / 'w3panel_vhosts.json'
    try:
        raw_idx = _read_privileged_file(index_file) if _path_exists_privileged(index_file) else ''
        vhosts_map = json.loads(raw_idx) if raw_idx.strip() else {}
        if not isinstance(vhosts_map, dict):
            vhosts_map = {}
    except Exception:
        vhosts_map = {}

    if remove_domain:
        vhosts_map.pop(remove_domain, None)

    if domain:
        vhosts_map[domain] = {
            'vh_name': _ols_vhost_name(domain),
            'doc_root': doc_root,
            'domains': _collect_server_names(domain, aliases),
            'ssl_cert': ssl_cert,
            'ssl_key': ssl_key,
        }

    _write_privileged_file(index_file, json.dumps(vhosts_map, indent=2) + '\n')

    default_vhosts_dir = Path('/usr/local/lsws/conf/vhosts')
    active_vhosts_dir = _get_ols_vhosts_dir()

    vh_blocks = []
    http_maps = []
    https_maps = []
    fallback_cert = ''
    fallback_key = ''

    for d_key, entry in sorted(vhosts_map.items()):
        vh_name = entry.get('vh_name') or _ols_vhost_name(d_key)
        vh_root = str(Path(entry.get('doc_root') or f'/var/www/{d_key}').parent)
        if active_vhosts_dir == default_vhosts_dir:
            conf_ref = f"conf/vhosts/{vh_name}/vhconf.conf"
        else:
            conf_ref = str(active_vhosts_dir / vh_name / 'vhconf.conf')
        domains_csv = ", ".join(entry.get('domains') or [d_key, f"www.{d_key}"])

        vh_blocks.append(
            f"virtualHost {vh_name} {{\n"
            f"  vhRoot                  {vh_root}\n"
            f"  configFile              {conf_ref}\n"
            f"  allowSymbolLink         1\n"
            f"  enableScript            1\n"
            f"  restrained              0\n"
            f"}}"
        )
        http_maps.append(f"  map                     {vh_name} {domains_csv}")
        if entry.get('ssl_cert') and entry.get('ssl_key'):
            https_maps.append(f"  map                     {vh_name} {domains_csv}")
            if not fallback_cert:
                fallback_cert = entry['ssl_cert']
                fallback_key = entry['ssl_key']

    if not fallback_cert:
        ssl_dir = Path(os.environ.get('W3PANEL_SSL_DIR', '/etc/w3panel/ssl'))
        if (ssl_dir / 'panel.crt').exists() and (ssl_dir / 'panel.key').exists():
            fallback_cert = str(ssl_dir / 'panel.crt')
            fallback_key = str(ssl_dir / 'panel.key')

    managed_parts = []
    if vh_blocks:
        managed_parts.extend(vh_blocks)
        managed_parts.append(
            "listener W3HTTP {\n"
            "  address                 *:80\n"
            "  secure                  0\n"
            + "\n".join(http_maps) + "\n"
            "}"
        )
        if fallback_cert and fallback_key:
            maps_for_https = https_maps if https_maps else http_maps
            managed_parts.append(
                "listener W3HTTPS {\n"
                "  address                 *:443\n"
                "  secure                  1\n"
                f"  keyFile                 {fallback_key}\n"
                f"  certFile                {fallback_cert}\n"
                + "\n".join(maps_for_https) + "\n"
                "}"
            )

    _upsert_ols_managed_block('W3PANEL MANAGED', "\n\n".join(managed_parts))

    installed_so = _get_ols_modules_dir() / 'w3p_htaccess.so'
    if _path_exists_privileged(installed_so):
        mod_block = (
            "module w3p_htaccess {\n"
            "  ls_enabled              1\n"
            "  htaccess_cache_ttl      2000\n"
            "  htaccess_max_depth      16\n"
            "}"
        )
        _upsert_ols_managed_block('W3PANEL HTACCESS MODULE', mod_block)
    else:
        httpd_conf = ols_conf_dir / 'httpd_config.conf'
        existing_conf = _read_privileged_file(httpd_conf) if _path_exists_privileged(httpd_conf) else ''
        if '# BEGIN W3PANEL HTACCESS MODULE' in existing_conf:
            _upsert_ols_managed_block('W3PANEL HTACCESS MODULE', '')

    # HTTP/3: QUIC is enabled by default upstream (quicEnable, needs UDP 443);
    # make it explicit on our managed HTTPS listener.
    if vh_blocks:
        httpd_conf = ols_conf_dir / 'httpd_config.conf'
        existing_conf = _read_privileged_file(httpd_conf) if _path_exists_privileged(httpd_conf) else ''
        updated = existing_conf.replace(
            "listener W3HTTPS {\n  address                 *:443\n  secure                  1\n",
            "listener W3HTTPS {\n  address                 *:443\n  secure                  1\n  quicEnable              1\n",
        )
        if updated != existing_conf:
            _write_privileged_file(httpd_conf, updated)


# ---------------------------------------------------------------------------
# OpenLiteSpeed roadmap helpers (future-updates.md items 1-7)
# ---------------------------------------------------------------------------

_OLS_MANAGED_LINE = ' # W3PANEL-MANAGED'


def _set_ols_server_directive(node: str, key: str, value: str = None) -> bool:
    """Set or remove a directive inside the first `<node> { ... }` block of
    httpd_config.conf. Lines we insert are tagged W3PANEL-MANAGED and are the
    only ones ever removed when value is None (user config is never touched).
    """
    ols_conf_dir = _get_ols_conf_dir()
    if not _path_exists_privileged(ols_conf_dir) and not os.environ.get('W3PANEL_OLS_CONF_DIR'):
        return False
    httpd_conf = ols_conf_dir / 'httpd_config.conf'
    existing = _read_privileged_file(httpd_conf) if _path_exists_privileged(httpd_conf) else ''
    if not existing:
        existing = ''

    lines = existing.splitlines()
    start = None
    depth = 0
    end = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if start is None and re.match(rf"^{re.escape(node)}\s*\{{", stripped):
            start = i
            depth = stripped.count('{') - stripped.count('}')
            continue
        if start is not None:
            depth += line.count('{') - line.count('}')
            if depth <= 0:
                end = i
                break
    if start is None:
        if value is None:
            return True  # nothing to remove
        # No user block: append a fully managed singleton node
        block = f"\n{node} {{\n  {key}{' ' * max(1, 24 - len(key))}{value}{_OLS_MANAGED_LINE}\n}}\n"
        return _write_privileged_file(httpd_conf, (existing.rstrip() + '\n' + block).lstrip('\n'))

    # Replace existing value / remove managed line / insert new managed line
    key_re = re.compile(rf"^(\s*){re.escape(key)}\b.*$")
    out = []
    replaced = False
    for i, line in enumerate(lines):
        if start < i < end and key_re.match(line):
            if value is None:
                if _OLS_MANAGED_LINE in line:
                    continue  # drop our line only
                out.append(line)  # keep user's own directive
                continue
            if _OLS_MANAGED_LINE in line or not replaced:
                out.append(f"{key_re.match(line).group(1)}{key}{' ' * max(1, 24 - len(key))}{value}{_OLS_MANAGED_LINE}")
                replaced = True
                continue
        out.append(line)
    if value is not None and not replaced:
        out[start + 1:start + 1] = [f"  {key}{' ' * max(1, 24 - len(key))}{value}{_OLS_MANAGED_LINE}"]
    return _write_privileged_file(httpd_conf, '\n'.join(out))


def ensure_ols_brotli() -> bool:
    """Ensure server-level Brotli static compression is enabled (tuning node,
    range 0-6, compiled in when USE_BROTLI). Pairs with per-vhost enableGzip."""
    return _set_ols_server_directive('tuning', 'enableBrCompress', '4')


def sync_ols_real_ip(enabled: bool) -> bool:
    """Server-wide `general { useIpInProxyHeader 2 }` — OLS has no per-vhost
    real-IP, so this is toggled when any OLS site needs proxy/Cloudflare IPs."""
    return _set_ols_server_directive('general', 'useIpInProxyHeader', '2' if enabled else None)


def sync_ols_security_headers(website) -> dict:
    """Mirror the Nginx/Apache defense-in-depth headers into the site's
    .htaccess (processed by the w3p_htaccess LSIAPI module). Idempotent."""
    doc_root = Path(website.doc_root) if website.doc_root else None
    if not doc_root:
        return {'success': False, 'error': 'Website has no doc_root'}
    htaccess_file = doc_root / '.htaccess'
    begin_marker = '# BEGIN W3PANEL SECURITY HEADERS'
    end_marker = '# END W3PANEL SECURITY HEADERS'

    existing = ''
    try:
        if htaccess_file.exists():
            existing = htaccess_file.read_text()
    except OSError:
        existing = ''

    import re as _re
    cleaned = _re.sub(
        rf"\n?{re.escape(begin_marker)}.*?{re.escape(end_marker)}\n?",
        '', existing, flags=_re.DOTALL,
    ).rstrip()

    block = (
        f"{begin_marker}\n"
        "Header set X-Frame-Options \"SAMEORIGIN\"\n"
        "Header set X-Content-Type-Options \"nosniff\"\n"
        "Header set X-XSS-Protection \"1; mode=block\"\n"
        "Header set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
        f"{end_marker}"
    )
    new_content = (cleaned + '\n\n' + block + '\n').lstrip('\n')
    try:
        htaccess_file.parent.mkdir(parents=True, exist_ok=True)
        htaccess_file.write_text(new_content)
        return {'success': True, 'path': str(htaccess_file)}
    except OSError as e:
        # Fall back to the privileged writer (tenant files owned by tenant user)
        if _write_privileged_file(htaccess_file, new_content):
            return {'success': True, 'path': str(htaccess_file)}
        return {'success': False, 'error': str(e)}


def set_ols_lscache(enabled: bool) -> dict:
    """Server-level LSCache toggle (module cache ships built into OLS 1.9.x).
    Per-site enablement is honored from `ols_lscache:{domain}` settings in the
    vhost generator."""
    if enabled:
        mod_block = (
            "module cache {\n"
            "  ls_enabled              1\n"
            "  enableCache             1\n"
            "  storagepath             /usr/local/lsws/cachedata\n"
            "}"
        )
        ok = _upsert_ols_managed_block('W3PANEL LSCACHE', mod_block)
        return {'success': bool(ok), 'enabled': True}
    ok = _upsert_ols_managed_block('W3PANEL LSCACHE', '')
    return {'success': bool(ok), 'enabled': False}


def set_ols_modsec(enabled: bool) -> dict:
    """Server-level ModSecurity v3 toggle. Requires mod_security.so; uses the
    OWASP CRS include file when present, else a minimal starter ruleset."""
    modules_dir = _get_ols_modules_dir()
    if enabled and not _path_exists_privileged(modules_dir / 'mod_security.so'):
        return {'success': False, 'error': 'mod_security.so is not installed in the OLS modules directory'}

    ols_conf_dir = _get_ols_conf_dir()
    rules_file = Path(os.environ.get(
        'W3PANEL_OLS_CONF_DIR', '/usr/local/lsws/conf')) / 'w3panel-modsec.conf'

    if enabled:
        owasp_include = Path(os.environ.get(
            'W3PANEL_OLS_CONF_DIR', '/usr/local/lsws/conf')) / 'owasp' / 'modsec_includes.conf'
        if _path_exists_privileged(owasp_include):
            rules_content = (
                "SecRuleEngine On\n"
                f"include {owasp_include}\n"
            )
        else:
            rules_content = (
                "SecRuleEngine On\n"
                "# Starter ruleset (replace with OWASP CRS via conf/owasp/modsec_includes.conf)\n"
                "SecRule REQUEST_URI \"@contains /wp-login.php\" \"phase:1,id:'100001',log,deny,status:403\"\n"
                "SecRule ARGS \"@rx (?i)(union\\\\s+select|<script|javascript:)\" \"phase:2,id:'100002',log,deny,status:403\"\n"
            )
        if not _write_privileged_file(rules_file, rules_content):
            return {'success': False, 'error': f'Could not write rules file {rules_file}'}
        mod_block = (
            "module mod_security {\n"
            "  modsecurity             on\n"
            "  modsecurity_rules_file  " + str(rules_file) + "\n"
            "  ls_enabled              1\n"
            "}"
        )
        ok = _upsert_ols_managed_block('W3PANEL MODSECURITY', mod_block)
        return {'success': bool(ok), 'enabled': True, 'rules_file': str(rules_file)}

    ok = _upsert_ols_managed_block('W3PANEL MODSECURITY', '')
    return {'success': bool(ok), 'enabled': False}


def ensure_webserver_configured(engine: str) -> dict:
    """Ensure required modules, permissions, and base config for the target web server."""
    eng = normalize_webserver_choice(engine)
    prefix = [] if os.geteuid() == 0 else (['sudo', '-n'] if _has_sudo() else None)
    if eng == 'apache':
        if prefix is not None:
            subprocess.run(
                prefix + ['a2enmod', 'rewrite', 'ssl', 'headers', 'proxy', 'proxy_fcgi', 'proxy_http', 'proxy_wstunnel', 'remoteip'],
                capture_output=True,
                timeout=15,
            )
            subprocess.run(prefix + ['a2dissite', '000-default'], capture_output=True, timeout=10)
        return {'success': True, 'webserver': 'apache'}

    if eng == 'openlitespeed':
        if prefix is not None:
            subprocess.run(prefix + ['usermod', '-aG', 'www-data', 'nobody'], capture_output=True, timeout=5)
            # QUIC/HTTP-3 needs UDP 443 reachable
            subprocess.run(prefix + ['ufw', 'allow', '443/udp'], capture_output=True, timeout=10)
        mod_res = install_ols_htaccess_module(build_if_missing=True)
        if not mod_res.get('success'):
            logger.debug(f"w3p_htaccess module install skipped: {mod_res.get('error')}")
        ensure_ols_brotli()
        _sync_openlitespeed_httpd_config()
        return {'success': True, 'webserver': 'openlitespeed', 'htaccess_module': mod_res}

    return {'success': True, 'webserver': 'nginx'}


def activate_webserver(engine: str, runner=None) -> tuple[bool, str]:
    """Stop conflicting web servers, configure target engine, and start/enable its service."""
    eng = normalize_webserver_choice(engine)
    if eng not in SUPPORTED_WEBSERVERS:
        return False, 'failed'
    target_unit = resolve_webserver_unit(eng)

    def _exec(cmd_args: list[str], timeout: int = 15):
        if runner is not None:
            return runner(cmd_args, timeout=timeout)
        prefix = [] if os.geteuid() == 0 else (['sudo', '-n'] if _has_sudo() else None)
        if prefix is None:
            return None
        return subprocess.run(prefix + cmd_args, capture_output=True, text=True, timeout=timeout)

    other_units = {
        'nginx': ('apache2', 'lsws', 'lshttpd'),
        'apache': ('nginx', 'lsws', 'lshttpd'),
        'openlitespeed': ('nginx', 'apache2'),
    }[eng]
    for u in other_units:
        _exec(['systemctl', 'disable', '--now', u], timeout=15)

    ensure_webserver_configured(eng)

    if eng == 'openlitespeed':
        _exec(['systemctl', 'daemon-reload'], timeout=10)
        res = _exec(['systemctl', 'enable', '--now', target_unit], timeout=20)
        if res is None or res.returncode == 0:
            return True, 'active'
        ctrl = _ols_ctrl_path()
        if ctrl:
            c_res = _exec([ctrl, 'start'], timeout=15)
            if c_res is not None and c_res.returncode == 0:
                return True, 'active'
        return False, 'failed'

    res = _exec(['systemctl', 'enable', '--now', target_unit], timeout=20)
    if res is None or res.returncode == 0:
        return True, 'active'
    return False, 'failed'


def switch_webserver(target_engine: str, websites=None) -> dict:
    """
    Switch the active web server cleanly between 'nginx', 'apache', and 'openlitespeed':
    1. Stop/disable inactive web servers so ports 80/443 are free
    2. Persist SystemSetting('webserver_choice', target_engine)
    3. Configure target web server and regenerate all website + tool vhosts
    4. Start & enable the target web server
    """
    from packages.core.models import SystemSetting

    target = normalize_webserver_choice(target_engine)
    if target not in SUPPORTED_WEBSERVERS:
        return {'success': False, 'error': f'Unsupported web server: {target_engine}'}

    SystemSetting.set('webserver_choice', target)
    ok, _ = activate_webserver(target)

    if websites is None:
        from packages.core.models import Website
        websites = Website.objects.filter(is_active=True).select_related('owner')

    for site in websites:
        create_vhost(site, webserver=target)

    try:
        from services.database import configure_db_admin_webserver
        configure_db_admin_webserver()
    except Exception:
        pass
    try:
        from services.mail import configure_webmail_webserver
        configure_webmail_webserver()
    except Exception:
        pass

    reload_webserver(target)

    return {'success': ok, 'webserver': target}


WEBSERVER_UI_META = {
    'nginx': {
        'id': 'nginx',
        'label': 'Nginx',
        'syntax_cmd': 'nginx -t',
        'block_type': 'Nginx Server Block',
    },
    'apache': {
        'id': 'apache',
        'label': 'Apache HTTP',
        'syntax_cmd': 'apache2ctl -t',
        'block_type': 'Apache VirtualHost',
    },
    'openlitespeed': {
        'id': 'openlitespeed',
        'label': 'OpenLiteSpeed',
        'syntax_cmd': 'openlitespeed -t',
        'block_type': 'OpenLiteSpeed vhconf',
    },
}


def get_webserver_ui_meta(webserver: str = '') -> dict:
    """Return display label, syntax check command, and block name for the active web server."""
    eng = normalize_webserver_choice(webserver) if webserver else get_active_webserver()
    return dict(WEBSERVER_UI_META.get(eng, WEBSERVER_UI_META['nginx']))

