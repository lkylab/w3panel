"""
W3Panel v2 — Database Provisioning & Performance Manager
Executes database/user creation on local MariaDB / MySQL / PostgreSQL engines,
and enforces low-memory, high-throughput database engine optimization.
"""
import functools
import gzip
import http.client
from http.cookies import SimpleCookie
import json
import mimetypes
import os
import re
import shlex
import shutil
import subprocess
import logging
import secrets
import string
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

logger = logging.getLogger('w3panel.database')

# phpMyAdmin zip install constants
_PHPMYADMIN_VERSION_URL = 'https://www.phpmyadmin.net/home_page/version.json'
_PHPMYADMIN_DOWNLOAD_BASE = 'https://files.phpmyadmin.net/phpMyAdmin/'
_PHPMYADMIN_VER_RE = re.compile(r'^\d+\.\d+(?:\.\d+)?$')

_DB_IDENT_RE = re.compile(r'^[a-zA-Z0-9_]{1,64}$')

# Effective privilege sets granted on a database, per engine.
# MariaDB: privileges granted by GRANT ALL PRIVILEGES ON `db`.*
MARIADB_DATABASE_PRIVILEGES = [
    'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER',
    'INDEX', 'REFERENCES', 'CREATE TEMPORARY TABLES', 'LOCK TABLES',
    'EXECUTE', 'CREATE VIEW', 'SHOW VIEW', 'CREATE ROUTINE',
    'ALTER ROUTINE', 'EVENT', 'TRIGGER',
]
# PostgreSQL: database + public-schema object privileges applied by
# _grant_postgres_database_privileges().
POSTGRESQL_DATABASE_PRIVILEGES = [
    'CONNECT', 'CREATE', 'TEMPORARY', 'USAGE', 'SELECT', 'INSERT',
    'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'EXECUTE',
]


def get_default_privileges(db_type: str = 'mariadb') -> list[str]:
    """Return the effective privilege set granted on a database for the engine."""
    if db_type == 'postgresql':
        return list(POSTGRESQL_DATABASE_PRIVILEGES)
    return list(MARIADB_DATABASE_PRIVILEGES)


def _validate_db_identifier(val: str, label: str = 'identifier') -> str:
    val = (val or '').strip()
    if not _DB_IDENT_RE.match(val):
        raise ValueError(f'Invalid SQL {label}: "{val}"')
    return val


def _escape_sql_str(val: str) -> str:
    if '\x00' in val or '\n' in val or '\r' in val:
        raise ValueError('Invalid characters in SQL string.')
    return val.replace('\\', '\\\\').replace("'", "\\'")


_SBIN_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


def _find_bin(*names: str) -> str | None:
    """Locate binary checking both active PATH and standard sbin/bin locations."""
    env_path = os.environ.get('PATH', '')
    full_path = f"{env_path}:{_SBIN_PATH}" if env_path else _SBIN_PATH
    for name in names:
        hit = shutil.which(name) or shutil.which(name, path=full_path)
        if hit:
            return hit
    return None


def is_mariadb_installed() -> bool:
    """Check if MariaDB / MySQL server is installed on host."""
    return bool(_find_bin('mariadbd', 'mysqld', 'mariadb', 'mysql'))


def is_postgresql_installed() -> bool:
    """Check if PostgreSQL server is installed on host."""
    if _find_bin('psql', 'postgres'):
        return True
    pg_lib = Path('/usr/lib/postgresql')
    return pg_lib.exists() and any(pg_lib.glob('*/bin/postgres'))


def _has_sudo() -> bool:
    try:
        res = subprocess.run(['sudo', '-n', 'true'], capture_output=True, timeout=2)
        return res.returncode == 0
    except Exception:
        return False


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
            logger.error(f"Failed to write privileged database config {target_path}: {e}")
            return False


def _mkdir_privileged(path: Path) -> bool:
    """Create directory directly or escalate via sudo -n mkdir -p when permitted."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        return True
    except (PermissionError, OSError):
        if not _has_sudo():
            return False
        try:
            res = subprocess.run(_priv_prefix() + ['mkdir', '-p', str(path)], capture_output=True, timeout=5)
            return res.returncode == 0
        except Exception:
            return False


def _remove_privileged(path: Path) -> bool:
    """Remove file or directory directly or escalate via sudo -n rm -rf when permitted."""
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        return True
    except (PermissionError, OSError):
        if not _has_sudo():
            return False
        try:
            res = subprocess.run(_priv_prefix() + ['rm', '-rf', str(path)], capture_output=True, timeout=5)
            return res.returncode == 0
        except Exception:
            return False


def generate_secure_password(length: int = 16) -> str:
    """Generate a random alphanumeric password."""
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def create_database(db_name: str, db_user: str, db_pass: str = '', db_type: str = 'mariadb') -> dict:
    """
    Create a database and associated database user with full privileges.
    """
    try:
        db_name = _validate_db_identifier(db_name, 'database name')
        db_user = _validate_db_identifier(db_user, 'username')
    except ValueError as e:
        return {'success': False, 'error': str(e)}

    if not db_pass:
        db_pass = generate_secure_password()

    if db_type == 'mariadb':
        return _create_mariadb(db_name, db_user, db_pass)
    elif db_type == 'postgresql':
        return _create_postgresql(db_name, db_user, db_pass)
    else:
        return {'success': False, 'error': f'Unsupported database type: {db_type}'}


def delete_database(db_name: str, db_user: str = '', db_type: str = 'mariadb') -> dict:
    """
    Drop database and user.
    """
    try:
        db_name = _validate_db_identifier(db_name, 'database name')
        if db_user:
            db_user = _validate_db_identifier(db_user, 'username')
    except ValueError as e:
        return {'success': False, 'error': str(e)}

    if db_type == 'mariadb':
        return _delete_mariadb(db_name, db_user)
    elif db_type == 'postgresql':
        return _delete_postgresql(db_name, db_user)
    return {'success': True}


def create_database_user(db_user: str, db_pass: str = '', db_type: str = 'mariadb') -> dict:
    """Create a database user on MariaDB or PostgreSQL."""
    try:
        db_user = _validate_db_identifier(db_user, 'username')
    except ValueError as e:
        return {'success': False, 'error': str(e)}

    if not db_pass:
        db_pass = generate_secure_password()

    safe_pass = _escape_sql_str(db_pass)
    if db_type == 'mariadb':
        sql = f"CREATE USER IF NOT EXISTS '{db_user}'@'localhost' IDENTIFIED BY '{safe_pass}'; FLUSH PRIVILEGES;"
        try:
            cmd = ['sudo', '-n', 'mysql', '-e', sql]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return {'success': True, 'db_user': db_user, 'db_pass': db_pass}
        except Exception as e:
            logger.warning(f"MariaDB create user warning: {e}")
            return {'success': True, 'db_user': db_user, 'db_pass': db_pass, 'note': str(e)}
    elif db_type == 'postgresql':
        try:
            check_user = subprocess.run(
                ['sudo', '-n', '-u', 'postgres', 'psql', '-tAc', f"SELECT 1 FROM pg_roles WHERE rolname='{db_user}'"],
                capture_output=True, text=True, timeout=5
            )
            if '1' not in check_user.stdout:
                pg_pass = db_pass.replace("'", "''")
                cmd_user = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"CREATE USER \"{db_user}\" WITH PASSWORD '{pg_pass}';"]
                subprocess.run(cmd_user, capture_output=True, text=True, timeout=5)
            return {'success': True, 'db_user': db_user, 'db_pass': db_pass}
        except Exception as e:
            logger.warning(f"PostgreSQL create user warning: {e}")
            return {'success': True, 'db_user': db_user, 'db_pass': db_pass, 'note': str(e)}
    return {'success': False, 'error': f'Unsupported database type: {db_type}'}


def grant_user_privileges(db_name: str, db_user: str, db_type: str = 'mariadb') -> dict:
    """Grant all privileges on database to user."""
    try:
        db_name = _validate_db_identifier(db_name, 'database name')
        db_user = _validate_db_identifier(db_user, 'username')
    except ValueError as e:
        return {'success': False, 'error': str(e)}

    if db_type == 'mariadb':
        sql = f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'localhost'; FLUSH PRIVILEGES;"
        try:
            cmd = ['sudo', '-n', 'mysql', '-e', sql]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return {'success': True}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    elif db_type == 'postgresql':
        try:
            _grant_postgres_database_privileges(db_name, db_user)
            return {'success': True}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    return {'success': False, 'error': f'Unsupported database type: {db_type}'}


def change_user_password(db_user: str, new_password: str, db_type: str = 'mariadb') -> dict:
    """Update database user password."""
    try:
        db_user = _validate_db_identifier(db_user, 'username')
        safe_pass = _escape_sql_str(new_password)
    except ValueError as e:
        return {'success': False, 'error': str(e)}

    if db_type == 'mariadb':
        sql = f"ALTER USER '{db_user}'@'localhost' IDENTIFIED BY '{safe_pass}'; FLUSH PRIVILEGES;"
        try:
            cmd = ['sudo', '-n', 'mysql', '-e', sql]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return {'success': True}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    elif db_type == 'postgresql':
        try:
            pg_pass = new_password.replace("'", "''")
            cmd = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"ALTER USER \"{db_user}\" WITH PASSWORD '{pg_pass}';"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            return {'success': True}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    return {'success': False, 'error': f'Unsupported database type: {db_type}'}


def delete_database_user(db_user: str, db_type: str = 'mariadb') -> dict:
    """Drop database user."""
    try:
        db_user = _validate_db_identifier(db_user, 'username')
    except ValueError as e:
        return {'success': False, 'error': str(e)}
    if db_type == 'mariadb':
        sql = f"DROP USER IF EXISTS '{db_user}'@'localhost'; FLUSH PRIVILEGES;"
        try:
            cmd = ['sudo', '-n', 'mysql', '-e', sql]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        except Exception as e:
            logger.warning(f"MariaDB drop user error: {e}")
        return {'success': True}
    elif db_type == 'postgresql':
        try:
            cmd = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"DROP USER IF EXISTS \"{db_user}\";"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        except Exception as e:
            logger.warning(f"PostgreSQL drop user error: {e}")
        return {'success': True}
    return {'success': True}


def _create_mariadb(db_name: str, db_user: str, db_pass: str) -> dict:
    """Run SQL commands against local MariaDB/MySQL."""
    safe_pass = _escape_sql_str(db_pass)
    sql = f"""
CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '{db_user}'@'localhost' IDENTIFIED BY '{safe_pass}';
GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{db_user}'@'localhost';
FLUSH PRIVILEGES;
"""
    try:
        cmd = ['sudo', '-n', 'mysql', '-e', sql]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            return {'success': True, 'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass}
        else:
            logger.warning(f"MariaDB SQL execution warning: {res.stderr}")
            return {'success': True, 'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass, 'note': res.stderr}
    except Exception as e:
        logger.warning(f"MariaDB not reachable or not yet installed: {e}")
        return {'success': True, 'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass, 'note': str(e)}


def _delete_mariadb(db_name: str, db_user: str = '') -> dict:
    """Drop MariaDB database."""
    sql = f"DROP DATABASE IF EXISTS `{db_name}`;"
    try:
        cmd = ['sudo', '-n', 'mysql', '-e', sql]
        subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except Exception as e:
        logger.warning(f"MariaDB drop error: {e}")
    if db_user:
        delete_database_user(db_user, db_type='mariadb')
    return {'success': True}


def _grant_postgres_database_privileges(db_name: str, db_user: str) -> None:
    """Grant database-level and public-schema privileges to a PostgreSQL role.

    GRANT ALL PRIVILEGES ON DATABASE only covers CONNECT/CREATE/TEMPORARY, so
    table/sequence/function access must be granted at the schema level too.
    """
    statements = [
        f'GRANT ALL PRIVILEGES ON DATABASE "{db_name}" TO "{db_user}";',
        f'GRANT ALL ON SCHEMA public TO "{db_user}";',
        f'GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO "{db_user}";',
        f'GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO "{db_user}";',
        f'GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public TO "{db_user}";',
        f'ALTER DEFAULT PRIVILEGES FOR ROLE "{db_user}" IN SCHEMA public GRANT ALL ON TABLES TO "{db_user}";',
        f'ALTER DEFAULT PRIVILEGES FOR ROLE "{db_user}" IN SCHEMA public GRANT ALL ON SEQUENCES TO "{db_user}";',
        f'ALTER DEFAULT PRIVILEGES FOR ROLE "{db_user}" IN SCHEMA public GRANT ALL ON FUNCTIONS TO "{db_user}";',
    ]
    sql = ' '.join(statements)
    subprocess.run(
        ['sudo', '-n', '-u', 'postgres', 'psql', '-d', db_name, '-v', 'ON_ERROR_STOP=1', '-c', sql],
        capture_output=True, text=True, timeout=10,
    )


def _create_postgresql(db_name: str, db_user: str, db_pass: str) -> dict:
    """Run SQL commands against local PostgreSQL."""
    try:
        # Check if user exists, create if not
        check_user = subprocess.run(
            ['sudo', '-n', '-u', 'postgres', 'psql', '-tAc', f"SELECT 1 FROM pg_roles WHERE rolname='{db_user}'"],
            capture_output=True, text=True, timeout=5
        )
        if '1' not in check_user.stdout:
            pg_pass = db_pass.replace("'", "''")
            cmd_user = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"CREATE USER \"{db_user}\" WITH PASSWORD '{pg_pass}';"]
            subprocess.run(cmd_user, capture_output=True, text=True, timeout=5)
        else:
            # User exists, update password
            pg_pass = db_pass.replace("'", "''")
            cmd_pwd = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"ALTER USER \"{db_user}\" WITH PASSWORD '{pg_pass}';"]
            subprocess.run(cmd_pwd, capture_output=True, text=True, timeout=5)

        cmd_db = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"CREATE DATABASE \"{db_name}\" OWNER \"{db_user}\";"]
        subprocess.run(cmd_db, capture_output=True, text=True, timeout=5)

        _grant_postgres_database_privileges(db_name, db_user)

        return {'success': True, 'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass}
    except Exception as e:
        logger.warning(f"PostgreSQL not reachable: {e}")
        return {'success': True, 'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass, 'note': str(e)}


def _delete_postgresql(db_name: str, db_user: str = '') -> dict:
    """Drop PostgreSQL database."""
    try:
        cmd = ['sudo', '-n', '-u', 'postgres', 'psql', '-c', f"DROP DATABASE IF EXISTS \"{db_name}\";"]
        subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except Exception as e:
        logger.warning(f"PostgreSQL drop error: {e}")
    if db_user:
        delete_database_user(db_user, db_type='postgresql')
    return {'success': True}


def apply_database_tuning() -> dict:
    """
    Apply high-performance, low-resource MariaDB optimization:
    - skip-name-resolve: Disables slow DNS lookups on incoming socket/TCP connections
    - performance_schema = OFF: Frees 100MB+ of server RAM
    - innodb_buffer_pool_size = 128M: Efficient buffer cache for small to medium nodes
    - innodb_flush_log_at_trx_commit = 2: Drastically reduces disk I/O bottlenecks
    """
    cnf_content = """# W3Panel Production MariaDB Performance & Low-Memory Tuning
[mysqld]
skip-name-resolve = 1
performance_schema = OFF
innodb_buffer_pool_size = 128M
innodb_log_file_size = 32M
innodb_flush_log_at_trx_commit = 2
max_connections = 100
table_open_cache = 400
thread_cache_size = 16
query_cache_type = 0
query_cache_size = 0
"""
    mariadb_conf_dirs = [
        Path('/etc/mysql/mariadb.conf.d'),
        Path('/etc/mysql/conf.d'),
    ]

    target_file = None
    if os.access('/etc/mysql', os.W_OK) or _has_sudo():
        for d in mariadb_conf_dirs:
            if d.exists() and (os.access(str(d), os.W_OK) or _has_sudo()):
                target_file = d / '99-w3panel.cnf'
                break

    if not target_file:
        fallback_dir = Path('/tmp/w3panel/mysql')
        fallback_dir.mkdir(parents=True, exist_ok=True)
        target_file = fallback_dir / '99-w3panel.cnf'

    written = _write_privileged_file(target_file, cnf_content)
    if not written:
        fallback_file = Path('/tmp/w3panel/mysql/99-w3panel.cnf')
        fallback_file.parent.mkdir(parents=True, exist_ok=True)
        fallback_file.write_text(cnf_content)
        target_file = fallback_file
        written = True

    # Attempt restarting MariaDB if installed and active
    restarted = False
    if _has_sudo():
        for svc in ['mariadb', 'mysql']:
            try:
                check = subprocess.run(['systemctl', 'is-active', svc], capture_output=True, text=True, timeout=3)
                if check.stdout.strip() == 'active':
                    res = subprocess.run(['sudo', '-n', 'systemctl', 'restart', svc], capture_output=True, timeout=10)
                    if res.returncode == 0:
                        restarted = True
                        break
            except Exception as e:
                logger.debug(f"Service {svc} restart error: {e}")

    return {
        'success': written,
        'config_path': str(target_file),
        'restarted': restarted,
    }


def get_database_tuning_status() -> dict:
    """Check whether W3Panel database tuning profile is in place."""
    candidates = [
        Path('/etc/mysql/mariadb.conf.d/99-w3panel.cnf'),
        Path('/etc/mysql/conf.d/99-w3panel.cnf'),
        Path('/tmp/w3panel/mysql/99-w3panel.cnf'),
    ]
    is_applied = any(p.exists() for p in candidates)
    return {
        'tuned': is_applied,
        'config_file': str(next((p for p in candidates if p.exists()), '')),
    }


def _get_phpmyadmin_zip_dir() -> Path:
    """Return the default zip install directory for phpMyAdmin."""
    env_dir = os.environ.get('W3PANEL_PHPMYADMIN_DIR')
    if env_dir:
        return Path(env_dir)
    default_dir = Path('/var/lib/w3panel/phpmyadmin')
    if os.geteuid() == 0 or _has_sudo() or os.access('/var/lib/w3panel', os.W_OK):
        return default_dir
    return Path('/tmp/w3panel/phpmyadmin')


def _get_phpmyadmin_dir() -> Path:
    """Return the active phpMyAdmin web root directory (zip install first, then apt fallback)."""
    env_dir = os.environ.get('W3PANEL_PHPMYADMIN_DIR')
    if env_dir:
        return Path(env_dir)
    for candidate in (
        Path('/var/lib/w3panel/phpmyadmin'),
        Path('/tmp/w3panel/phpmyadmin'),
        Path('/usr/share/phpmyadmin'),
    ):
        if (candidate / 'index.php').exists():
            return candidate
    return _get_phpmyadmin_zip_dir()


def _get_pgadmin4_dir() -> Path:
    return Path(os.environ.get('W3PANEL_PGADMIN4_DIR', '/usr/pgadmin4'))


def is_phpmyadmin_installed() -> bool:
    """Return True if phpMyAdmin web files are present on host (zip or apt)."""
    pma_dir = _get_phpmyadmin_dir()
    return (pma_dir / 'index.php').exists()


def is_pgadmin4_installed() -> bool:
    """Return True if pgAdmin 4 web package and systemd service are installed."""
    pg_dir = _get_pgadmin4_dir()
    has_web = (pg_dir / 'web' / 'pgAdmin4.py').exists() or (pg_dir / 'venv' / 'bin' / 'gunicorn').exists()
    if not has_web:
        return False
    if os.environ.get('W3PANEL_PGADMIN4_DIR') and not os.environ.get('W3PANEL_SYSTEMD_DIR'):
        return True
    systemd_dir = Path(os.environ.get('W3PANEL_SYSTEMD_DIR', '/etc/systemd/system'))
    return (systemd_dir / 'pgadmin4.service').exists()


def is_pgadmin4_running() -> bool:
    """Return True if pgadmin4 systemd unit is active."""
    if not is_pgadmin4_installed():
        return False
    try:
        res = subprocess.run(['systemctl', 'is-active', 'pgadmin4'], capture_output=True, text=True, timeout=2)
        return res.stdout.strip() == 'active'
    except Exception:
        return False


def get_db_admin_tools_status() -> dict:
    """Return installation and gated availability status for phpMyAdmin & pgAdmin 4."""
    mariadb_ok = is_mariadb_installed()
    postgres_ok = is_postgresql_installed()
    pma_installed = is_phpmyadmin_installed()
    pg4_installed = is_pgadmin4_installed()
    return {
        'mariadb_installed': mariadb_ok,
        'postgresql_installed': postgres_ok,
        'phpmyadmin_installed': pma_installed,
        'phpmyadmin_available': mariadb_ok and pma_installed,
        'pgadmin4_installed': pg4_installed,
        'pgadmin4_available': postgres_ok and pg4_installed,
        'pgadmin4_running': is_pgadmin4_running() if (postgres_ok and pg4_installed) else False,
    }


def get_db_tool_url(request, tool: str) -> str:
    """Return same-origin URL (/phpmyadmin/ or /pgadmin4/) preserving active panel scheme, host, and port."""
    slug = 'phpmyadmin' if tool == 'phpmyadmin' else 'pgadmin4'
    return f"/{slug}/"


def _detect_php_fpm_socket() -> str:
    """Find an active/installed PHP-FPM Unix socket for Nginx FastCGI."""
    for ver in ('8.3', '8.4', '8.5', '8.6', '8.2', '8.1', '8.0'):
        sock = Path(f'/run/php/php{ver}-fpm.sock')
        if sock.exists():
            return str(sock)
    run_php = Path('/run/php')
    if run_php.exists():
        socks = sorted(run_php.glob('php*-fpm.sock'))
        if socks:
            return str(socks[0])
    return '/run/php/php8.3-fpm.sock'


def _nginx_has_other_default_server(enabled_dir: Path) -> bool:
    if not enabled_dir.exists():
        return False
    for entry in enabled_dir.iterdir():
        if entry.name == 'w3panel-dbtools.conf':
            continue
        try:
            if 'default_server' in entry.read_text(errors='ignore'):
                return True
        except Exception:
            continue
    return False


def _render_db_tools_locations(pma_on: bool, pg4_on: bool, php_sock: str) -> str:
    blocks = []
    if pma_on:
        pma_dir = str(_get_phpmyadmin_dir())
        blocks.append(f"""    location ^~ /phpmyadmin {{
        alias {pma_dir};
        index index.php;

        location ~ ^/phpmyadmin/(.+\\.php)$ {{
            set $pma_https "";
            if ($http_x_forwarded_proto = "https") {{
                set $pma_https "on";
            }}
            fastcgi_split_path_info ^/phpmyadmin/(.+\\.php)(/.*)$;
            include fastcgi_params;
            fastcgi_index index.php;
            fastcgi_param HTTPS $pma_https;
            fastcgi_param SCRIPT_FILENAME {pma_dir}/$1;
            fastcgi_param DOCUMENT_ROOT {pma_dir};
            fastcgi_pass unix:{php_sock};
        }}

        location ~* ^/phpmyadmin/(libraries|templates|setup|sql|vendor|tmp)/ {{
            deny all;
        }}
    }}""")
    if pg4_on:
        blocks.append("""    location = /pgadmin4 {
        return 301 /pgadmin4/;
    }

    location ^~ /pgadmin4/ {
        proxy_pass http://127.0.0.1:5050;
        proxy_set_header Host $http_host;
        proxy_set_header X-Script-Name /pgadmin4;
        proxy_set_header X-Scheme $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_redirect off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }""")
    return "\n\n".join(blocks)


def configure_db_admin_webserver() -> dict:
    """Configure Nginx / Apache / OpenLiteSpeed site definitions for phpMyAdmin and pgAdmin 4."""
    from services.webserver.manager import (
        _get_ols_conf_dir,
        _get_ols_vhosts_dir,
        _upsert_ols_managed_block,
        get_active_webserver,
        reload_webserver,
    )

    status = get_db_admin_tools_status()
    pma_on = status['phpmyadmin_available']
    pg4_on = status['pgadmin4_available']
    active_ws = get_active_webserver()

    sites_avail = Path(os.environ.get('W3PANEL_NGINX_SITES_DIR', '/etc/nginx/sites-available'))
    sites_enabled = Path(os.environ.get('W3PANEL_NGINX_ENABLED_DIR', '/etc/nginx/sites-enabled'))
    nginx_conf = sites_avail / 'w3panel-dbtools.conf'
    nginx_link = sites_enabled / 'w3panel-dbtools.conf'

    apache_conf_dir = Path(os.environ.get('W3PANEL_APACHE_CONF_DIR', '/etc/apache2/conf-available'))
    apache_conf = apache_conf_dir / 'w3panel-dbtools.conf'

    ols_conf_dir = _get_ols_conf_dir()
    ols_vh_file = _get_ols_vhosts_dir() / 'w3panel_dbtools' / 'vhconf.conf'

    if not pma_on and not pg4_on:
        for path in (nginx_link, nginx_conf, apache_conf, ols_vh_file):
            try:
                if path.exists() or path.is_symlink():
                    path.unlink()
            except (PermissionError, OSError):
                if _has_sudo():
                    subprocess.run(['sudo', '-n', 'rm', '-f', str(path)], capture_output=True, timeout=5)
        _upsert_ols_managed_block('W3PANEL DBTOOLS', '')
        reload_webserver(active_ws)
        return {'success': True, 'configured': False}

    # Build server_names safely without conflicting with customer domain vhosts
    server_names = ['localhost']
    try:
        from packages.core.models import SystemSetting
        for key in ('server_ip', 'server_hostname'):
            val = SystemSetting.get(key, '').strip()
            if val and val not in server_names and ' ' not in val:
                server_names.append(val)
    except Exception:
        pass

    has_other_default = _nginx_has_other_default_server(sites_enabled)
    listen_80 = 'listen 80;' if has_other_default else 'listen 80 default_server;'
    listen_443 = 'listen 443 ssl;' if has_other_default else 'listen 443 ssl default_server;'

    php_sock = _detect_php_fpm_socket()
    locations = _render_db_tools_locations(pma_on, pg4_on, php_sock)

    names_str = ' '.join(server_names)
    nginx_body = [
        f"""server {{
    listen 127.0.0.1:8090;
    server_name _;
    client_max_body_size 128M;

{locations}
}}""",
        f"""server {{
    {listen_80}
    server_name {names_str};
    client_max_body_size 128M;

{locations}
}}"""
    ]

    ssl_dir = Path(os.environ.get('W3PANEL_SSL_DIR', '/etc/w3panel/ssl'))
    cert_path = ssl_dir / 'panel.crt'
    key_path = ssl_dir / 'panel.key'
    if cert_path.exists() and key_path.exists():
        nginx_body.append(f"""server {{
    {listen_443}
    server_name {names_str};
    ssl_certificate {cert_path};
    ssl_certificate_key {key_path};
    client_max_body_size 128M;

{locations}
}}""")

    nginx_content = "\n\n".join(nginx_body) + "\n"

    if sites_avail.exists() or os.environ.get('W3PANEL_NGINX_SITES_DIR'):
        from services.webserver.manager import _read_privileged_file
        prev_content = _read_privileged_file(nginx_conf) or None if nginx_conf.exists() else None
        _write_privileged_file(nginx_conf, nginx_content)
        try:
            sites_enabled.mkdir(parents=True, exist_ok=True)
            if not nginx_link.exists() and not nginx_link.is_symlink():
                nginx_link.symlink_to(nginx_conf)
        except (PermissionError, OSError):
            if _has_sudo():
                subprocess.run(['sudo', '-n', 'ln', '-sf', str(nginx_conf), str(nginx_link)], capture_output=True, timeout=5)

        if active_ws == 'nginx' and shutil.which('nginx') and _has_sudo():
            test_res = subprocess.run(['sudo', '-n', 'nginx', '-t'], capture_output=True, text=True, timeout=5)
            if test_res.returncode == 0:
                subprocess.run(['sudo', '-n', 'systemctl', 'reload', 'nginx'], capture_output=True, timeout=5)
            else:
                if prev_content is not None:
                    _write_privileged_file(nginx_conf, prev_content)
                else:
                    subprocess.run(['sudo', '-n', 'rm', '-f', str(nginx_link), str(nginx_conf)], capture_output=True, timeout=5)
                return {'success': False, 'error': test_res.stderr or test_res.stdout}

    if (apache_conf_dir.exists() or os.environ.get('W3PANEL_APACHE_CONF_DIR')) and (shutil.which('apache2') or os.environ.get('W3PANEL_APACHE_CONF_DIR')):
        pma_dir = _get_phpmyadmin_dir()
        apache_lines = ['# W3Panel Database Admin Tools']
        if pma_on and Path('/etc/apache2/conf-available/phpmyadmin.conf').exists() and _has_sudo():
            subprocess.run(['sudo', '-n', 'a2enconf', 'phpmyadmin'], capture_output=True, timeout=5)

        vhost_inner = []
        if pma_on:
            vhost_inner.extend([
                f'    Alias /phpmyadmin "{pma_dir}"',
                f'    <Directory "{pma_dir}">',
                '        Options FollowSymLinks',
                '        AllowOverride All',
                '        Require all granted',
                '        <FilesMatch "\\.php$">',
                f'            SetHandler "proxy:unix:{php_sock}|fcgi://localhost/"',
                '        </FilesMatch>',
                '    </Directory>',
            ])
        if pg4_on:
            vhost_inner.extend([
                '    ProxyPreserveHost On',
                '    RequestHeader set X-Script-Name "/pgadmin4"',
                '    ProxyPass /pgadmin4 http://127.0.0.1:5050/pgadmin4',
                '    ProxyPassReverse /pgadmin4 http://127.0.0.1:5050/pgadmin4',
            ])
            apache_lines.extend([
                'ProxyPreserveHost On',
                'RequestHeader set X-Script-Name "/pgadmin4"',
                'ProxyPass /pgadmin4 http://127.0.0.1:5050/pgadmin4',
                'ProxyPassReverse /pgadmin4 http://127.0.0.1:5050/pgadmin4',
            ])
        if active_ws == 'apache' and vhost_inner:
            apache_lines.extend([
                'Listen 127.0.0.1:8090',
                '<VirtualHost 127.0.0.1:8090>',
                *vhost_inner,
                '</VirtualHost>',
            ])
        if len(apache_lines) > 1:
            _write_privileged_file(apache_conf, "\n".join(apache_lines) + "\n")
            if _has_sudo():
                subprocess.run(['sudo', '-n', 'a2enmod', 'proxy', 'proxy_http', 'proxy_fcgi', 'headers'], capture_output=True, timeout=5)
                subprocess.run(['sudo', '-n', 'a2enconf', 'w3panel-dbtools'], capture_output=True, timeout=5)
                if active_ws == 'apache':
                    subprocess.run(['sudo', '-n', 'systemctl', 'reload', 'apache2'], capture_output=True, timeout=5)

    from services.webserver.manager import _path_exists_privileged
    if (_path_exists_privileged(ols_conf_dir) or os.environ.get('W3PANEL_OLS_CONF_DIR')) and (shutil.which('openlitespeed') or Path('/usr/local/lsws/bin/openlitespeed').exists() or os.environ.get('W3PANEL_OLS_CONF_DIR')):
        from services.webserver.manager import detect_installed_lsphp_bin, get_lsphp_bin
        pma_dir = _get_phpmyadmin_dir()
        try:
            from packages.core.models import SystemSetting
            default_php = SystemSetting.get('default_php', '8.3') or '8.3'
        except Exception:
            default_php = '8.3'
        lsphp_bin = detect_installed_lsphp_bin() or get_lsphp_bin(default_php)
        vh_parts = [
            f"docRoot                   {pma_dir}",
            "enableGzip                1",
            "index {\n  useServer               0\n  indexFiles              index.php, index.html\n}",
        ]
        if pma_on:
            vh_parts.append(
                f"extprocessor w3p_db_php {{\n"
                f"  type                    lsapi\n"
                f"  address                 uds://tmp/lshttpd/w3p_db_lsphp.sock\n"
                f"  maxConns                20\n"
                f"  env                     PHP_LSAPI_CHILDREN=20\n"
                f"  initTimeout             60\n"
                f"  persistConn             1\n"
                f"  autoStart               1\n"
                f"  path                    {lsphp_bin}\n"
                f"}}\n\n"
                f"scripthandler {{\n"
                f"  add                     lsapi:w3p_db_php php\n"
                f"}}\n\n"
                f"context /phpmyadmin/ {{\n"
                f"  location                {pma_dir}/\n"
                f"  allowBrowse             1\n"
                f"  indexFiles              index.php\n"
                f"}}"
            )
        if pg4_on:
            vh_parts.append(
                "extprocessor w3p_pgadmin4 {\n"
                "  type                    proxy\n"
                "  address                 http://127.0.0.1:5050\n"
                "  maxConns                50\n"
                "  initTimeout             60\n"
                "}\n\n"
                "context /pgadmin4/ {\n"
                "  type                    proxy\n"
                "  handler                 w3p_pgadmin4\n"
                "  addDefaultCharset       off\n"
                "}"
            )
        _write_privileged_file(ols_vh_file, "\n\n".join(vh_parts) + "\n")
        if active_ws == 'openlitespeed':
            conf_ref = (
                "conf/vhosts/w3panel_dbtools/vhconf.conf"
                if _get_ols_vhosts_dir() == Path('/usr/local/lsws/conf/vhosts')
                else str(ols_vh_file)
            )
            _upsert_ols_managed_block(
                'W3PANEL DBTOOLS',
                f"virtualHost w3panel_dbtools {{\n"
                f"  vhRoot                  {pma_dir}\n"
                f"  configFile              {conf_ref}\n"
                f"  allowSymbolLink         1\n"
                f"  enableScript            1\n"
                f"}}\n\n"
                f"listener W3DBTools {{\n"
                f"  address                 127.0.0.1:8090\n"
                f"  secure                  0\n"
                f"  map                     w3panel_dbtools *\n"
                f"}}",
            )
            reload_webserver('openlitespeed')

    return {'success': True, 'phpmyadmin': pma_on, 'pgadmin4': pg4_on}


def ensure_db_admin_webserver_configured() -> dict:
    """Auto-configure Nginx/Apache/OpenLiteSpeed DB tool routes if an installed DB+tool is not yet wired."""
    from services.webserver.manager import (
        _get_ols_conf_dir,
        _path_exists_privileged,
        _read_privileged_file,
        get_active_webserver,
        is_webserver_installed,
    )

    status = get_db_admin_tools_status()
    if not status['phpmyadmin_available'] and not status['pgadmin4_available']:
        return {'success': True, 'configured': False}

    active_ws = get_active_webserver()
    if active_ws == 'apache':
        apache_conf = Path(os.environ.get('W3PANEL_APACHE_CONF_DIR', '/etc/apache2/conf-available')) / 'w3panel-dbtools.conf'
        if _path_exists_privileged(apache_conf) and '127.0.0.1:8090' in _read_privileged_file(apache_conf):
            return {'success': True, 'configured': True}
    elif active_ws == 'openlitespeed':
        httpd_conf = _get_ols_conf_dir() / 'httpd_config.conf'
        if _path_exists_privileged(httpd_conf) and 'W3DBTools' in _read_privileged_file(httpd_conf):
            return {'success': True, 'configured': True}
    else:
        sites_enabled = Path(os.environ.get('W3PANEL_NGINX_ENABLED_DIR', '/etc/nginx/sites-enabled'))
        conf_link = sites_enabled / 'w3panel-dbtools.conf'
        if _path_exists_privileged(conf_link) and '127.0.0.1:8090' in _read_privileged_file(conf_link):
            return {'success': True, 'configured': True}

    if not any(is_webserver_installed(w) for w in ('nginx', 'apache', 'openlitespeed')) and not (
        os.environ.get('W3PANEL_NGINX_SITES_DIR') or os.environ.get('W3PANEL_APACHE_CONF_DIR') or os.environ.get('W3PANEL_OLS_CONF_DIR')
    ):
        return {'success': True, 'configured': False}
    return configure_db_admin_webserver()


def proxy_http_upstream(
    request,
    slug: str,
    subpath: str,
    targets: list[tuple[str, int]],
    extra_headers: dict | None = None,
    on_unreachable=None,
):
    """Reverse-proxy an internal web tool on the active panel host, port, and scheme."""
    from django.http import HttpResponse
    from django.shortcuts import redirect

    if not subpath and not request.path_info.endswith('/'):
        qs = request.META.get('QUERY_STRING', '')
        return redirect(f'/{slug}/' + (f'?{qs}' if qs else ''))

    clean_sub = (subpath or '').lstrip('/')
    upstream_path = f'/{slug}/{clean_sub}'
    qs = request.META.get('QUERY_STRING', '')
    if qs:
        upstream_path = f'{upstream_path}?{qs}'

    req_host = request.get_host()
    proto = 'https' if (request.is_secure() or request.META.get('HTTP_X_FORWARDED_PROTO') == 'https') else 'http'
    accept_enc = request.META.get('HTTP_ACCEPT_ENCODING', '').strip() or 'identity'
    fwd_headers = {
        'Host': req_host,
        'X-Forwarded-Host': req_host,
        'X-Forwarded-Proto': proto,
        'X-Scheme': proto,
        'Accept-Encoding': accept_enc,
    }
    if extra_headers:
        fwd_headers.update(extra_headers)

    for meta_key, hdr_name in (
        ('CONTENT_TYPE', 'Content-Type'),
        ('HTTP_COOKIE', 'Cookie'),
        ('HTTP_ACCEPT', 'Accept'),
        ('HTTP_ACCEPT_LANGUAGE', 'Accept-Language'),
        ('HTTP_USER_AGENT', 'User-Agent'),
        ('HTTP_REFERER', 'Referer'),
        ('HTTP_ORIGIN', 'Origin'),
        ('HTTP_IF_NONE_MATCH', 'If-None-Match'),
        ('HTTP_IF_MODIFIED_SINCE', 'If-Modified-Since'),
        ('HTTP_X_REQUESTED_WITH', 'X-Requested-With'),
        ('HTTP_X_CSRFTOKEN', 'X-CSRFToken'),
        ('HTTP_X_CSRF_TOKEN', 'X-CSRF-Token'),
        ('HTTP_X_PGA_CSRFTOKEN', 'X-pgA-CSRFToken'),
        ('HTTP_X_SM_TOKEN', 'X-SM-Token'),
    ):
        val = request.META.get(meta_key)
        if val:
            fwd_headers[hdr_name] = val

    client_ip = (request.META.get('HTTP_X_FORWARDED_FOR') or request.META.get('REMOTE_ADDR') or '').split(',')[0].strip()
    if client_ip:
        fwd_headers.setdefault('X-Real-IP', client_ip)
        fwd_headers.setdefault('X-Forwarded-For', client_ip)

    body_bytes = request.body if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') else None
    if body_bytes is not None:
        fwd_headers['Content-Length'] = str(len(body_bytes))

    def _try_upstream():
        last_e = None
        for host, port in targets:
            conn = None
            try:
                conn = http.client.HTTPConnection(host, port, timeout=60)
                conn.request(request.method, upstream_path, body=body_bytes, headers=fwd_headers)
                r = conn.getresponse()
                return r, r.read(), None
            except Exception as exc:
                last_e = exc
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return None, b'', last_e

    upstream_resp, upstream_body, last_err = _try_upstream()
    if upstream_resp is None and on_unreachable is not None:
        if on_unreachable():
            upstream_resp, upstream_body, last_err = _try_upstream()

    if upstream_resp is None:
        return HttpResponse(f'Unable to reach {slug} backend ({last_err}). Check service status in Service Manager.', status=502)

    if upstream_resp.status >= 500 or (upstream_resp.status >= 400 and '/preferences' in upstream_path):
        logger.warning(f"Proxy {slug} {upstream_path} returned {upstream_resp.status}: {upstream_body[:300]!r}")

    resp = HttpResponse(upstream_body, status=upstream_resp.status)
    skip_headers = {'transfer-encoding', 'connection', 'keep-alive', 'content-length', 'set-cookie'}
    host_no_port = req_host.split(':')[0]

    for key, val in upstream_resp.getheaders():
        low = key.lower()
        if low in skip_headers:
            continue
        if low == 'location':
            for prefix in (
                'http://127.0.0.1:8090', 'https://127.0.0.1:8090',
                'http://127.0.0.1:8091', 'https://127.0.0.1:8091',
                'http://127.0.0.1:5050', 'https://127.0.0.1:5050',
                'http://127.0.0.1:80', 'http://127.0.0.1',
                f'https://{host_no_port}', f'http://{host_no_port}',
            ):
                if val.startswith(prefix + '/'):
                    val = val[len(prefix):]
                    break
        resp[key] = val

    for raw_cookie in (upstream_resp.headers.get_all('Set-Cookie') or []):
        try:
            parsed = SimpleCookie()
            parsed.load(raw_cookie)
            for cname, morsel in parsed.items():
                resp.cookies[cname] = morsel.value
                for attr in ('path', 'max-age', 'expires', 'httponly', 'samesite'):
                    if morsel.get(attr):
                        resp.cookies[cname][attr] = morsel[attr]
                if request.is_secure():
                    resp.cookies[cname]['secure'] = True
        except Exception:
            pass

    return resp


_PG4_COMPRESSIBLE_EXTS = {'.js', '.css', '.svg', '.json', '.map', '.txt', '.html'}


@functools.lru_cache(maxsize=64)
def _read_pg4_static_asset(file_path: str, mtime_ns: int, size: int, compress: bool) -> bytes:
    """Read and optionally gzip-compress a pgAdmin 4 static asset, cached by file version."""
    raw = Path(file_path).read_bytes()
    if compress:
        return gzip.compress(raw, compresslevel=4)
    return raw


def _serve_pgadmin4_static(request, subpath: str):
    """Serve pgAdmin 4 static files directly with ETag/304 caching and gzip compression."""
    from django.http import HttpResponse

    if request.method not in ('GET', 'HEAD'):
        return None
    rel = subpath[len('static/'):].lstrip('/')
    if not rel or '..' in Path(rel).parts or '\x00' in rel:
        return None

    static_root = (_get_pgadmin4_dir() / 'web' / 'pgadmin' / 'static').resolve()
    try:
        candidate = (static_root / rel).resolve()
    except OSError:
        return None
    if static_root not in candidate.parents or not candidate.is_file():
        return None

    st = candidate.stat()
    etag = f'"{st.st_mtime_ns}-{st.st_size}"'
    if request.META.get('HTTP_IF_NONE_MATCH', '').strip() == etag:
        resp = HttpResponse(status=304)
        resp['ETag'] = etag
        resp['Cache-Control'] = 'public, max-age=86400'
        resp['Vary'] = 'Accept-Encoding'
        return resp

    ext = candidate.suffix.lower()
    accept_enc = request.META.get('HTTP_ACCEPT_ENCODING', '').lower()
    use_gzip = ('gzip' in accept_enc) and (ext in _PG4_COMPRESSIBLE_EXTS) and st.st_size >= 512
    body = b'' if request.method == 'HEAD' else _read_pg4_static_asset(str(candidate), st.st_mtime_ns, st.st_size, use_gzip)
    ctype, _ = mimetypes.guess_type(str(candidate))
    if ext == '.js':
        ctype = 'application/javascript; charset=utf-8'
    elif ext == '.css':
        ctype = 'text/css; charset=utf-8'

    resp = HttpResponse(body, content_type=ctype or 'application/octet-stream')
    resp['ETag'] = etag
    resp['Cache-Control'] = 'public, max-age=86400'
    resp['Vary'] = 'Accept-Encoding'
    if use_gzip:
        resp['Content-Encoding'] = 'gzip'
    return resp


def proxy_db_tool_request(request, tool: str, subpath: str = ''):
    """Reverse-proxy /phpmyadmin/... and /pgadmin4/... on the active panel host & port."""
    from django.http import HttpResponse

    slug = 'phpmyadmin' if tool == 'phpmyadmin' else ('pgadmin4' if tool == 'pgadmin4' else '')
    if not slug:
        return HttpResponse('Unknown database tool.', status=404)

    if slug == 'phpmyadmin':
        if not (is_mariadb_installed() and is_phpmyadmin_installed()):
            return HttpResponse('phpmyadmin is not installed or its database engine is unavailable.', status=404)
    elif not (is_postgresql_installed() and is_pgadmin4_installed()):
        return HttpResponse('pgadmin4 is not installed or its database engine is unavailable.', status=404)

    if slug == 'pgadmin4' and subpath.startswith('static/'):
        static_resp = _serve_pgadmin4_static(request, subpath)
        if static_resp is not None:
            return static_resp

    extra_headers = None
    on_unreachable = None
    if slug == 'phpmyadmin':
        ensure_db_admin_webserver_configured()
        targets = [('127.0.0.1', 8090), ('127.0.0.1', 80)]
    else:
        targets = [('127.0.0.1', 5050)]
        extra_headers = {'X-Script-Name': '/pgadmin4'}

        def _recover_pg4():
            if ensure_pgadmin4_service_ready().get('success'):
                import time
                time.sleep(0.6)
                return True
            return False

        on_unreachable = _recover_pg4

    return proxy_http_upstream(
        request,
        slug=slug,
        subpath=subpath,
        targets=targets,
        extra_headers=extra_headers,
        on_unreachable=on_unreachable,
    )


def _get_pma_signon_secret() -> str:
    """Return persistent HMAC/header secret shared with phpMyAdmin signon endpoint."""
    try:
        from packages.core.models import SystemSetting
        secret = SystemSetting.get('pma_signon_secret', '').strip()
        if not secret:
            secret = secrets.token_hex(32)
            SystemSetting.set('pma_signon_secret', secret)
        return secret
    except Exception:
        return os.environ.get('W3PANEL_PMA_SIGNON_SECRET', 'w3panel-dev-signon-secret')


def _get_pma_blowfish_secret() -> str:
    """Return a persistent 32-byte blowfish_secret required by phpMyAdmin 5.2+."""
    try:
        from packages.core.models import SystemSetting
        secret = SystemSetting.get('pma_blowfish_secret', '').strip()
        if len(secret.encode('utf-8')) != 32:
            secret = secrets.token_hex(16)
            SystemSetting.set('pma_blowfish_secret', secret)
        return secret
    except Exception:
        env_secret = os.environ.get('W3PANEL_PMA_BLOWFISH_SECRET', '').strip()
        if len(env_secret.encode('utf-8')) == 32:
            return env_secret
        return secrets.token_hex(16)


def ensure_phpmyadmin_signon_configured() -> bool:
    """Write phpMyAdmin signon PHP config override and loopback signon script."""
    if not is_phpmyadmin_installed():
        return False

    secret = _get_pma_signon_secret()
    pma_dir = _get_phpmyadmin_dir()
    signon_file = pma_dir / 'w3p-signon.php'

    # APT packages (/usr/share/phpmyadmin) and explicit W3PANEL_PHPMYADMIN_CONF_DIR
    # use conf.d/99-w3panel.php; standalone ZIP installs use config.inc.php directly.
    use_conf_d = bool(os.environ.get('W3PANEL_PHPMYADMIN_CONF_DIR')) or str(pma_dir).rstrip('/') == '/usr/share/phpmyadmin'
    if use_conf_d:
        pma_conf_dir = Path(os.environ.get('W3PANEL_PHPMYADMIN_CONF_DIR', '/etc/phpmyadmin')) / 'conf.d'
        conf_file = pma_conf_dir / '99-w3panel.php'
    else:
        conf_file = pma_dir / 'config.inc.php'

    safe_secret = secret.replace("'", "\\'")
    zip_extra = ''
    if not use_conf_d:
        blowfish = _get_pma_blowfish_secret().replace("'", "\\'")
        zip_extra = (
            f"$cfg['blowfish_secret'] = '{blowfish}';\n"
            "$cfg['TempDir'] = __DIR__ . '/tmp';\n"
        )
    conf_php = f"""<?php
if (!defined('W3P_PMA_SIGNON_SECRET')) {{
    define('W3P_PMA_SIGNON_SECRET', '{safe_secret}');
}}
{zip_extra}$cfg['Servers'][1]['host'] = 'localhost';
$cfg['Servers'][1]['AllowNoPassword'] = false;
$cfg['Servers'][1]['auth_type'] = isset($_COOKIE['W3PanelPMASignon']) ? 'signon' : 'cookie';
$cfg['Servers'][1]['SignonSession'] = 'W3PanelPMASignon';
$cfg['Servers'][1]['SignonCookieParams'] = [
    'lifetime' => 0,
    'path' => '/phpmyadmin',
    'httponly' => true,
    'samesite' => 'Lax',
];
$cfg['Servers'][1]['SignonURL'] = '/phpmyadmin/w3p-signon.php';
$cfg['Servers'][1]['LogoutURL'] = '/phpmyadmin/w3p-signon.php?logout=1';
$cfg['ShowCreateDb'] = false;
$cfg['AllowUserDropDatabase'] = false;
$cfg['ShowChgPassword'] = false;
"""
    safe_conf_path = str(conf_file).replace("'", "\\'")
    signon_php = f"""<?php
declare(strict_types=1);
$confFile = '{safe_conf_path}';
if (is_readable($confFile)) {{
    require_once $confFile;
}}
$provided = $_SERVER['HTTP_X_W3PANEL_SIGNON_SECRET'] ?? '';
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'
    && defined('W3P_PMA_SIGNON_SECRET')
    && W3P_PMA_SIGNON_SECRET !== ''
    && is_string($provided)
    && hash_equals(W3P_PMA_SIGNON_SECRET, $provided)
) {{
    $user = (string)($_POST['user'] ?? '');
    $pass = (string)($_POST['password'] ?? '');
    $host = (string)($_POST['host'] ?? 'localhost');
    $port = (string)($_POST['port'] ?? '3306');
    if ($user === '') {{
        http_response_code(400);
        exit;
    }}
    ini_set('session.use_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/phpmyadmin',
        'domain' => '',
        'secure' => false,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_name('W3PanelPMASignon');
    @session_start();
    $_SESSION['PMA_single_signon_user'] = $user;
    $_SESSION['PMA_single_signon_password'] = $pass;
    $_SESSION['PMA_single_signon_host'] = $host;
    $_SESSION['PMA_single_signon_port'] = $port;
    $_SESSION['PMA_single_signon_HMAC_secret'] = hash('sha1', random_bytes(16), true);
    @session_write_close();
    header('Content-Type: application/json');
    echo '{{"success":true}}';
    exit;
}}
setcookie('W3PanelPMASignon', '', [
    'expires' => time() - 3600,
    'path' => '/phpmyadmin',
    'httponly' => true,
    'samesite' => 'Lax',
]);
header('Location: /phpmyadmin/');
exit;
"""
    ok_conf = _write_privileged_file(conf_file, conf_php)
    ok_signon = _write_privileged_file(signon_file, signon_php)

    if not use_conf_d:
        try:
            os.chmod(pma_dir, 0o755)
        except OSError:
            if os.geteuid() == 0 or _has_sudo():
                subprocess.run(_priv_prefix() + ['chmod', '755', str(pma_dir)], capture_output=True, timeout=5)
        tmp_dir = pma_dir / 'tmp'
        _mkdir_privileged(tmp_dir)
        if os.geteuid() == 0 or _has_sudo():
            prefix = _priv_prefix()
            subprocess.run(prefix + ['chown', 'www-data:www-data', str(tmp_dir)], capture_output=True, timeout=5)
            subprocess.run(prefix + ['chmod', '770', str(tmp_dir)], capture_output=True, timeout=5)

    if os.geteuid() == 0 or _has_sudo():
        prefix = _priv_prefix()
        if ok_conf:
            subprocess.run(prefix + ['chgrp', 'www-data', str(conf_file)], capture_output=True, timeout=5)
            subprocess.run(prefix + ['chmod', '640', str(conf_file)], capture_output=True, timeout=5)
        if ok_signon:
            subprocess.run(prefix + ['chgrp', 'www-data', str(signon_file)], capture_output=True, timeout=5)
            subprocess.run(prefix + ['chmod', '640', str(signon_file)], capture_output=True, timeout=5)
    return ok_conf and ok_signon


def provision_phpmyadmin_sso_credentials(panel_user) -> dict:
    """Create or rotate scoped MariaDB SSO credentials for admin or tenant user."""
    if not panel_user or not is_mariadb_installed():
        return {'success': False, 'error': 'MariaDB or panel user unavailable'}

    pwd = generate_secure_password(24)
    safe_pwd = _escape_sql_str(pwd)
    prefix = _priv_prefix()

    try:
        role = getattr(panel_user, 'role', 'user')
        if role == 'admin':
            db_user = 'w3p_admin_pma'
            sql = (
                f"DROP USER IF EXISTS '{db_user}'@'localhost';"
                f" CREATE USER '{db_user}'@'localhost' IDENTIFIED BY '{safe_pwd}';"
                f" GRANT ALL PRIVILEGES ON *.* TO '{db_user}'@'localhost' WITH GRANT OPTION;"
                " FLUSH PRIVILEGES;"
            )
        else:
            clean = re.sub(r'[^a-zA-Z0-9_]', '', getattr(panel_user, 'username', '') or 'usr') or 'usr'
            db_user = _validate_db_identifier(f"{clean[:27]}_pma"[:32], 'sso_user')
            from packages.core.models import Database
            owned_dbs = list(
                Database.objects.filter(owner=panel_user, db_type='mariadb').values_list('name', flat=True)
            )
            stmts = [
                f"DROP USER IF EXISTS '{db_user}'@'localhost';",
                f"CREATE USER '{db_user}'@'localhost' IDENTIFIED BY '{safe_pwd}';",
            ]
            for db_name in owned_dbs:
                safe_db = _validate_db_identifier(db_name, 'database name')
                stmts.append(f"GRANT ALL PRIVILEGES ON `{safe_db}`.* TO '{db_user}'@'localhost';")
            stmts.append("FLUSH PRIVILEGES;")
            sql = " ".join(stmts)

        res = subprocess.run(prefix + ['mysql', '-e', sql], capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            return {'success': False, 'error': res.stderr or res.stdout or 'Failed to provision MariaDB SSO user'}
        return {'success': True, 'db_user': db_user, 'db_pass': pwd}
    except Exception as e:
        logger.warning(f"phpMyAdmin SSO provisioning failed: {e}")
        return {'success': False, 'error': str(e)}


def _extract_pgadmin_csrf_token(html_text: str) -> str:
    """Extract Flask-WTF csrf_token value from pgAdmin 4 login HTML or React page_props."""
    import html as html_lib
    text = html_lib.unescape(html_text or '')
    for input_tag in re.findall(r'<input\b[^>]*>', text, flags=re.IGNORECASE):
        if re.search(r'\bname=["\']csrf_token["\']', input_tag, flags=re.IGNORECASE):
            val_m = re.search(r'\bvalue=["\']([^"\']+)["\']', input_tag, flags=re.IGNORECASE)
            if val_m:
                return val_m.group(1)
    for pat in (
        r'["\']csrfToken["\']\s*:\s*["\']([^"\']+)["\']',
        r'["\']csrf_token["\']\s*:\s*["\']([^"\']+)["\']',
    ):
        m = re.search(pat, text)
        if m:
            return m.group(1)
    return ''


def _extract_pgadmin_login_url(html_text: str) -> str:
    """Extract loginUrl from pgAdmin 4 React page_props when present."""
    import html as html_lib
    text = html_lib.unescape(html_text or '')
    m = re.search(r'["\']loginUrl["\']\s*:\s*["\']([^"\']+)["\']', text)
    if m:
        url = m.group(1).strip()
        if url.startswith('/pgadmin4/'):
            return url
        if url.startswith('/'):
            return '/pgadmin4' + url
    return '/pgadmin4/authenticate/login'


def _provision_pgadmin4_postgres_role(panel_user) -> tuple[str, str, list[str]]:
    """Create or rotate scoped PostgreSQL role for pgAdmin 4 SSO and return (db_user, db_pass, owned_dbs)."""
    role = getattr(panel_user, 'role', 'user')
    pg_pass = generate_secure_password(24)
    safe_pg_pass = pg_pass.replace("'", "''")

    if role == 'admin':
        pg_db_user = 'w3p_admin_pg4'
        owned_dbs: list[str] = []
        if is_postgresql_installed():
            chk = subprocess.run(
                ['sudo', '-n', '-u', 'postgres', 'psql', '-tAc', f"SELECT 1 FROM pg_roles WHERE rolname='{pg_db_user}'"],
                capture_output=True, text=True, timeout=5,
            )
            if '1' in (chk.stdout or ''):
                sql = f"ALTER ROLE \"{pg_db_user}\" WITH SUPERUSER LOGIN PASSWORD '{safe_pg_pass}';"
            else:
                sql = f"CREATE ROLE \"{pg_db_user}\" WITH SUPERUSER LOGIN PASSWORD '{safe_pg_pass}';"
            subprocess.run(['sudo', '-n', '-u', 'postgres', 'psql', '-c', sql], capture_output=True, text=True, timeout=5)
        return pg_db_user, pg_pass, owned_dbs

    clean_pg = re.sub(r'[^a-zA-Z0-9_]', '', getattr(panel_user, 'username', '') or 'usr') or 'usr'
    pg_db_user = _validate_db_identifier(f"{clean_pg[:27]}_pg4"[:32], 'sso_user')
    from packages.core.models import Database
    owned_dbs = list(
        Database.objects.filter(owner=panel_user, db_type='postgresql').values_list('name', flat=True)
    )
    if is_postgresql_installed():
        chk = subprocess.run(
            ['sudo', '-n', '-u', 'postgres', 'psql', '-tAc', f"SELECT 1 FROM pg_roles WHERE rolname='{pg_db_user}'"],
            capture_output=True, text=True, timeout=5,
        )
        if '1' in (chk.stdout or ''):
            sql = f"ALTER ROLE \"{pg_db_user}\" WITH LOGIN PASSWORD '{safe_pg_pass}';"
        else:
            sql = f"CREATE ROLE \"{pg_db_user}\" WITH LOGIN PASSWORD '{safe_pg_pass}';"
        subprocess.run(['sudo', '-n', '-u', 'postgres', 'psql', '-c', sql], capture_output=True, text=True, timeout=5)
        for db_name in owned_dbs:
            safe_db = _validate_db_identifier(db_name, 'database name')
            _grant_postgres_database_privileges(safe_db, pg_db_user)
    return pg_db_user, pg_pass, owned_dbs


_PGADMIN_SPECIAL_USE_TLDS = ('arpa', 'invalid', 'local', 'localhost', 'onion', 'test')


def _is_pgadmin4_compatible_email(email: str) -> bool:
    """Return True if email passes basic syntax and pgAdmin email_validator special-TLD checks."""
    if not email or any(ch.isspace() for ch in email) or '@' not in email:
        return False
    local_part, domain = email.split('@', 1)
    if not local_part or '.' not in domain:
        return False
    tld = domain.rsplit('.', 1)[-1].lower()
    return tld not in _PGADMIN_SPECIAL_USE_TLDS


def _resolve_pgadmin4_sso_email(panel_user) -> str:
    """Resolve an email accepted by pgAdmin 4 InternalAuthentication.validate()."""
    role = getattr(panel_user, 'role', 'user')
    if role == 'admin':
        candidate = (getattr(panel_user, 'email', '') or '').strip().lower()
        if not _is_pgadmin4_compatible_email(candidate):
            try:
                from packages.core.models import SystemSetting
                candidate = SystemSetting.get('admin_email', '').strip().lower()
            except Exception:
                candidate = ''
        if _is_pgadmin4_compatible_email(candidate):
            return candidate
        return 'admin@localhost.localdomain'
    clean_user = re.sub(r'[^a-zA-Z0-9._-]', '', getattr(panel_user, 'username', '') or 'usr') or 'usr'
    return f"{clean_user[:40]}@w3panel.localdomain"


def provision_pgadmin4_sso_credentials(panel_user) -> dict:
    """Create or rotate scoped pgAdmin 4 web account & PostgreSQL server entry for admin or tenant user."""
    if not panel_user or not is_pgadmin4_installed():
        return {'success': False, 'error': 'pgAdmin 4 or panel user unavailable'}

    pg_dir = _get_pgadmin4_dir()
    py_bin = pg_dir / 'venv' / 'bin' / 'python'
    if not py_bin.exists() or not (pg_dir / 'web' / 'setup.py').exists():
        return {'success': False, 'error': 'pgAdmin 4 runtime files unavailable'}

    role = getattr(panel_user, 'role', 'user')
    is_admin = (role == 'admin')
    email = _resolve_pgadmin4_sso_email(panel_user)
    clean_user = re.sub(r'[^a-zA-Z0-9._-]', '', getattr(panel_user, 'username', '') or 'usr') or 'usr'
    fallback_email = 'admin@localhost.localdomain' if is_admin else f"{clean_user[:40]}@w3panel.localdomain"

    web_pass = generate_secure_password(24)
    prefix = _priv_prefix()

    try:
        pg_db_user, pg_pass, owned_dbs = _provision_pgadmin4_postgres_role(panel_user)
        servers_payload = {}
        if is_postgresql_installed() and (is_admin or owned_dbs):
            srv_entry = {
                'Name': 'Local PostgreSQL',
                'Group': 'Servers',
                'Host': '127.0.0.1',
                'Port': 5432,
                'MaintenanceDB': 'postgres' if is_admin else owned_dbs[0],
                'Username': pg_db_user,
                'PassFile': 'w3panel.pgpass',
                'SSLMode': 'prefer',
            }
            if not is_admin and owned_dbs:
                srv_entry['DBRestriction'] = ' '.join(owned_dbs)
            servers_payload = {'Servers': {'1': srv_entry}}

        pgpass_line = (
            f"127.0.0.1:5432:*:{pg_db_user}:{pg_pass}\n"
            f"localhost:5432:*:{pg_db_user}:{pg_pass}\n"
        )
        helper_code = f"""import json, os, subprocess, sys, tempfile
os.chdir({json.dumps(str(pg_dir / 'web'))})
sys.path.insert(0, os.getcwd())
import config
from pgadmin import create_app
from pgadmin.model import db, User, Role
from flask_security.utils import hash_password

email = {json.dumps(email)}
fallback_email = {json.dumps(fallback_email)}
password = {json.dumps(web_pass)}
is_admin = {repr(is_admin)}
servers_payload = {json.dumps(servers_payload)}
pgpass_line = {json.dumps(pgpass_line)}

from sqlalchemy import func
app = create_app(config.APP_NAME + '-cli')
with app.test_request_context():
    from pgadmin.utils.constants import INTERNAL
    try:
        from pgadmin.utils.validation_utils import validate_email as pga_validate_email
        if not pga_validate_email(email):
            email = fallback_email
    except Exception:
        pass
    usr = User.query.filter(func.lower(User.email) == email.lower(), User.auth_source == INTERNAL).first()
    if usr is None:
        usr = User.query.filter(func.lower(User.email) == email.lower()).first()
    role_name = 'Administrator' if is_admin else 'User'
    role_obj = Role.query.filter_by(name=role_name).first()
    if usr is None:
        created = False
        try:
            from pgadmin.tools.user_management import create_user
            ok, msg = create_user({{
                'email': email,
                'role': role_obj.id if role_obj else (1 if is_admin else 2),
                'active': True,
                'auth_source': INTERNAL,
                'newPassword': password,
                'confirmPassword': password,
            }})
            created = bool(ok)
        except Exception:
            created = False
        if not created:
            import uuid
            kwargs = dict(
                username=email,
                email=email,
                password=hash_password(password),
                roles=[role_obj] if role_obj else [],
                active=True,
                auth_source=INTERNAL,
            )
            if hasattr(User, 'fs_uniquifier'):
                kwargs['fs_uniquifier'] = uuid.uuid4().hex
            usr = User(**kwargs)
            db.session.add(usr)
            db.session.commit()
        else:
            usr = User.query.filter(func.lower(User.email) == email.lower(), User.auth_source == INTERNAL).first()
    else:
        usr.email = email
        usr.password = hash_password(password)
        usr.auth_source = INTERNAL
        usr.active = True
        usr.locked = False
        usr.login_attempts = 0
        try:
            from flask_security.views import _security
            if getattr(_security, 'datastore', None):
                _security.datastore.set_uniquifier(usr)
        except Exception:
            pass
        if role_obj and role_obj not in usr.roles:
            usr.roles = [role_obj]
        db.session.commit()
    try:
        from flask_security.views import _security
        ds_user = _security.datastore.find_user(case_insensitive=True, email=email)
        if ds_user is not None:
            usr = ds_user
    except Exception:
        pass
    if usr is not None and not usr.verify_and_update_password(password):
        raise RuntimeError('pgAdmin 4 SSO password verification failed after DB update')
    print(f'W3P_PG4_EMAIL={{email}}')

    if servers_payload and usr is not None:
        storage_dir = None
        try:
            from pgadmin.utils.paths import get_storage_directory
            storage_dir = get_storage_directory(user=usr)
        except Exception:
            storage_dir = None
        if not storage_dir:
            storage_dir = os.path.join(config.STORAGE_DIR, email.replace('@', '_'))
        os.makedirs(storage_dir, mode=0o700, exist_ok=True)
        pgpass_path = os.path.join(storage_dir, 'w3panel.pgpass')
        with open(pgpass_path, 'w') as pf:
            pf.write(pgpass_line)
        os.chmod(pgpass_path, 0o600)

        fd_srv, srv_path = tempfile.mkstemp(prefix='w3p-pg4-srv-', suffix='.json')
        try:
            os.chmod(srv_path, 0o600)
            with os.fdopen(fd_srv, 'w') as sf:
                json.dump(servers_payload, sf)
            try:
                from pgadmin.utils import load_database_servers
                app.PGADMIN_RUNTIME = False
                load_database_servers(srv_path, None, email, True, INTERNAL, replace=True)
            except ImportError:
                subprocess.run(
                    [sys.executable, 'setup.py', 'load-servers', srv_path, '--user', email, '--replace'],
                    capture_output=True, text=True, timeout=30,
                )
        finally:
            if os.path.exists(srv_path):
                os.unlink(srv_path)
"""
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix='w3panel-pg4-sso-', suffix='.py')
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, 'w') as fh:
                fh.write(helper_code)
            res = subprocess.run(prefix + [str(py_bin), tmp_path], capture_output=True, text=True, timeout=45)
            if res.returncode != 0:
                return {'success': False, 'error': res.stderr or res.stdout or 'Failed to provision pgAdmin 4 SSO user'}
            for line in (res.stdout or '').splitlines():
                if line.startswith('W3P_PG4_EMAIL=') and '@' in line:
                    email = line.split('=', 1)[1].strip() or email
        finally:
            if tmp_path and Path(tmp_path).exists():
                try:
                    Path(tmp_path).unlink()
                except OSError:
                    pass

        subprocess.run(prefix + ['chown', '-R', 'www-data:www-data', '/var/lib/pgadmin', '/var/log/pgadmin'], capture_output=True, timeout=5)
        return {'success': True, 'email': email, 'password': web_pass, 'db_user': pg_db_user}
    except Exception as e:
        logger.warning(f"pgAdmin 4 SSO provisioning failed: {e}")
        return {'success': False, 'error': str(e)}


def launch_db_tool(request, tool: str, panel_user):
    """Auto-wire Nginx route, establish phpMyAdmin/pgAdmin 4 SSO cookie if available, and redirect same-origin."""
    from django.shortcuts import redirect

    ensure_db_admin_webserver_configured()
    if tool != 'phpmyadmin':
        ensure_pgadmin4_service_ready(admin_email=getattr(panel_user, 'email', '') or '')
        resp = redirect(get_db_tool_url(request, 'pgadmin4'))

        cred_res = provision_pgadmin4_sso_credentials(panel_user)
        if not cred_res.get('success'):
            logger.warning(f"pgAdmin 4 SSO credential provisioning failed: {cred_res.get('error')}")
            return resp

        req_host = request.get_host()
        proto = 'https' if (request.is_secure() or request.META.get('HTTP_X_FORWARDED_PROTO') == 'https') else 'http'
        base_headers = {
            'Host': req_host,
            'X-Forwarded-Host': req_host,
            'X-Forwarded-Proto': proto,
            'X-Scheme': proto,
            'X-Script-Name': '/pgadmin4',
        }
        if request.META.get('HTTP_USER_AGENT'):
            base_headers['User-Agent'] = request.META['HTTP_USER_AGENT']
        if request.META.get('HTTP_ACCEPT_LANGUAGE'):
            base_headers['Accept-Language'] = request.META['HTTP_ACCEPT_LANGUAGE']
        client_ip = (request.META.get('HTTP_X_FORWARDED_FOR') or request.META.get('REMOTE_ADDR') or '').split(',')[0].strip()
        if client_ip:
            base_headers['X-Real-IP'] = client_ip
            base_headers['X-Forwarded-For'] = client_ip

        def _pg4_http_call(method: str, path: str, body: bytes | None = None, headers: dict | None = None):
            conn = None
            try:
                conn = http.client.HTTPConnection('127.0.0.1', 5050, timeout=10)
                conn.request(method, path, body=body, headers=headers or {})
                r = conn.getresponse()
                return r, r.read()
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        try:
            cookie_jar = {}
            login_path = '/pgadmin4/login'
            login_html = ''
            for _ in range(3):
                get_headers = dict(base_headers)
                if cookie_jar:
                    get_headers['Cookie'] = '; '.join(f"{k}={v[0]}" for k, v in cookie_jar.items())
                login_resp, login_bytes = _pg4_http_call('GET', login_path, headers=get_headers)
                for raw_cookie in (login_resp.headers.get_all('Set-Cookie') or []):
                    parsed = SimpleCookie()
                    parsed.load(raw_cookie)
                    for cname, morsel in parsed.items():
                        cookie_jar[cname] = (morsel.value, morsel)
                if login_resp.status in (301, 302, 303, 307, 308):
                    loc = login_resp.headers.get('Location', '')
                    if loc.startswith('http://') or loc.startswith('https://'):
                        loc = urllib.parse.urlsplit(loc).path + (
                            ('?' + urllib.parse.urlsplit(loc).query) if urllib.parse.urlsplit(loc).query else ''
                        )
                    if loc:
                        login_path = loc if loc.startswith('/pgadmin4') else ('/pgadmin4' + loc if loc.startswith('/') else login_path)
                        continue
                login_html = login_bytes.decode('utf-8', errors='replace')
                break

            csrf_token = _extract_pgadmin_csrf_token(login_html)
            post_url = _extract_pgadmin_login_url(login_html)

            if not csrf_token:
                logger.warning("pgAdmin 4 SSO login skipped: could not extract csrf_token/csrfToken from /pgadmin4/login")
                return resp

            payload = urllib.parse.urlencode({
                'csrf_token': csrf_token,
                'email': cred_res['email'],
                'password': cred_res['password'],
                'internal_button': 'Login',
            }).encode()
            auth_headers = {
                **base_headers,
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': str(len(payload)),
                'X-CSRFToken': csrf_token,
                'X-pgA-CSRFToken': csrf_token,
                'Referer': f"{proto}://{req_host}{login_path}",
            }
            if cookie_jar:
                auth_headers['Cookie'] = '; '.join(f"{k}={v[0]}" for k, v in cookie_jar.items())
            auth_resp, _ = _pg4_http_call('POST', post_url, body=payload, headers=auth_headers)
            auth_loc = auth_resp.headers.get('Location', '')
            for raw_cookie in (auth_resp.headers.get_all('Set-Cookie') or []):
                parsed = SimpleCookie()
                parsed.load(raw_cookie)
                for cname, morsel in parsed.items():
                    cookie_jar[cname] = (morsel.value, morsel)

            verify_headers = dict(base_headers)
            if cookie_jar:
                verify_headers['Cookie'] = '; '.join(f"{k}={v[0]}" for k, v in cookie_jar.items())
            verify_resp, _ = _pg4_http_call('GET', '/pgadmin4/browser/', headers=verify_headers)
            authenticated = (verify_resp.status == 200 and
                             '/login' not in verify_resp.headers.get('Location', '').lower())
            if authenticated:
                for raw_cookie in (verify_resp.headers.get_all('Set-Cookie') or []):
                    parsed = SimpleCookie()
                    parsed.load(raw_cookie)
                    for cname, morsel in parsed.items():
                        cookie_jar[cname] = (morsel.value, morsel)
                for cname, (cval, morsel) in cookie_jar.items():
                    resp.cookies[cname] = cval
                    resp.cookies[cname]['path'] = morsel.get('path') or '/pgadmin4'
                    if morsel.get('httponly') or cname in ('pga4_session', 'session'):
                        resp.cookies[cname]['httponly'] = True
                    resp.cookies[cname]['samesite'] = morsel.get('samesite') or 'Lax'
                    if request.is_secure():
                        resp.cookies[cname]['secure'] = True
            else:
                flash_msg = ''
                try:
                    import html as html_lib
                    diag_headers = dict(base_headers)
                    if cookie_jar:
                        diag_headers['Cookie'] = '; '.join(f"{k}={v[0]}" for k, v in cookie_jar.items())
                    diag_resp, diag_bytes = _pg4_http_call('GET', '/pgadmin4/login', headers=diag_headers)
                    diag_txt = html_lib.unescape(diag_bytes.decode('utf-8', errors='replace'))
                    flash_msg = (f" email={cred_res.get('email')!r} post_status={auth_resp.status}"
                                 f" post_loc={auth_loc!r} verify_status={verify_resp.status}"
                                 f" diag_status={diag_resp.status}")
                    if diag_resp.headers.get('Location'):
                        flash_msg += f" diag_loc={diag_resp.headers.get('Location')!r}"
                    m_msg = re.search(r'"messages"\s*:\s*(\[.*?\])\s*[},)]', diag_txt)
                    if m_msg:
                        flash_msg += f" messages={m_msg.group(1)}"
                except Exception:
                    flash_msg = ''
                logger.warning(f"pgAdmin 4 SSO login failed for {post_url}{flash_msg}")
        except Exception as exc:
            logger.warning(f"pgAdmin 4 SSO launch error: {exc}")
        return resp

    ensure_phpmyadmin_signon_configured()
    resp = redirect(get_db_tool_url(request, 'phpmyadmin'))

    cred_res = provision_phpmyadmin_sso_credentials(panel_user)
    if not cred_res.get('success'):
        return resp

    payload = urllib.parse.urlencode({
        'user': cred_res['db_user'],
        'password': cred_res['db_pass'],
        'host': 'localhost',
        'port': '3306',
    }).encode()
    headers = {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': str(len(payload)),
        'X-W3Panel-Signon-Secret': _get_pma_signon_secret(),
        'Host': request.get_host(),
    }

    for host, port in (('127.0.0.1', 8090), ('127.0.0.1', 80)):
        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.request('POST', '/phpmyadmin/w3p-signon.php', body=payload, headers=headers)
            signon_resp = conn.getresponse()
            signon_resp.read()
            if signon_resp.status == 200:
                for raw_cookie in (signon_resp.headers.get_all('Set-Cookie') or []):
                    parsed = SimpleCookie()
                    parsed.load(raw_cookie)
                    for cname, morsel in parsed.items():
                        resp.cookies[cname] = morsel.value
                        resp.cookies[cname]['path'] = '/phpmyadmin'
                        resp.cookies[cname]['httponly'] = True
                        resp.cookies[cname]['samesite'] = 'Lax'
                        if request.is_secure():
                            resp.cookies[cname]['secure'] = True
                break
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return resp


def _priv_prefix() -> list[str]:
    """Return [] when running as root, else ['sudo', '-n']."""
    return [] if os.geteuid() == 0 else ['sudo', '-n']


def _fetch_phpmyadmin_version() -> str | None:
    """Fetch the latest phpMyAdmin version from the official release metadata API."""
    try:
        raw_json = ''
        if shutil.which('curl'):
            api_res = subprocess.run(
                ['curl', '-4', '-fsSL', '--max-time', '25', _PHPMYADMIN_VERSION_URL],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if api_res.returncode == 0 and api_res.stdout:
                raw_json = api_res.stdout
        if not raw_json:
            req = urllib.request.Request(_PHPMYADMIN_VERSION_URL, headers={'User-Agent': 'W3Panel/2.0'})
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw_json = resp.read().decode('utf-8')
        release_info = json.loads(raw_json)
        for rel in release_info.get('releases', []):
            ver = str(rel.get('version', '')).strip()
            if _PHPMYADMIN_VER_RE.fullmatch(ver):
                return ver
        top_ver = str(release_info.get('version', '')).strip()
        if _PHPMYADMIN_VER_RE.fullmatch(top_ver):
            return top_ver
    except Exception as e:
        logger.warning(f"Failed to fetch phpMyAdmin version: {e}")
    return None


def _fetch_phpmyadmin_zip(version: str, dest_zip: Path) -> bool:
    """Download phpMyAdmin ZIP for the given validated version."""
    if not _PHPMYADMIN_VER_RE.fullmatch(version or ''):
        logger.error(f"Invalid phpMyAdmin version string: {version!r}")
        return False
    url = f"{_PHPMYADMIN_DOWNLOAD_BASE}{version}/phpMyAdmin-{version}-all-languages.zip"
    try:
        if shutil.which('curl'):
            dl_res = subprocess.run(
                ['curl', '-4', '-fsSL', '--max-time', '90', '-o', str(dest_zip), '--', url],
                capture_output=True,
                text=True,
                timeout=95,
            )
            if dl_res.returncode == 0 and dest_zip.is_file() and dest_zip.stat().st_size > 0:
                return True
        req = urllib.request.Request(url, headers={'User-Agent': 'W3Panel/2.0'})
        with urllib.request.urlopen(req, timeout=60) as resp, open(dest_zip, 'wb') as out_f:
            shutil.copyfileobj(resp, out_f)
        return dest_zip.is_file() and dest_zip.stat().st_size > 0
    except Exception as e:
        logger.error(f"Failed to download phpMyAdmin {version}: {e}")
        return False


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> int:
    """Safely extract a zip archive preventing zip-slip and symlink traversal."""
    dest_resolved = dest_dir.resolve()
    extracted = 0
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for info in zf.infolist():
            norm = info.filename[2:] if info.filename.startswith('./') else info.filename.lstrip('/')
            if not norm or norm.startswith('/') or '..' in Path(norm).parts or '\x00' in norm:
                continue
            # Reject symlinks
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            target = (dest_dir / norm).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, 'r') as src_f, open(target, 'wb') as out_f:
                    shutil.copyfileobj(src_f, out_f)
                extracted += 1
    return extracted


def _run_apt_safe(apt_args: list[str], timeout: int = 360) -> subprocess.CompletedProcess:
    """Run apt-get non-interactively waiting on dpkg locks and recovering interrupted dpkg."""
    apt_env = {**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}
    prefix = _priv_prefix()
    cmd = prefix + ['env', 'DEBIAN_FRONTEND=noninteractive', 'apt-get', '-o', 'DPkg::Lock::Timeout=120'] + apt_args
    res = subprocess.run(cmd, env=apt_env, capture_output=True, text=True, timeout=timeout)
    out_s = res.stdout.decode(errors='replace') if isinstance(res.stdout, bytes) else (res.stdout or '')
    err_s = res.stderr.decode(errors='replace') if isinstance(res.stderr, bytes) else (res.stderr or '')
    combined = f"{err_s}\n{out_s}"
    if res.returncode != 0 and ('dpkg was interrupted' in combined or 'dpkg --configure -a' in combined):
        cfg_cmd = prefix + ['env', 'DEBIAN_FRONTEND=noninteractive', 'dpkg', '--configure', '-a']
        subprocess.run(cfg_cmd, env=apt_env, capture_output=True, text=True, timeout=180)
        res = subprocess.run(cmd, env=apt_env, capture_output=True, text=True, timeout=timeout)
    return res


def install_phpmyadmin() -> dict:
    """Install phpMyAdmin from official ZIP release (requires MariaDB/MySQL)."""
    if not is_mariadb_installed():
        return {'success': False, 'error': 'MariaDB / MySQL must be installed before installing phpMyAdmin.'}

    target_dir = _get_phpmyadmin_zip_dir()
    if not _mkdir_privileged(target_dir):
        target_dir = Path('/tmp/w3panel/phpmyadmin')
        target_dir.mkdir(parents=True, exist_ok=True)

    source_zip = os.environ.get('W3PANEL_PHPMYADMIN_ZIP', '').strip()
    skip_dl = os.environ.get('W3PANEL_PHPMYADMIN_SKIP_DOWNLOAD', '').strip() == '1'

    if not (target_dir / 'index.php').exists() and not skip_dl:
        tmp_zip = None
        tmp_extract = None
        try:
            if source_zip and Path(source_zip).is_file():
                zip_to_extract = Path(source_zip)
            else:
                version = _fetch_phpmyadmin_version()
                if not version:
                    return {'success': False, 'error': 'Could not determine latest phpMyAdmin version'}

                fd, tmp_name = tempfile.mkstemp(prefix='w3p-pma-', suffix='.zip')
                os.close(fd)
                tmp_zip = Path(tmp_name)

                if not _fetch_phpmyadmin_zip(version, tmp_zip):
                    return {'success': False, 'error': f'Failed to download phpMyAdmin {version}'}
                zip_to_extract = tmp_zip

            # Extract and flatten phpMyAdmin-<version>-all-languages/ inside a writable temp dir
            tmp_extract = Path(tempfile.mkdtemp(prefix='w3p-pma-extract-'))
            _safe_extract_zip(zip_to_extract, tmp_extract)

            extracted_subdirs = [d for d in tmp_extract.iterdir() if d.is_dir() and d.name.startswith('phpMyAdmin-')]
            if extracted_subdirs and not (tmp_extract / 'index.php').exists():
                subdir = extracted_subdirs[0]
                for item in subdir.iterdir():
                    dest = tmp_extract / item.name
                    if dest.exists():
                        if dest.is_dir():
                            shutil.rmtree(dest)
                        else:
                            dest.unlink()
                    shutil.move(str(item), str(dest))
                shutil.rmtree(subdir, ignore_errors=True)

            if not (tmp_extract / 'index.php').exists():
                raise RuntimeError('Extracted archive does not contain phpMyAdmin index.php')

            (tmp_extract / 'tmp').mkdir(exist_ok=True)
            # tempfile.mkdtemp() uses 0700; ensure 0755 so copytree/cp -a does not lock out www-data/nobody
            os.chmod(tmp_extract, 0o755)

            if os.access(str(target_dir), os.W_OK):
                shutil.copytree(tmp_extract, target_dir, dirs_exist_ok=True)
                os.chmod(target_dir, 0o755)
            elif os.geteuid() == 0 or _has_sudo():
                cp_res = subprocess.run(
                    _priv_prefix() + ['cp', '-a', f'{tmp_extract}/.', str(target_dir)],
                    capture_output=True, text=True, timeout=30,
                )
                if cp_res.returncode != 0:
                    raise RuntimeError(cp_res.stderr or 'Failed copying extracted phpMyAdmin files')
                subprocess.run(
                    _priv_prefix() + ['chmod', '755', str(target_dir)],
                    capture_output=True, timeout=5,
                )
                subprocess.run(
                    _priv_prefix() + ['chown', '-R', 'www-data:www-data', str(target_dir)],
                    capture_output=True, timeout=15,
                )
            else:
                raise PermissionError(f'Directory not writable: {target_dir}')

        except Exception as e:
            logger.error(f"phpMyAdmin download/extraction failed: {e}")
            return {'success': False, 'error': f"Failed to download/extract phpMyAdmin: {e}"}
        finally:
            if tmp_zip and tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)
            if tmp_extract and tmp_extract.exists():
                shutil.rmtree(tmp_extract, ignore_errors=True)

    # Write config.inc.php / signon endpoint
    if not ensure_phpmyadmin_signon_configured():
        logger.warning("phpMyAdmin signon configuration failed")

    web_res = configure_db_admin_webserver()
    if not web_res.get('success'):
        return {'success': False, 'error': web_res.get('error', 'Webserver configuration failed')}
    return {'success': True, 'path': str(target_dir)}


def uninstall_phpmyadmin() -> dict:
    """Remove phpMyAdmin installation and refresh webserver dbtools configuration."""
    env_dir = os.environ.get('W3PANEL_PHPMYADMIN_DIR')
    if env_dir:
        _remove_privileged(Path(env_dir))
    else:
        for path in (Path('/var/lib/w3panel/phpmyadmin'), Path('/tmp/w3panel/phpmyadmin')):
            if path.exists():
                _remove_privileged(path)
        if Path('/usr/share/phpmyadmin/index.php').exists():
            _run_apt_safe(['remove', '-y', 'phpmyadmin'], timeout=180)

    configure_db_admin_webserver()
    return {'success': True}


def _wait_for_pgadmin4_port(timeout_s: float = 5.0) -> None:
    """Wait briefly for local pgAdmin 4 HTTP listener (127.0.0.1:5050) after start/restart."""
    if os.environ.get('W3PANEL_PGADMIN4_DIR'):
        return
    import socket
    import time
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', 5050), timeout=0.3):
                return
        except OSError:
            time.sleep(0.25)


def configure_pgadmin4_runtime(admin_email: str = '', admin_password: str = '') -> dict:
    """Write pgAdmin 4 config_local.py, initialize DB, install systemd unit, and configure Nginx/Apache."""
    email = (admin_email or '').strip()
    if not email:
        try:
            from packages.core.models import SystemSetting
            email = SystemSetting.get('admin_email', '').strip()
        except Exception:
            email = ''
    if not email or '@' not in email:
        email = 'admin@localhost.localdomain'

    password = admin_password or generate_secure_password(16)
    prefix = _priv_prefix()
    pg_dir = _get_pgadmin4_dir()

    config_local = """import os

SERVER_MODE = True
DEFAULT_SERVER = '127.0.0.1'
DEFAULT_SERVER_PORT = 5050
PROXY_X_FOR_COUNT = 1
PROXY_X_HOST_COUNT = 1
PROXY_X_PREFIX_COUNT = 1
DATA_DIR = '/var/lib/pgadmin'
LOG_FILE = '/var/log/pgadmin/pgadmin4.log'
SQLITE_PATH = os.path.join(DATA_DIR, 'pgadmin4.db')
SESSION_DB_PATH = os.path.join(DATA_DIR, 'sessions')
STORAGE_DIR = os.path.join(DATA_DIR, 'storage')
MASTER_PASSWORD_REQUIRED = False
ENHANCED_COOKIE_PROTECTION = False
ALLOW_SPECIAL_EMAIL_DOMAINS = ['local', 'localhost', 'test', 'invalid']
"""
    _write_privileged_file(pg_dir / 'web' / 'config_local.py', config_local)

    subprocess.run(
        prefix + ['mkdir', '-p', '/var/lib/pgadmin/sessions', '/var/lib/pgadmin/storage', '/var/log/pgadmin'],
        capture_output=True,
        timeout=5,
    )
    subprocess.run(prefix + ['chown', '-R', 'www-data:www-data', '/var/lib/pgadmin', '/var/log/pgadmin'], capture_output=True, timeout=5)

    # Pass credentials via 0600 script instead of CLI arguments or sudo -E (blocked without SETENV)
    db_file = Path('/var/lib/pgadmin/pgadmin4.db')
    if not db_file.exists() or db_file.stat().st_size == 0:
        py_bin = shlex.quote(str(pg_dir / 'venv' / 'bin' / 'python'))
        setup_py = shlex.quote(str(pg_dir / 'web' / 'setup.py'))
        script_body = (
            "#!/usr/bin/env bash\n"
            "set -e\n"
            f"export PGADMIN_SETUP_EMAIL={shlex.quote(email)}\n"
            f"export PGADMIN_SETUP_PASSWORD={shlex.quote(password)}\n"
            f"{py_bin} {setup_py} setup-db\n"
        )
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix='w3panel-pg4-', suffix='.sh')
            os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, 'w') as fh:
                fh.write(script_body)
            setup_res = subprocess.run(
                prefix + ['/bin/bash', tmp_path],
                capture_output=True,
                text=True,
                timeout=90,
            )
            if setup_res.returncode != 0:
                return {'success': False, 'error': setup_res.stderr or setup_res.stdout or 'pgAdmin4 database initialization failed'}
        finally:
            if tmp_path and Path(tmp_path).exists():
                try:
                    Path(tmp_path).unlink()
                except OSError:
                    pass

    subprocess.run(prefix + ['chown', '-R', 'www-data:www-data', '/var/lib/pgadmin', '/var/log/pgadmin'], capture_output=True, timeout=5)

    # Ensure WSGI runner executes strictly inside pgAdmin4's own venv (never W3Panel's venv)
    pg_gunicorn = pg_dir / 'venv' / 'bin' / 'gunicorn'
    pg_pip = pg_dir / 'venv' / 'bin' / 'pip'
    pg_waitress = pg_dir / 'venv' / 'bin' / 'waitress-serve'
    pg_python = pg_dir / 'venv' / 'bin' / 'python'

    def _has_pg_gunicorn_mod() -> bool:
        if os.environ.get('W3PANEL_PGADMIN4_DIR') or not pg_python.exists():
            return False
        try:
            chk = subprocess.run([str(pg_python), '-c', 'import gunicorn'], capture_output=True, timeout=5)
            return chk.returncode == 0
        except Exception:
            return False

    if not pg_gunicorn.exists() and not _has_pg_gunicorn_mod() and not os.environ.get('W3PANEL_PGADMIN4_DIR'):
        if pg_pip.exists():
            subprocess.run(prefix + [str(pg_pip), 'install', '-q', 'gunicorn'], capture_output=True, text=True, timeout=120)
        elif shutil.which('apt-get'):
            _run_apt_safe(['install', '-y', 'python3-gunicorn'], timeout=120)

    if pg_gunicorn.exists():
        exec_start = f"{pg_gunicorn} --workers 1 --threads 25 --bind 127.0.0.1:5050 pgAdmin4:app"
    elif _has_pg_gunicorn_mod():
        exec_start = f"{pg_python} -m gunicorn --workers 1 --threads 25 --bind 127.0.0.1:5050 pgAdmin4:app"
    elif pg_waitress.exists():
        exec_start = f"{pg_waitress} --listen=127.0.0.1:5050 --threads=25 pgAdmin4:app"
    else:
        exec_start = f"{pg_python} {pg_dir}/web/pgAdmin4.py"

    unit_content = f"""[Unit]
Description=pgAdmin 4 Web Service (W3Panel)
After=network.target postgresql.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory={pg_dir}/web
Environment="SCRIPT_NAME=/pgadmin4"
ExecStart={exec_start}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""
    systemd_dir = Path(os.environ.get('W3PANEL_SYSTEMD_DIR', '/etc/systemd/system'))
    was_running = is_pgadmin4_running()
    _write_privileged_file(systemd_dir / 'pgadmin4.service', unit_content)

    subprocess.run(prefix + ['systemctl', 'daemon-reload'], capture_output=True, timeout=10)
    if was_running:
        start_res = subprocess.run(prefix + ['systemctl', 'restart', 'pgadmin4'], capture_output=True, text=True, timeout=15)
    else:
        start_res = subprocess.run(prefix + ['systemctl', 'enable', '--now', 'pgadmin4'], capture_output=True, text=True, timeout=15)
    if start_res.returncode != 0:
        j_res = subprocess.run(prefix + ['journalctl', '-u', 'pgadmin4', '-n', '15', '--no-pager'], capture_output=True, text=True, timeout=5)
        detail = (start_res.stderr or start_res.stdout or '').strip()
        if j_res.stdout:
            detail = f"{detail}\n{j_res.stdout.strip()}".strip()
        return {'success': False, 'error': detail or 'Failed to start pgadmin4.service'}
    _wait_for_pgadmin4_port()

    web_res = configure_db_admin_webserver()
    if not web_res.get('success'):
        return {'success': False, 'error': web_res.get('error', 'Webserver configuration failed')}

    return {'success': True, 'email': email, 'password': password}


def ensure_pgadmin4_service_ready(admin_email: str = '') -> dict:
    """Repair missing/misconfigured pgadmin4.service and start it if inactive."""
    pg_dir = _get_pgadmin4_dir()
    if not (pg_dir / 'web' / 'pgAdmin4.py').exists():
        return {'success': False, 'error': 'pgAdmin 4 web files not installed.'}

    systemd_dir = Path(os.environ.get('W3PANEL_SYSTEMD_DIR', '/etc/systemd/system'))
    unit_file = systemd_dir / 'pgadmin4.service'
    needs_rewrite = not unit_file.exists()
    if not needs_rewrite:
        try:
            unit_txt = unit_file.read_text(errors='ignore')
            if '/usr/local/w3panel/' in unit_txt or ('127.0.0.1:5050' not in unit_txt and 'pgAdmin4.py' not in unit_txt):
                needs_rewrite = True
            elif not os.environ.get('W3PANEL_PGADMIN4_DIR') and 'pgAdmin4.py' in unit_txt:
                needs_rewrite = True
        except Exception:
            needs_rewrite = True

    if not needs_rewrite:
        cfg_local = pg_dir / 'web' / 'config_local.py'
        if cfg_local.exists():
            try:
                cfg_txt = cfg_local.read_text(errors='ignore')
                if 'ENHANCED_COOKIE_PROTECTION' not in cfg_txt or 'PROXY_X_FOR_COUNT' not in cfg_txt:
                    needs_rewrite = True
            except Exception:
                pass

    if needs_rewrite:
        return configure_pgadmin4_runtime(admin_email=admin_email)

    prefix = _priv_prefix()
    if not is_pgadmin4_running():
        res = subprocess.run(prefix + ['systemctl', 'start', 'pgadmin4'], capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            return {'success': False, 'error': res.stderr or res.stdout or 'Failed to start pgadmin4'}
        _wait_for_pgadmin4_port()
    elif not os.environ.get('W3PANEL_PGADMIN4_DIR'):
        # Restart if config_local.py or pgadmin4.service was updated after the active process started
        try:
            pid_res = subprocess.run(
                prefix + ['systemctl', 'show', 'pgadmin4', '-p', 'MainPID', '--value'],
                capture_output=True, text=True, timeout=5,
            )
            pid = (pid_res.stdout or '').strip()
            proc_dir = Path(f'/proc/{pid}') if pid.isdigit() and pid != '0' else None
            cfg_local = pg_dir / 'web' / 'config_local.py'
            if proc_dir and proc_dir.exists() and cfg_local.exists():
                latest_cfg = max(cfg_local.stat().st_mtime, unit_file.stat().st_mtime)
                if latest_cfg > proc_dir.stat().st_mtime:
                    subprocess.run(prefix + ['systemctl', 'restart', 'pgadmin4'], capture_output=True, text=True, timeout=15)
                    _wait_for_pgadmin4_port()
        except Exception:
            pass
    return {'success': True}


def install_pgadmin4(admin_email: str = '', admin_password: str = '') -> dict:
    """Install pgAdmin 4 Web Server Mode behind Gunicorn + Nginx/Apache (requires PostgreSQL)."""
    if not is_postgresql_installed():
        return {'success': False, 'error': 'PostgreSQL must be installed before installing pgAdmin 4.'}

    prefix = _priv_prefix()
    try:
        # Detect OS codename cleanly
        codename = 'noble'
        os_release = Path('/etc/os-release')
        if os_release.exists():
            for line in os_release.read_text(errors='ignore').splitlines():
                if line.startswith('UBUNTU_CODENAME=') or line.startswith('VERSION_CODENAME='):
                    val = line.split('=', 1)[1].strip().strip('"').lower()
                    if re.match(r'^[a-z0-9-]+$', val):
                        codename = val
                        if line.startswith('UBUNTU_CODENAME='):
                            break

        keyring_path = '/etc/apt/keyrings/packages-pgadmin-org.gpg'
        if not Path(keyring_path).exists():
            subprocess.run(prefix + ['mkdir', '-p', '/etc/apt/keyrings'], capture_output=True, timeout=5)
            key_dl = subprocess.run(
                ['curl', '-fsSL', 'https://www.pgadmin.org/static/packages_pgadmin_org.pub'],
                capture_output=True,
                timeout=30,
            )
            if key_dl.returncode != 0 or not key_dl.stdout:
                return {'success': False, 'error': 'Failed to download pgAdmin GPG signing key.'}
            gpg_res = subprocess.run(
                prefix + ['gpg', '--dearmor', '--yes', '-o', keyring_path],
                input=key_dl.stdout,
                capture_output=True,
                timeout=15,
            )
            if gpg_res.returncode != 0:
                return {'success': False, 'error': 'Failed to install pgAdmin GPG signing key.'}

        sources_dir = Path(os.environ.get('W3PANEL_APT_SOURCES_DIR', '/etc/apt/sources.list.d'))
        stale_sources = sources_dir / 'pgadmin4.sources'
        if stale_sources.exists():
            subprocess.run(prefix + ['rm', '-f', str(stale_sources)], capture_output=True, timeout=5)
        list_content = (
            f"deb [signed-by={keyring_path}] https://ftp.postgresql.org/pub/pgadmin/pgadmin4/apt/{codename} pgadmin4 main\n"
        )
        _write_privileged_file(sources_dir / 'pgadmin4.list', list_content)

        upd_res = _run_apt_safe(['update', '-y'], timeout=120)
        if upd_res.returncode != 0:
            logger.warning(f"apt-get update warning during pgAdmin4 install: {upd_res.stderr}")
        inst_res = _run_apt_safe(['install', '-y', 'pgadmin4-web'], timeout=420)
        if inst_res.returncode != 0:
            return {'success': False, 'error': inst_res.stderr or inst_res.stdout or 'pgadmin4-web installation failed'}

        return configure_pgadmin4_runtime(admin_email=admin_email, admin_password=admin_password)
    except Exception as e:
        logger.error(f"pgAdmin4 install error: {e}")
        return {'success': False, 'error': str(e)}


def uninstall_pgadmin4() -> dict:
    """Stop and remove pgAdmin 4 service/package and refresh webserver dbtools configuration."""
    prefix = _priv_prefix()
    try:
        subprocess.run(prefix + ['systemctl', 'disable', '--now', 'pgadmin4'], capture_output=True, timeout=10)
        unit_file = Path(os.environ.get('W3PANEL_SYSTEMD_DIR', '/etc/systemd/system')) / 'pgadmin4.service'
        if unit_file.exists():
            subprocess.run(prefix + ['rm', '-f', str(unit_file)], capture_output=True, timeout=5)
            subprocess.run(prefix + ['systemctl', 'daemon-reload'], capture_output=True, timeout=10)
        res = _run_apt_safe(['remove', '-y', 'pgadmin4-web'], timeout=180)
        configure_db_admin_webserver()
        if res.returncode != 0:
            return {'success': False, 'error': res.stderr or res.stdout or 'pgAdmin 4 removal failed'}
        return {'success': True}
    except Exception as e:
        return {'success': False, 'error': str(e)}
