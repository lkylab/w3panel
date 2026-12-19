"""
W3Panel v2 — Shared Panel Migrator Utilities
"""
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

SKIP_DB_NAMES = {'mysql', 'information_schema', 'performance_schema', 'sys', 'horde', 'roundcube', 'cyberpanel'}
SUPPORTED_PHP_VERSIONS = {'7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6'}
SUPPORTED_DNS_TYPES = {'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV'}


def is_safe_relpath(rel: str) -> bool:
    """Reject absolute paths, parent traversal, and null bytes."""
    if not rel or '\x00' in rel:
        return False
    p = Path(rel)
    if p.is_absolute():
        return False
    return '..' not in p.parts


def unquote(val: str) -> str:
    """Strip matching surrounding single or double quotes."""
    val = val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def parse_kv_lines(text: str) -> dict[str, str]:
    """Parse KEY=VALUE configuration lines ignoring comments."""
    data = {}
    if not text:
        return data
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        data[k.strip()] = v.strip()
    return data


def map_php_version(raw_php: str, default_php: str = '8.3') -> str:
    """Map panel-specific PHP selector strings (e.g. ea-php82, PHP 8.2) to W3Panel versions."""
    if not raw_php or raw_php.lower() in ('inherit', 'none', 'default'):
        return default_php
    m = re.search(r'(\d+)\.?(\d+)', raw_php)
    if m:
        ver = f'{m.group(1)}.{m.group(2)}'
        if ver in SUPPORTED_PHP_VERSIONS:
            return ver
    return default_php


def extract_app_db_credentials(doc_root: Path) -> list[dict]:
    """Inspect wp-config.php and .env files in a migrated document root for DB credentials."""
    creds = []
    wp_cfg = doc_root / 'wp-config.php'
    if wp_cfg.is_file():
        text = wp_cfg.read_text(errors='replace')

        def _wp_define(key):
            m = re.search(rf"define\s*\(\s*['\"]{key}['\"]\s*,\s*['\"]([^'\"]*)['\"]", text)
            return m.group(1) if m else ''

        db_name = _wp_define('DB_NAME')
        db_user = _wp_define('DB_USER')
        db_pass = _wp_define('DB_PASSWORD')
        if db_name and db_user:
            creds.append({'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass})

    for env_candidate in (doc_root / '.env', doc_root.parent / '.env'):
        if env_candidate.is_file():
            kv = parse_kv_lines(env_candidate.read_text(errors='replace'))
            db_name = unquote(kv.get('DB_DATABASE', ''))
            db_user = unquote(kv.get('DB_USERNAME', ''))
            db_pass = unquote(kv.get('DB_PASSWORD', ''))
            if db_name and db_user:
                creds.append({'db_name': db_name, 'db_user': db_user, 'db_pass': db_pass})
    return creds


def translate_htaccess(htaccess_text: str, ssl_enabled: bool = False) -> tuple[str, list[str], list[str]]:
    """
    Convert common safe Apache/OLS .htaccess directives to Nginx rules and .user.ini lines.
    Returns (nginx_rules_str, user_ini_lines, warnings).
    """
    nginx_blocks: list[str] = []
    user_ini_lines: list[str] = []
    warnings: list[str] = []

    if not htaccess_text:
        return '', [], []

    if ssl_enabled and re.search(r'RewriteCond\s+%\{HTTPS\}\s+(off|!=on)', htaccess_text, re.IGNORECASE):
        nginx_blocks.append(
            '    if ($scheme != "https") {\n'
            '        return 301 https://$host$request_uri;\n'
            '    }'
        )

    custom_rewrites = 0
    for raw_line in htaccess_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue

        m_redir = re.match(r'^Redirect\s+(?:(301|302|permanent|temp)\s+)?(/\S*)\s+(\S+)$', line, re.IGNORECASE)
        if m_redir:
            code_raw = (m_redir.group(1) or '302').lower()
            code = '301' if code_raw in ('301', 'permanent') else '302'
            src_path = m_redir.group(2)
            dst_url = m_redir.group(3)
            if re.match(r'^/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+$', src_path) and not any(c in dst_url for c in ('{', '}', ';', '\n', '\r')):
                nginx_blocks.append(
                    f'    location = {src_path} {{\n'
                    f'        return {code} {dst_url};\n'
                    f'    }}'
                )
            continue

        m_php = re.match(r'^php_(?:value|flag)\s+([A-Za-z0-9_.]+)\s+(.+)$', line, re.IGNORECASE)
        if m_php:
            pkey = m_php.group(1)
            pval = unquote(m_php.group(2))
            if re.match(r'^[A-Za-z0-9_.]+$', pkey) and '\n' not in pval and ';' not in pval:
                user_ini_lines.append(f'{pkey} = {pval}')
            continue

        if re.match(r'^RewriteRule\s+', line, re.IGNORECASE):
            if 'index.php' not in line and 'https://' not in line.lower():
                custom_rewrites += 1

    if custom_rewrites > 0:
        warnings.append(f'Detected {custom_rewrites} custom Apache/OLS RewriteRule directive(s) in .htaccess; review Nginx vhost if custom rewrites are needed.')

    return '\n'.join(nginx_blocks), user_ini_lines, warnings


def comment_htaccess_php_directives(htaccess_text: str) -> tuple[str, bool]:
    """Comment out mod_php-only php_value/php_flag lines so Apache + PHP-FPM does not 500."""
    if not htaccess_text:
        return htaccess_text, False
    new_text, count = re.subn(
        r'^([ \t]*php_(?:value|flag)\s+.+)$',
        r'# [migrated to .user.ini] \1',
        htaccess_text,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    return new_text, count > 0


def rewrite_hardcoded_paths(doc_root: Path, old_paths: list[str], new_path: str) -> int:
    """Update hardcoded old home/doc_root paths in common PHP config files."""
    if not doc_root.is_dir():
        return 0
    updated = 0
    targets = [doc_root / '.user.ini', doc_root / 'php.ini', doc_root / 'wp-config.php', doc_root / 'configuration.php']
    for cfg in targets:
        if not cfg.is_file():
            continue
        try:
            content = cfg.read_text(errors='replace')
            new_content = content
            for old_p in old_paths:
                if old_p and old_p != new_path and old_p in new_content:
                    new_content = new_content.replace(old_p, new_path)
            if new_content != content:
                cfg.write_text(new_content)
                updated += 1
        except Exception:
            pass
    return updated


def apply_mariadb_password_hash(db_user: str, phash: str) -> bool:
    """Apply an existing MySQL password hash (*40HEX...) to MariaDB."""
    if not phash or not re.match(r'^\*[A-Fa-f0-9]{40}$', phash):
        return False
    if not db_user or not re.match(r'^[a-zA-Z0-9_.-]{1,64}$', db_user):
        return False
    from services.database.manager import _has_sudo
    if os.geteuid() != 0 and not _has_sudo():
        return False
    prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
    for sql in (
        f"ALTER USER '{db_user}'@'localhost' IDENTIFIED VIA mysql_native_password USING '{phash}'; FLUSH PRIVILEGES;",
        f"SET PASSWORD FOR '{db_user}'@'localhost' = '{phash}'; FLUSH PRIVILEGES;",
    ):
        try:
            res = subprocess.run(prefix + ['mysql', '-e', sql], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                return True
        except Exception:
            pass
    return False


def ssh_base_cmd(conn: dict) -> tuple[tuple[list[str], list[str]], dict, str | None]:
    """Build safe ssh/scp command prefix, env (for SSHPASS), and optional temp keyfile path."""
    ssh_port = str(int(conn.get('ssh_port') or 22))
    auth_mode = conn.get('ssh_auth_mode', 'password')
    env = os.environ.copy()
    key_file = None

    common_opts = [
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=15',
        '-o', 'BatchMode=no' if auth_mode == 'password' else 'BatchMode=yes',
    ]

    if auth_mode == 'key' and conn.get('ssh_key'):
        tf = tempfile.NamedTemporaryFile('w', suffix='.key', delete=False)
        tf.write(conn['ssh_key'].strip() + '\n')
        tf.close()
        os.chmod(tf.name, 0o600)
        key_file = tf.name
        prefix = ['ssh', '-p', ssh_port, '-i', key_file] + common_opts
        scp_prefix = ['scp', '-P', ssh_port, '-i', key_file] + common_opts
        return (prefix, scp_prefix), env, key_file

    password = conn.get('ssh_password', '')
    if password:
        if not shutil.which('sshpass'):
            raise ValueError('sshpass is required for SSH password authentication. Install sshpass or use an SSH private key.')
        env['SSHPASS'] = password
        prefix = ['sshpass', '-e', 'ssh', '-p', ssh_port] + common_opts
        scp_prefix = ['sshpass', '-e', 'scp', '-P', ssh_port] + common_opts
        return (prefix, scp_prefix), env, None

    prefix = ['ssh', '-p', ssh_port] + common_opts
    scp_prefix = ['scp', '-P', ssh_port] + common_opts
    return (prefix, scp_prefix), env, None


def open_tar_with_zst(archive_path: Path) -> tuple[tarfile.TarFile, Path | None]:
    """
    Open a .tar/.tar.gz/.tgz/.tar.bz2/.tar.xz or .tar.zst archive.
    Returns (TarFile, temp_uncompressed_tar_path_or_None).
    """
    if tarfile.is_tarfile(archive_path):
        return tarfile.open(archive_path, 'r:*'), None

    if archive_path.name.endswith('.zst') or archive_path.name.endswith('.zstd'):
        zstd_bin = shutil.which('zstd') or shutil.which('unzstd')
        if not zstd_bin:
            raise ValueError(f'zstd is required to extract {archive_path.name}. Install the zstd package.')
        tf = tempfile.NamedTemporaryFile(suffix='.tar', delete=False)
        tf_path = Path(tf.name)
        tf.close()
        res = subprocess.run([zstd_bin, '-d', '-f', str(archive_path), '-o', str(tf_path)], capture_output=True, text=True, timeout=180)
        if res.returncode != 0 or not tarfile.is_tarfile(tf_path):
            tf_path.unlink(missing_ok=True)
            raise ValueError(f'Failed to decompress zstd archive {archive_path.name}: {res.stderr.strip()[:200]}')
        return tarfile.open(tf_path, 'r:*'), tf_path

    raise ValueError(f'Unsupported archive format: {archive_path.name}')


def commit_staged_dir(staged_dir: Path, dest_dir: Path, owner: str = '') -> None:
    """Move/copy a staged directory into dest_dir using sudo when dest_dir is root/tenant-owned."""
    from services.webserver.manager import _has_sudo
    if not staged_dir.is_dir():
        return
    if os.geteuid() != 0 and _has_sudo():
        subprocess.run(['sudo', '-n', 'mkdir', '-p', str(dest_dir)], check=True, capture_output=True, timeout=15)
        subprocess.run(['sudo', '-n', 'cp', '-a', f'{staged_dir}/.', f'{dest_dir}/'], check=True, capture_output=True, timeout=120)
        if owner:
            subprocess.run(['sudo', '-n', 'chown', '-R', owner, str(dest_dir)], capture_output=True, timeout=30)
    else:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_res = dest_dir.resolve()
        for item in staged_dir.rglob('*'):
            rel = item.relative_to(staged_dir)
            target = (dest_res / rel).resolve()
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            elif item.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)

