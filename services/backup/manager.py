"""
W3Panel v2 — Comprehensive Backup, Restore, Destinations & Scheduling Engine
Supports full-account & per-website archives (files, MariaDB/PostgreSQL, emails, SSL/DNS),
safe archive inspection & zip-slip/symlink protection, local/SFTP/S3 destinations, and cron retention.
"""
import bz2
import hashlib
import hmac
import json
import logging
import os
import platform
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from django.conf import settings
from django.utils import timezone

from services.database.manager import (
    _validate_db_identifier,
    create_database,
    generate_secure_password,
)
from services.dns.manager import export_zone_file
from services.mail.manager import _get_vmail_base, create_mail_alias, create_mailbox
from services.migrators.common import (
    commit_staged_dir,
    is_safe_relpath,
    open_tar_with_zst,
)
from services.ssl.manager import _get_ssl_dir
from services.webserver.manager import (
    _has_sudo,
    _write_privileged_file,
    create_vhost,
    get_doc_root,
)

logger = logging.getLogger('w3panel.backup')

BACKUP_BASE_DIR = Path('/var/lib/w3panel/backups')
_FORBIDDEN_LOCAL_PREFIXES = (
    '/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/boot',
    '/proc', '/sys', '/dev', '/run', '/root', '/var/log', '/var/spool',
)
_SAFE_HOST_RE = re.compile(r'^[A-Za-z0-9._:-]+$')
_SAFE_USER_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_SAFE_NAME_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_SAFE_S3_BUCKET_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$')
_SAFE_S3_REGION_RE = re.compile(r'^[A-Za-z0-9-]{1,64}$')
_S3_TYPES = ('s3', 's3_compatible')
_RESTIC_REPO_NAME = 'w3panel-restic'


def get_backup_base_dir() -> Path:
    """Return backup root directory, honoring W3PANEL_BACKUP_DIR."""
    env_dir = os.environ.get('W3PANEL_BACKUP_DIR', '').strip()
    target = Path(env_dir) if env_dir else BACKUP_BASE_DIR
    try:
        target.mkdir(parents=True, exist_ok=True)
        return target
    except PermissionError:
        if not env_dir and _has_sudo() and os.geteuid() != 0:
            subprocess.run(['sudo', '-n', 'mkdir', '-p', str(target)], capture_output=True, timeout=10)
            return target
        fallback = Path('/tmp/w3panel/backups')
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_cron_dir() -> Path:
    """Return cron.d directory, honoring W3PANEL_CRON_DIR."""
    return Path(os.environ.get('W3PANEL_CRON_DIR', '/etc/cron.d'))


def is_safe_local_backup_dir(path_str: str) -> tuple[bool, str]:
    """Validate that a local backup destination path is safe and outside OS system dirs."""
    raw = (path_str or '').strip()
    if not raw or '\x00' in raw or '\n' in raw or '\r' in raw:
        return False, 'Backup path cannot be empty or contain control characters.'
    if not raw.startswith('/'):
        return False, 'Local backup path must be an absolute path starting with /.'
    p = Path(raw)
    if '..' in p.parts:
        return False, 'Parent directory traversal (..) is not permitted.'
    resolved = os.path.normpath(raw)
    if resolved == '/':
        return False, 'Root directory (/) is not allowed as a backup destination.'
    for prefix in _FORBIDDEN_LOCAL_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + '/'):
            return False, f'System directory {prefix} is not allowed as a backup destination.'
    return True, resolved


def _is_safe_remote_path(path_str: str) -> bool:
    raw = (path_str or '').strip()
    if not raw or any(ch in raw for ch in ('\x00', '\n', '\r')):
        return False
    p = Path(raw)
    return '..' not in p.parts


def _priv_prefix() -> list[str] | None:
    if os.geteuid() == 0:
        return []
    if _has_sudo():
        return ['sudo', '-n']
    return None


def _copy_tree_no_symlinks(src: Path, dst: Path) -> int:
    """Copy directory tree into dst, skipping symlinks to avoid arbitrary-file disclosure."""
    if not src.exists():
        return 0
    copied = 0
    try:
        src_resolved = src.resolve()
        dst.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src, followlinks=False):
            rel_root = Path(root).relative_to(src)
            # Filter out symlinked directories cleanly
            safe_dirs = []
            for d in dirs:
                dp = Path(root) / d
                if dp.is_symlink():
                    continue
                safe_dirs.append(d)
                (dst / rel_root / d).mkdir(parents=True, exist_ok=True)
            dirs[:] = safe_dirs

            for fname in files:
                fp = Path(root) / fname
                if fp.is_symlink() or not fp.is_file():
                    continue
                try:
                    target_fp = dst / rel_root / fname
                    target_fp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fp, target_fp)
                    copied += 1
                except PermissionError:
                    pass
        _ = src_resolved
        return copied
    except PermissionError:
        prefix = _priv_prefix()
        if prefix is None:
            return 0
        # Stage via privileged copy to a temp dir, then re-walk skipping symlinks
        with tempfile.TemporaryDirectory() as priv_tmp:
            priv_stage = Path(priv_tmp) / 'stage'
            res = subprocess.run(
                prefix + ['cp', '-r', '--no-dereference', str(src), str(priv_stage)],
                capture_output=True, text=True, timeout=120,
            )
            if res.returncode == 0 and priv_stage.is_dir():
                if os.geteuid() != 0:
                    subprocess.run(
                        prefix + ['chmod', '-R', 'a+rX', str(priv_stage)],
                        capture_output=True, timeout=60,
                    )
                return _copy_tree_no_symlinks(priv_stage, dst)
        return 0


def _read_file_safe(path: Path) -> bytes | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return path.read_bytes()
    except PermissionError:
        prefix = _priv_prefix()
        if prefix is None:
            return None
        res = subprocess.run(prefix + ['cat', str(path)], capture_output=True, timeout=10)
        if res.returncode == 0:
            return res.stdout
    except Exception:
        return None
    return None


def _dump_database(db_obj, out_file: Path) -> tuple[bool, str]:
    """Dump MariaDB or PostgreSQL database to SQL file without CLI-exposed credentials."""
    try:
        db_name = _validate_db_identifier(db_obj.name, 'database name')
    except ValueError as e:
        return False, str(e)

    prefix = _priv_prefix() or []
    out_file.parent.mkdir(parents=True, exist_ok=True)

    if db_obj.db_type == 'postgresql':
        if os.geteuid() == 0:
            cmd = ['su', '-s', '/bin/sh', 'postgres', '-c', f'pg_dump {shlex_quote(db_name)}']
        elif prefix:
            cmd = prefix + ['-u', 'postgres', 'pg_dump', db_name]
        else:
            cmd = ['pg_dump', db_name]
    else:
        cmd = prefix + ['mysqldump', '--single-transaction', '--routines', '--triggers', db_name]

    try:
        with open(out_file, 'wb') as fh:
            res = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, timeout=180)
        if res.returncode == 0:
            return True, ''
        err = (res.stderr or b'').decode('utf-8', errors='replace').strip()[:200]
        out_file.unlink(missing_ok=True)
        return False, err or f'Exit code {res.returncode}'
    except FileNotFoundError as e:
        out_file.unlink(missing_ok=True)
        return False, f'Dump tool unavailable: {e.filename}'
    except Exception as e:
        out_file.unlink(missing_ok=True)
        return False, str(e)


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


def _import_database_sql(db_name: str, db_type: str, sql_path: Path) -> tuple[bool, str]:
    """Import an SQL dump file safely via stdin."""
    try:
        safe_name = _validate_db_identifier(db_name, 'database name')
    except ValueError as e:
        return False, str(e)

    if not sql_path.is_file():
        return False, f'SQL dump missing: {sql_path.name}'

    prefix = _priv_prefix() or []
    if db_type == 'postgresql':
        if prefix:
            cmd = prefix + ['-u', 'postgres', 'psql', '-v', 'ON_ERROR_STOP=0', safe_name]
        else:
            cmd = ['psql', '-v', 'ON_ERROR_STOP=0', safe_name]
    else:
        cmd = prefix + ['mysql', safe_name]

    try:
        with open(sql_path, 'rb') as fh:
            res = subprocess.run(cmd, stdin=fh, capture_output=True, timeout=300)
        if res.returncode == 0:
            return True, ''
        err = (res.stderr or b'').decode('utf-8', errors='replace').strip()[:200]
        return False, err or f'Exit code {res.returncode}'
    except FileNotFoundError as e:
        return False, f'SQL client unavailable: {e.filename}'
    except Exception as e:
        return False, str(e)


def _sftp_quote(val: str) -> str:
    return '"' + val.replace('\\', '\\\\').replace('"', '\\"') + '"'


def _prepare_sftp_invocation(destination, batch_commands: list[str]) -> tuple[list[str], dict, list[Path]]:
    """Build safe list-form sftp command using SSHPASS env or 0600 temp key + batch file."""
    host = (destination.sftp_host or '').strip()
    user = (destination.sftp_user or '').strip()
    port = int(destination.sftp_port or 22)

    if not host or not _SAFE_HOST_RE.match(host):
        raise ValueError('Invalid SFTP hostname.')
    if not user or not _SAFE_USER_RE.match(user):
        raise ValueError('Invalid SFTP username.')
    if not (1 <= port <= 65535):
        raise ValueError('Invalid SFTP port.')

    cleanup_paths: list[Path] = []
    env = os.environ.copy()

    bf = tempfile.NamedTemporaryFile('w', suffix='.sftp', delete=False)
    bf.write('\n'.join(batch_commands) + '\n')
    bf.close()
    os.chmod(bf.name, 0o600)
    cleanup_paths.append(Path(bf.name))

    opts = [
        '-P', str(port),
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=15',
        '-b', bf.name,
    ]

    key_text = (destination.sftp_private_key or '').strip()
    password = destination.sftp_password or ''

    if key_text:
        kf = tempfile.NamedTemporaryFile('w', suffix='.key', delete=False)
        kf.write(key_text + '\n')
        kf.close()
        os.chmod(kf.name, 0o600)
        cleanup_paths.append(Path(kf.name))
        cmd = ['sftp', '-i', kf.name, '-o', 'BatchMode=yes'] + opts + [f'{user}@{host}']
        return cmd, env, cleanup_paths

    if password:
        if not shutil.which('sshpass'):
            raise ValueError('sshpass is required for SFTP password authentication.')
        env['SSHPASS'] = password
        cmd = ['sshpass', '-e', 'sftp', '-o', 'BatchMode=no'] + opts + [f'{user}@{host}']
        return cmd, env, cleanup_paths

    cmd = ['sftp', '-o', 'BatchMode=yes'] + opts + [f'{user}@{host}']
    return cmd, env, cleanup_paths


def _run_sftp_batch(destination, batch_commands: list[str], timeout: int = 120) -> tuple[bool, str]:
    cleanup_paths: list[Path] = []
    try:
        cmd, env, cleanup_paths = _prepare_sftp_invocation(destination, batch_commands)
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
        if res.returncode == 0:
            return True, (res.stdout or 'Connected').strip()[:200]
        err = (res.stderr or res.stdout or f'Exit {res.returncode}').strip()[:250]
        return False, err
    except Exception as e:
        return False, str(e)
    finally:
        for p in cleanup_paths:
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass


def test_sftp_destination(destination) -> dict:
    """Verify SFTP connectivity and write/list access to remote directory."""
    remote_dir = (destination.sftp_path or '/backups').strip() or '/backups'
    if not _is_safe_remote_path(remote_dir):
        destination.last_tested_at = timezone.now()
        destination.last_status = 'Failed: invalid remote path'
        destination.save(update_fields=['last_tested_at', 'last_status'])
        return {'success': False, 'message': 'Invalid remote SFTP path.'}

    batch = [
        f'-mkdir {_sftp_quote(remote_dir)}',
        f'cd {_sftp_quote(remote_dir)}',
        'pwd',
    ]
    ok, msg = _run_sftp_batch(destination, batch, timeout=25)
    destination.last_tested_at = timezone.now()
    destination.last_status = 'OK' if ok else f'Failed: {msg[:50]}'
    destination.save(update_fields=['last_tested_at', 'last_status'])
    return {'success': ok, 'message': msg or ('SFTP connection successful' if ok else 'Connection failed')}


def upload_to_sftp(destination, local_file: Path, remote_filename: str) -> str:
    """Upload a local archive to an SFTP destination and return the remote path."""
    remote_dir = (destination.sftp_path or '/backups').strip().rstrip('/') or '/backups'
    if not _is_safe_remote_path(remote_dir) or not _SAFE_NAME_RE.match(remote_filename):
        raise ValueError('Unsafe remote path or filename for SFTP upload.')
    remote_full = f'{remote_dir}/{remote_filename}'
    batch = [
        f'-mkdir {_sftp_quote(remote_dir)}',
        f'cd {_sftp_quote(remote_dir)}',
        f'put {_sftp_quote(str(local_file))} {_sftp_quote(remote_filename)}',
    ]
    ok, msg = _run_sftp_batch(destination, batch, timeout=300)
    if not ok:
        raise RuntimeError(f'SFTP upload failed: {msg}')
    return remote_full


def download_from_sftp(destination, remote_path: str, local_dest: Path) -> Path:
    """Download a backup archive from an SFTP destination into local_dest."""
    if not _is_safe_remote_path(remote_path):
        raise ValueError('Unsafe remote SFTP path.')
    local_dest.parent.mkdir(parents=True, exist_ok=True)
    batch = [f'get {_sftp_quote(remote_path)} {_sftp_quote(str(local_dest))}']
    ok, msg = _run_sftp_batch(destination, batch, timeout=300)
    if not ok or not local_dest.is_file():
        raise RuntimeError(f'SFTP download failed: {msg}')
    return local_dest


def delete_from_sftp(destination, remote_path: str) -> bool:
    """Delete an archive from an SFTP destination."""
    if not _is_safe_remote_path(remote_path):
        return False
    batch = [f'-rm {_sftp_quote(remote_path)}']
    ok, _ = _run_sftp_batch(destination, batch, timeout=30)
    return ok


def _validate_s3_fields(destination) -> dict:
    """Validate S3 destination settings without network access and return client options."""
    dest_type = (destination.dest_type or '').strip()
    if dest_type not in _S3_TYPES:
        raise ValueError('Invalid S3 destination type.')

    bucket = (destination.s3_bucket or '').strip()
    if not bucket or not _SAFE_S3_BUCKET_RE.match(bucket) or '..' in bucket:
        raise ValueError('Invalid S3 bucket name.')

    region = (destination.s3_region or '').strip() or 'us-east-1'
    if not _SAFE_S3_REGION_RE.match(region):
        raise ValueError('Invalid S3 region.')

    prefix = (destination.s3_prefix or '').strip().strip('/')
    if prefix and (len(prefix) > 400 or not _is_safe_remote_path(prefix)):
        raise ValueError('Invalid S3 prefix.')

    endpoint = (destination.s3_endpoint or '').strip().rstrip('/')
    parsed = urlparse(endpoint) if endpoint else None
    if dest_type == 's3_compatible':
        if not endpoint:
            raise ValueError('Endpoint URL is required for S3-compatible storage.')
        if (parsed.scheme not in ('http', 'https') or not parsed.netloc
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or any(ch in endpoint for ch in ('\x00', '\n', '\r', ' ', '\t'))):
            raise ValueError('Invalid S3-compatible endpoint URL.')
    elif endpoint and (parsed.scheme != 'https' or not parsed.netloc
                       or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError('Invalid S3 endpoint URL; use an https:// URL.')

    access_key = (destination.s3_access_key or '').strip()
    secret_key = destination.s3_secret_key or ''
    if access_key or secret_key:
        if not access_key or not secret_key:
            raise ValueError('Both S3 access key and secret key are required.')
    elif dest_type == 's3_compatible':
        raise ValueError('S3-compatible storage requires an access key and secret key.')

    client_kwargs = {'region_name': region}
    if access_key:
        # Credentials stay in-process; never expose them in subprocess arguments.
        client_kwargs['aws_access_key_id'] = access_key
        client_kwargs['aws_secret_access_key'] = secret_key
    if endpoint:
        client_kwargs['endpoint_url'] = endpoint
    return {
        'bucket': bucket,
        'prefix': prefix,
        'client_kwargs': client_kwargs,
        'path_style': dest_type == 's3_compatible',
    }


def validate_s3_destination(destination) -> tuple[bool, str]:
    """Return whether an S3 destination's stored settings are valid."""
    try:
        _validate_s3_fields(destination)
        return True, ''
    except ValueError as e:
        return False, str(e)


def _s3_client(destination):
    """Build a boto3 S3 client with in-process credentials (lazy import keeps S3 optional)."""
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise RuntimeError('boto3 is required for S3 backup destinations (see requirements.txt).') from exc

    cfg = _validate_s3_fields(destination)
    config_kwargs = {'signature_version': 's3v4', 'retries': {'max_attempts': 3}}
    if cfg['path_style']:
        config_kwargs['s3'] = {'addressing_style': 'path'}
    return boto3.client('s3', config=Config(**config_kwargs), **cfg['client_kwargs'])


def _s3_object_key(destination, filename: str) -> str:
    """Build a validated S3 object key from the destination prefix and an archive filename."""
    prefix = (destination.s3_prefix or '').strip().strip('/')
    name = (filename or '').strip().strip('/')
    if not _SAFE_NAME_RE.match(name):
        raise ValueError('Unsafe S3 object name.')
    key = f'{prefix}/{name}' if prefix else name
    if not _is_safe_remote_path(key):
        raise ValueError('Unsafe S3 object key.')
    return key


def _s3_error(exc) -> str:
    return (str(exc) or exc.__class__.__name__).strip()[:250]


def test_s3_destination(destination) -> dict:
    """Verify S3 bucket access by writing and removing a small probe object."""
    try:
        cfg = _validate_s3_fields(destination)
        client = _s3_client(destination)
        probe = f'w3panel_test_{datetime.now().strftime("%Y%m%d%H%M%S")}_{os.getpid()}'
        key = _s3_object_key(destination, probe)
        client.head_bucket(Bucket=cfg['bucket'])
        client.put_object(Bucket=cfg['bucket'], Key=key, Body=b'w3panel-s3-test')
        client.delete_object(Bucket=cfg['bucket'], Key=key)
        ok, msg = True, 'S3 connection successful'
    except Exception as e:
        ok, msg = False, _s3_error(e)
    destination.last_tested_at = timezone.now()
    destination.last_status = 'OK' if ok else f'Failed: {msg[:50]}'
    destination.save(update_fields=['last_tested_at', 'last_status'])
    return {'success': ok, 'message': msg}


def upload_to_s3(destination, local_file: Path, remote_filename: str) -> str:
    """Upload a local archive to an S3 bucket and return the stored object key."""
    cfg = _validate_s3_fields(destination)
    key = _s3_object_key(destination, remote_filename)
    try:
        _s3_client(destination).upload_file(str(local_file), cfg['bucket'], key)
    except Exception as e:
        raise RuntimeError(f'S3 upload failed: {_s3_error(e)}') from e
    return key


def download_from_s3(destination, remote_path: str, local_dest: Path) -> Path:
    """Download an S3 object into local_dest and return the local path."""
    cfg = _validate_s3_fields(destination)
    key = (remote_path or '').strip().lstrip('/')
    if not key or not _is_safe_remote_path(key):
        raise ValueError('Unsafe S3 object key.')
    local_dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        _s3_client(destination).download_file(cfg['bucket'], key, str(local_dest))
    except Exception as e:
        raise RuntimeError(f'S3 download failed: {_s3_error(e)}') from e
    if not local_dest.is_file():
        raise RuntimeError('S3 download failed: no file was written.')
    return local_dest


def delete_from_s3(destination, remote_path: str) -> bool:
    """Delete an object from an S3 bucket."""
    cfg = _validate_s3_fields(destination)
    key = (remote_path or '').strip().lstrip('/')
    if not key or not _is_safe_remote_path(key):
        return False
    try:
        _s3_client(destination).delete_object(Bucket=cfg['bucket'], Key=key)
        return True
    except Exception as e:
        logger.error('S3 delete failed for %s: %s', key, _s3_error(e))
        return False


def _restic_repo_location(destination, user) -> tuple[str, str]:
    """Return (Restic repository URL, password derivation key) for a backup destination."""
    if destination is None:
        return str(get_backup_base_dir() / user.username / _RESTIC_REPO_NAME), f'local:{user.username}'
    if destination.dest_type == 'local':
        ok, safe_or_err = is_safe_local_backup_dir(destination.local_path)
        if not ok:
            raise ValueError(safe_or_err)
        return str(Path(safe_or_err) / user.username / _RESTIC_REPO_NAME), f'local:{destination.id}:{user.username}'
    if destination.dest_type == 'sftp':
        host = (destination.sftp_host or '').strip()
        remote_user = (destination.sftp_user or '').strip()
        port = int(destination.sftp_port or 22)
        if not host or not _SAFE_HOST_RE.match(host):
            raise ValueError('Invalid SFTP hostname for Restic.')
        if not remote_user or not _SAFE_USER_RE.match(remote_user):
            raise ValueError('Invalid SFTP username for Restic.')
        if not (1 <= port <= 65535):
            raise ValueError('Invalid SFTP port for Restic.')
        remote_dir = (destination.sftp_path or '/backups').strip().rstrip('/') or '/backups'
        if not remote_dir.startswith('/') or not _is_safe_remote_path(remote_dir):
            raise ValueError('SFTP Restic repository path must be an absolute safe path.')
        abs_rel = remote_dir.lstrip('/')
        repo_path = f'{abs_rel}/{_RESTIC_REPO_NAME}' if abs_rel else _RESTIC_REPO_NAME
        repo = f'sftp://{remote_user}@{host}:{port}//{repo_path}'
        return repo, f'sftp:{destination.id}'
    if destination.dest_type in _S3_TYPES:
        cfg = _validate_s3_fields(destination)
        bucket = cfg['bucket']
        region = cfg['client_kwargs']['region_name']
        prefix = cfg['prefix']
        repo_subpath = f'{prefix}/{_RESTIC_REPO_NAME}' if prefix else _RESTIC_REPO_NAME
        if destination.dest_type == 's3':
            return f's3:s3.{region}.amazonaws.com/{bucket}/{repo_subpath}', f's3:{destination.id}'
        endpoint = cfg['client_kwargs']['endpoint_url']
        return f's3:{endpoint}/{bucket}/{repo_subpath}', f's3:{destination.id}'
    raise ValueError('Unsupported Restic destination type.')


def _resolve_restic_password(destination, user, password_key: str) -> str:
    """Resolve or persist a unique repository passphrase independent of SECRET_KEY."""
    if destination is not None:
        custom = (getattr(destination, 'restic_password', '') or '').strip()
        if custom:
            return custom
        if getattr(destination, 'pk', None):
            generated = secrets.token_urlsafe(32)
            destination.restic_password = generated
            destination.save(update_fields=['restic_password'])
            return generated
    else:
        try:
            from packages.core.models import SystemSetting
            key = f'restic_local_key:{user.username}'
            stored = SystemSetting.get(key, '').strip()
            if not stored:
                stored = secrets.token_urlsafe(32)
                SystemSetting.set(key, stored, description='Restic local repository key')
            return stored
        except Exception:
            pass

    return hmac.new(
        settings.SECRET_KEY.encode('utf-8'),
        f'w3panel-restic:{password_key}'.encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()


def _restic_repo_config(destination, user) -> dict:
    """Build a non-interactive Restic invocation; secrets stay in 0600 files or env."""
    repo, password_key = _restic_repo_location(destination, user)
    env = os.environ.copy()
    env.pop('RESTIC_PASSWORD', None)
    env.pop('RESTIC_PASSWORD_COMMAND', None)
    env.pop('RESTIC_REPOSITORY', None)
    options: list[str] = []
    cleanup: list[Path] = []

    if destination is not None and destination.dest_type == 'sftp':
        key_text = (destination.sftp_private_key or '').strip()
        password = destination.sftp_password or ''
        host = (destination.sftp_host or '').strip()
        remote_user = (destination.sftp_user or '').strip()
        port = int(destination.sftp_port or 22)
        if key_text:
            kf = tempfile.NamedTemporaryFile('w', suffix='.key', delete=False)
            kf.write(key_text + '\n')
            kf.close()
            os.chmod(kf.name, 0o600)
            cleanup.append(Path(kf.name))
            options += ['-o', f'sftp.args=-i {kf.name} -o StrictHostKeyChecking=accept-new '
                              '-o ConnectTimeout=15 -o ServerAliveInterval=60']
        elif password:
            if not shutil.which('sshpass'):
                raise ValueError('sshpass is required for Restic SFTP password authentication.')
            env['SSHPASS'] = password
            target = shlex_quote(f'{remote_user}@{host}')
            options += ['-o', (
                f'sftp.command=sshpass -e ssh -p {port} -o StrictHostKeyChecking=accept-new '
                f'-o ConnectTimeout=15 -o ServerAliveInterval=60 {target} -s sftp'
            )]
    elif destination is not None and destination.dest_type == 's3_compatible':
        options += ['-o', 's3.bucket-lookup=path']
    if destination is not None and destination.dest_type in _S3_TYPES:
        cfg = _validate_s3_fields(destination)
        env['AWS_DEFAULT_REGION'] = cfg['client_kwargs']['region_name']
        if cfg['client_kwargs'].get('aws_access_key_id'):
            env['AWS_ACCESS_KEY_ID'] = cfg['client_kwargs']['aws_access_key_id']
            env['AWS_SECRET_ACCESS_KEY'] = cfg['client_kwargs']['aws_secret_access_key']

    repo_pw = _resolve_restic_password(destination, user, password_key)
    pf = tempfile.NamedTemporaryFile('w', suffix='.pw', delete=False)
    pf.write(repo_pw + '\n')
    pf.close()
    os.chmod(pf.name, 0o600)
    cleanup.append(Path(pf.name))
    env['RESTIC_PASSWORD_FILE'] = pf.name
    env['RESTIC_CACHE_DIR'] = str(get_backup_base_dir() / '.restic-cache')
    return {'repo': repo, 'env': env, 'options': options, 'cleanup': cleanup}


def _install_restic_binary(install_dir: Path) -> str:
    """Download a checksum-verified official restic binary into a user-owned directory."""
    version = os.environ.get('W3PANEL_RESTIC_VERSION', '0.20.0').strip().lstrip('v')
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise RuntimeError('Invalid W3PANEL_RESTIC_VERSION; use a version like 0.20.0.')
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(
        platform.machine().lower()
    )
    if not arch:
        raise RuntimeError(f'No official restic binary for architecture {platform.machine()}.')

    asset = f'restic_{version}_linux_{arch}.bz2'
    base_url = f'https://github.com/restic/restic/releases/download/v{version}'

    def fetch(url: str, timeout: int) -> bytes:
        req = Request(url, headers={'User-Agent': 'w3panel-backup/1.0'})
        with urlopen(req, timeout=timeout) as response:
            return response.read()

    try:
        sums = fetch(f'{base_url}/SHA256SUMS', 30).decode('utf-8', errors='replace')
        expected = ''
        for line in sums.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip('*') == asset:
                expected = parts[0].lower()
                break
        if not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise RuntimeError(f'No SHA256 checksum found for {asset}.')
        payload = fetch(f'{base_url}/{asset}', 180)
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f'Could not download restic {version}: {e}') from e

    if hashlib.sha256(payload).hexdigest() != expected:
        raise RuntimeError('Restic download checksum mismatch; installation aborted.')
    try:
        binary = bz2.decompress(payload)
    except OSError as e:
        raise RuntimeError(f'Could not decompress restic download: {e}') from e
    if not binary.startswith(b'\x7fELF'):
        raise RuntimeError('Downloaded restic binary is not a valid ELF executable.')

    try:
        install_dir.mkdir(parents=True, exist_ok=True)
        tmp_file = install_dir / f'.restic-{os.getpid()}.tmp'
        tmp_file.write_bytes(binary)
        os.chmod(tmp_file, 0o755)
        target = install_dir / 'restic'
        os.replace(tmp_file, target)
    except OSError as e:
        raise RuntimeError(f'Could not install restic binary: {e}') from e
    logger.info('Installed restic %s at %s', version, target)
    return str(target)


def _restic_binary() -> str:
    """Find restic, auto-downloading a verified binary into a user-owned dir if missing."""
    override = os.environ.get('W3PANEL_RESTIC_BIN', '').strip()
    if override:
        candidate = Path(override)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        raise RuntimeError('W3PANEL_RESTIC_BIN does not point to an executable restic binary.')

    binary = shutil.which('restic')
    if binary:
        return binary

    install_dir = os.environ.get('W3PANEL_RESTIC_DIR', '').strip()
    if not install_dir:
        for candidate in (
            Path.home() / '.local' / 'bin' / 'restic',
            Path(__file__).resolve().parents[2] / 'venv' / 'bin' / 'restic',
        ):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
        install_dir = str(Path.home() / '.local' / 'bin')
    return _install_restic_binary(Path(install_dir))


def _restic_error(err: str, out: str) -> str:
    return (err or out or 'Restic command failed').strip()[:250]


def _run_restic(args, destination, user, timeout: int = 900) -> tuple[int, str, str]:
    """Run a Restic command in list form; return (returncode, stdout, stderr)."""
    cfg = _restic_repo_config(destination, user)
    base_cmd = [_restic_binary(), '-r', cfg['repo']] + cfg['options'] + list(args)
    if os.geteuid() != 0 and _has_sudo() and args and args[0] in ('backup', 'restore'):
        preserve = 'RESTIC_PASSWORD_FILE,RESTIC_CACHE_DIR,AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_DEFAULT_REGION,SSHPASS'
        cmd = ['sudo', '-n', f'--preserve-env={preserve}'] + base_cmd
    else:
        cmd = base_cmd
    try:
        res = subprocess.run(cmd, env=cfg['env'], capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or '').strip(), (res.stderr or '').strip()
    except Exception as e:
        return 1, '', str(e)
    finally:
        for p in cfg['cleanup']:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


def _restic_ensure_repo(destination, user) -> None:
    rc, _, _ = _run_restic(['cat', 'config'], destination, user, timeout=60)
    if rc == 0:
        return
    rc, out, err = _run_restic(['init'], destination, user, timeout=120)
    if rc != 0:
        raise RuntimeError(f'Restic repository init failed: {_restic_error(err, out)}')


def _backup_to_restic(destination, user, paths: list[str] | Path, scope: str) -> tuple[str, str, int]:
    """Create a deduplicated Restic snapshot of one or more paths; return (snapshot id, repo, bytes added)."""
    _restic_ensure_repo(destination, user)
    target_paths = [str(paths)] if isinstance(paths, (str, Path)) else [str(p) for p in paths if str(p)]
    rc, out, err = _run_restic(
        [
            'backup', '--group-by', 'host', '-H', user.username,
            '--tag', 'w3panel', '--tag', scope, '--json',
        ] + target_paths,
        destination,
        user,
        timeout=1800,
    )
    if rc != 0:
        raise RuntimeError(f'Restic backup failed: {_restic_error(err, out)}')
    snapshot_id = ''
    data_added = 0
    for line in out.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, TypeError):
            continue
        if item.get('message_type') == 'summary':
            snapshot_id = str(item.get('snapshot_id') or '')
            try:
                data_added = int(item.get('data_added') or 0)
            except (TypeError, ValueError):
                data_added = 0
            break
    if not snapshot_id:
        raise RuntimeError('Restic backup returned no snapshot ID.')
    repo, _ = _restic_repo_location(destination, user)
    return snapshot_id, repo, data_added


def _restic_restore(
    destination,
    user,
    snapshot_id: str,
    target: Path,
    include_paths: list[str] | None = None,
) -> Path:
    if not snapshot_id or not _SAFE_NAME_RE.match(snapshot_id):
        raise ValueError('Invalid Restic snapshot ID.')
    target.mkdir(parents=True, exist_ok=True)
    args = ['restore', snapshot_id, '--target', str(target)]
    for inc in (include_paths or []):
        if inc:
            args.extend(['--include', inc])
    rc, out, err = _run_restic(args, destination, user)
    if rc != 0:
        raise RuntimeError(f'Restic restore failed: {_restic_error(err, out)}')
    return target


def _restic_forget_batch(destination, user, snapshot_ids: list[str]) -> bool:
    """Forget one or more snapshots in a single pass and prune unreferenced packs."""
    valid_ids = [sid for sid in snapshot_ids if sid and _SAFE_NAME_RE.match(sid)]
    if not valid_ids:
        return False
    rc, out, err = _run_restic(['forget'] + valid_ids + ['--prune'], destination, user)
    if rc != 0:
        logger.error('Restic forget failed for %s: %s', ','.join(valid_ids), _restic_error(err, out))
        return False
    return True


def _restic_forget(destination, user, snapshot_id: str) -> bool:
    return _restic_forget_batch(destination, user, [snapshot_id])


def _find_restic_tree_root(target: Path) -> Path:
    """Locate the restored directory containing the W3Panel manifest."""
    if (target / 'w3panel_backup.json').is_file():
        return target
    for root, _dirs, files in os.walk(target, followlinks=False):
        if 'w3panel_backup.json' in files and not Path(root).is_symlink():
            return Path(root)
    return target


def _restored_abs_path(restore_root: Path, orig_abs: str) -> Path | None:
    """Resolve an original absolute path inside a restic --target extraction root safely."""
    rel = (orig_abs or '').lstrip('/')
    if not rel or not is_safe_relpath(rel):
        return None
    cand = (restore_root / rel).resolve()
    root_res = restore_root.resolve()
    if cand != root_res and root_res not in cand.parents:
        return None
    return cand


def _pack_restic_restore_as_archive(restore_root: Path, manifest: dict, out_file: Path) -> None:
    """Pack a restored Restic snapshot (direct-path or staged layout) into standard tar.gz."""
    tree_root = _find_restic_tree_root(restore_root)
    restic_paths = manifest.get('restic_paths') or {}

    with tempfile.TemporaryDirectory() as pack_tmp:
        pack_dir = Path(pack_tmp)
        meta_file = tree_root / 'w3panel_backup.json'
        if meta_file.is_file():
            shutil.copy2(meta_file, pack_dir / 'w3panel_backup.json')
        else:
            (pack_dir / 'w3panel_backup.json').write_text(json.dumps(manifest, indent=2))

        for sec in ('databases', 'ssl'):
            sec_src = tree_root / sec
            if sec_src.is_dir():
                _copy_tree_no_symlinks(sec_src, pack_dir / sec)

        # Files section: support both direct doc_root capture and legacy staged files/
        sites_map = restic_paths.get('sites') or {}
        if (tree_root / 'files').is_dir():
            _copy_tree_no_symlinks(tree_root / 'files', pack_dir / 'files')
        elif sites_map:
            for domain, orig_doc in sites_map.items():
                src = _restored_abs_path(restore_root, orig_doc)
                if src and src.is_dir():
                    _copy_tree_no_symlinks(src, pack_dir / 'files' / domain)

        # Vmail section: support both direct maildir capture and legacy staged vmail/
        maildirs_map = restic_paths.get('maildirs') or {}
        if (tree_root / 'vmail').is_dir():
            _copy_tree_no_symlinks(tree_root / 'vmail', pack_dir / 'vmail')
        elif maildirs_map:
            for email, orig_maildir in maildirs_map.items():
                if '@' not in email:
                    continue
                local_part, dom = email.split('@', 1)
                src = _restored_abs_path(restore_root, orig_maildir)
                if src and src.is_dir():
                    _copy_tree_no_symlinks(src, pack_dir / 'vmail' / dom / local_part)

        with tarfile.open(out_file, 'w:gz') as tar:
            tar.add(pack_dir / 'w3panel_backup.json', arcname='w3panel_backup.json')
            for section in ('files', 'databases', 'vmail', 'ssl'):
                sec_dir = pack_dir / section
                if sec_dir.exists():
                    tar.add(sec_dir, arcname=section)


def _pack_stage_as_archive(stage_root: Path, out_file: Path) -> None:
    """Pack a staged/restored tree into the standard W3Panel tar.gz layout."""
    with tarfile.open(out_file, 'w:gz') as tar:
        manifest_file = stage_root / 'w3panel_backup.json'
        if manifest_file.is_file():
            tar.add(manifest_file, arcname='w3panel_backup.json')
        for section in ('files', 'databases', 'vmail', 'ssl'):
            sec_dir = stage_root / section
            if sec_dir.is_dir():
                tar.add(sec_dir, arcname=section)


def manifest_from_backup_record(backup_obj) -> dict:
    """Return a display-ready manifest from a Backup record without touching its archive."""
    try:
        manifest = json.loads(backup_obj.manifest_json or '{}')
    except (ValueError, TypeError):
        manifest = {}
    for key in ('websites', 'databases', 'mailboxes', 'forwarders', 'dns_records', 'ssl_certs', 'warnings'):
        manifest.setdefault(key, [])
    manifest.setdefault('format', 'w3panel-backup-v1')
    manifest.setdefault('owner', backup_obj.owner.username)
    manifest.setdefault('scope', backup_obj.backup_type)
    manifest['backup_mode'] = getattr(backup_obj, 'backup_mode', 'full')
    manifest['has_files'] = bool(manifest['websites'])
    manifest['has_databases'] = bool(manifest['databases'])
    manifest['has_emails'] = bool(manifest['mailboxes'] or manifest['forwarders'])
    manifest['has_ssl_dns'] = bool(manifest['ssl_certs'] or manifest['dns_records'])
    return manifest


def create_backup(
    user,
    website=None,
    destination=None,
    include_files: bool = True,
    include_databases: bool = True,
    include_emails: bool = True,
    include_ssl_dns: bool = True,
    backup_name: str = '',
    database_ids: list[int] | None = None,
    backup_mode: str = 'full',
):
    """
    Create a W3Panel backup for a Website or an entire account. Full mode writes a
    standalone .tar.gz archive; incremental mode stores a deduplicated Restic snapshot
    in the destination's repository.
    """
    from packages.core.models import (
        Backup,
        Database,
        DNSRecord,
        EmailForwarder,
        Mailbox,
        Website,
    )

    if backup_mode not in ('full', 'incremental'):
        raise ValueError('Invalid backup mode.')
    if website is not None and website.owner_id != user.id and user.role != 'admin':
        raise PermissionError('Cannot back up a website owned by another user.')

    if website is not None:
        sites = [website]
        scope = 'website'
        slug = re.sub(r'[^A-Za-z0-9.-]', '_', website.domain)
    else:
        sites = list(Website.objects.filter(owner=user).order_by('domain'))
        scope = 'full'
        slug = re.sub(r'[^A-Za-z0-9.-]', '_', user.username)

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    base_name = re.sub(r'[^A-Za-z0-9._-]', '_', backup_name.strip()) if backup_name else ''
    archive_name = base_name if (base_name and base_name.endswith('.tar.gz')) else (
        f'{base_name}.tar.gz' if base_name else f'w3backup_{slug}_{timestamp}.tar.gz'
    )

    if destination and destination.dest_type == 'local' and destination.local_path:
        safe_ok, safe_or_err = is_safe_local_backup_dir(destination.local_path)
        if not safe_ok:
            raise ValueError(safe_or_err)
        target_dir = Path(safe_or_err) / user.username
    else:
        target_dir = get_backup_base_dir() / user.username

    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        prefix = _priv_prefix()
        if prefix:
            subprocess.run(prefix + ['mkdir', '-p', str(target_dir)], capture_output=True, timeout=10)
        else:
            raise

    archive_path = target_dir / archive_name
    if archive_path.exists():
        archive_name = f'{archive_path.stem.removesuffix(".tar")}_{timestamp}_{os.getpid()}.tar.gz'
        archive_path = target_dir / archive_name

    stage_base = get_backup_base_dir() / '.restic-stage' / user.username / slug
    manifest = {
        'format': 'w3panel-backup-v1',
        'created_at': timezone.now().isoformat(),
        'owner': user.username,
        'scope': scope,
        'domain': website.domain if website else '',
        'includes': {
            'files': bool(include_files),
            'databases': bool(include_databases),
            'emails': bool(include_emails),
            'ssl_dns': bool(include_ssl_dns),
        },
        'websites': [],
        'databases': [],
        'mailboxes': [],
        'forwarders': [],
        'dns_records': [],
        'ssl_certs': [],
        'warnings': [],
    }
    restic_paths: dict = {'meta_stage': '', 'sites': {}, 'maildirs': {}}
    restic_input_paths: list[str] = []

    with tempfile.TemporaryDirectory() as tmp_dir:
        if backup_mode == 'incremental':
            stage = stage_base
            if stage.exists():
                for sub in ('databases', 'ssl'):
                    shutil.rmtree(stage / sub, ignore_errors=True)
                (stage / 'w3panel_backup.json').unlink(missing_ok=True)
            stage.mkdir(parents=True, exist_ok=True)
            restic_paths['meta_stage'] = str(stage)
            restic_input_paths.append(str(stage))
        else:
            stage = Path(tmp_dir)

        # 1. Website metadata & files
        for site in sites:
            doc_root_str = site.doc_root or str(get_doc_root(site.owner.username, site.domain, site.framework))
            manifest['websites'].append({
                'domain': site.domain,
                'doc_root': doc_root_str,
                'php_version': site.php_version,
                'framework': site.framework,
                'ssl_enabled': bool(site.ssl_enabled),
                'proxy_real_ip': bool(site.proxy_real_ip),
                'port': site.port,
                'app_entrypoint': site.app_entrypoint,
            })

            if include_files:
                src_doc = Path(doc_root_str)
                if src_doc.exists():
                    if backup_mode == 'incremental':
                        restic_paths['sites'][site.domain] = doc_root_str
                        restic_input_paths.append(doc_root_str)
                    else:
                        dst_doc = stage / 'files' / site.domain
                        _copy_tree_no_symlinks(src_doc, dst_doc)
                else:
                    manifest['warnings'].append(f'Document root not found for {site.domain}: {doc_root_str}')

            if include_ssl_dns:
                for rec in DNSRecord.objects.filter(domain=site):
                    manifest['dns_records'].append({
                        'domain': site.domain,
                        'record_type': rec.record_type,
                        'name': rec.name,
                        'value': rec.value,
                        'ttl': rec.ttl,
                        'priority': rec.priority,
                    })

                ssl_dir = _get_ssl_dir()
                cert_candidates = [
                    (ssl_dir / f'{site.domain}.crt', ssl_dir / f'{site.domain}.key'),
                    (Path(f'/etc/letsencrypt/live/{site.domain}/fullchain.pem'),
                     Path(f'/etc/letsencrypt/live/{site.domain}/privkey.pem')),
                ]
                for c_path, k_path in cert_candidates:
                    cert_bytes = _read_file_safe(c_path)
                    key_bytes = _read_file_safe(k_path)
                    if cert_bytes and key_bytes:
                        ssl_stage = stage / 'ssl'
                        ssl_stage.mkdir(parents=True, exist_ok=True)
                        (ssl_stage / f'{site.domain}.crt').write_bytes(cert_bytes)
                        (ssl_stage / f'{site.domain}.key').write_bytes(key_bytes)
                        manifest['ssl_certs'].append({
                            'domain': site.domain,
                            'cert_rel': f'ssl/{site.domain}.crt',
                            'key_rel': f'ssl/{site.domain}.key',
                        })
                        break

        # 2. Databases (MariaDB + PostgreSQL)
        if include_databases:
            db_qs = Database.objects.filter(owner=user).order_by('db_type', 'name')
            if database_ids:
                db_qs = db_qs.filter(id__in=database_ids)
            for db_obj in db_qs:
                dump_rel = f'databases/{db_obj.db_type}/{db_obj.name}.sql'
                dump_file = stage / dump_rel
                ok, err = _dump_database(db_obj, dump_file)
                manifest['databases'].append({
                    'name': db_obj.name,
                    'db_type': db_obj.db_type,
                    'db_user': db_obj.db_user,
                    'dump_file': dump_rel if ok else '',
                })
                if not ok:
                    manifest['warnings'].append(f'Database {db_obj.name} ({db_obj.db_type}) dump skipped: {err}')

        # 3. Emails (Mailboxes, Forwarders, Maildir files)
        if include_emails:
            site_domains = [s.domain for s in sites]
            mbox_qs = Mailbox.objects.filter(owner=user)
            fwd_qs = EmailForwarder.objects.filter(owner=user)
            if website is not None:
                mbox_qs = mbox_qs.filter(domain=website.domain)
                fwd_qs = fwd_qs.filter(domain=website.domain)
            elif site_domains:
                pass

            vmail_base = _get_vmail_base()
            for mbox in mbox_qs.order_by('email'):
                local_part = mbox.email.split('@', 1)[0] if '@' in mbox.email else mbox.email
                maildir_rel = f'vmail/{mbox.domain}/{local_part}'
                src_maildir = vmail_base / mbox.domain / local_part
                has_maildir = False
                if src_maildir.exists():
                    if backup_mode == 'incremental':
                        restic_paths['maildirs'][mbox.email] = str(src_maildir)
                        restic_input_paths.append(str(src_maildir))
                        has_maildir = True
                    else:
                        has_maildir = _copy_tree_no_symlinks(src_maildir, stage / maildir_rel) > 0 or src_maildir.exists()
                manifest['mailboxes'].append({
                    'email': mbox.email,
                    'local_part': local_part,
                    'domain': mbox.domain,
                    'quota_mb': mbox.quota_mb,
                    'is_active': bool(mbox.is_active),
                    'maildir_rel': maildir_rel if has_maildir else '',
                })

            for fwd in fwd_qs.order_by('source'):
                manifest['forwarders'].append({
                    'source': fwd.source,
                    'destination': fwd.destination,
                    'domain': fwd.domain,
                    'is_active': bool(fwd.is_active),
                })

        if backup_mode == 'incremental':
            manifest['restic_paths'] = restic_paths

        # Write manifest file
        manifest_path = stage / 'w3panel_backup.json'
        manifest_path.write_text(json.dumps(manifest, indent=2))

        engine = 'tar'
        restic_repo = ''
        restic_snapshot = ''
        size_bytes = 0
        remote_path = ''
        stored_local_path = ''

        if backup_mode == 'incremental':
            restic_snapshot, restic_repo, size_bytes = _backup_to_restic(
                destination, user, restic_input_paths, scope
            )
            remote_path = restic_repo
            engine = 'restic'
        else:
            # Pack archive cleanly into temp file first, then place at destination
            packed_tmp = stage / archive_name
            with tarfile.open(packed_tmp, 'w:gz') as tar:
                tar.add(manifest_path, arcname='w3panel_backup.json')
                for section in ('files', 'databases', 'vmail', 'ssl'):
                    sec_dir = stage / section
                    if sec_dir.exists():
                        tar.add(sec_dir, arcname=section)
            size_bytes = packed_tmp.stat().st_size
            if destination and destination.dest_type in _S3_TYPES:
                remote_path = upload_to_s3(destination, packed_tmp, archive_name)
            elif destination and destination.dest_type == 'sftp':
                remote_path = upload_to_sftp(destination, packed_tmp, archive_name)
            else:
                shutil.move(str(packed_tmp), str(archive_path))
                stored_local_path = str(archive_path)

    status = 'completed'
    backup_obj = Backup.objects.create(
        owner=user,
        website=website,
        destination=destination,
        name=archive_name,
        file_path=stored_local_path,
        remote_path=remote_path,
        size_bytes=size_bytes,
        backup_type=scope,
        backup_mode=backup_mode,
        engine=engine,
        restic_repo=restic_repo,
        restic_snapshot=restic_snapshot,
        status=status,
        manifest_json=json.dumps(manifest),
    )
    return backup_obj


def create_user_backup(user):
    """Backward-compatible wrapper for creating a full-account local backup."""
    return create_backup(user=user)


def _normalize_tar_member_name(name: str) -> str:
    """Strip only an exact leading './' prefix without stripping '/' or '../'."""
    if name in ('.', './'):
        return ''
    while name.startswith('./'):
        name = name[2:]
    return name


def _validate_tar_members(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    """Verify every archive member is path-safe and contains no symlinks, hardlinks, or devices."""
    safe_members: list[tarfile.TarInfo] = []
    for member in tar.getmembers():
        if member.name in ('.', './'):
            continue
        clean_name = _normalize_tar_member_name(member.name)
        if not clean_name:
            continue
        if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
            raise ValueError(f'Unsafe link or special file rejected in backup archive: {member.name}')
        if not is_safe_relpath(clean_name) or '\\' in member.name:
            raise ValueError(f'Unsafe path traversal rejected in backup archive: {member.name}')
        safe_members.append(member)
    return safe_members


def inspect_backup_archive(archive_path: Path) -> dict:
    """Safely inspect a backup archive (.tar.gz / .tar.zst) without extracting it."""
    if not archive_path.is_file():
        raise FileNotFoundError(f'Backup archive not found: {archive_path}')

    tar, zst_tmp = open_tar_with_zst(archive_path)
    try:
        members = _validate_tar_members(tar)
        manifest_member = None
        for m in members:
            if _normalize_tar_member_name(m.name) == 'w3panel_backup.json' and m.isfile():
                manifest_member = m
                break

        if manifest_member is not None:
            raw = tar.extractfile(manifest_member).read(4 * 1024 * 1024)
            manifest = json.loads(raw.decode('utf-8'))
            manifest.setdefault('websites', [])
            manifest.setdefault('databases', [])
            manifest.setdefault('mailboxes', [])
            manifest.setdefault('forwarders', [])
            manifest.setdefault('dns_records', [])
            manifest.setdefault('ssl_certs', [])
            manifest.setdefault('warnings', [])
            manifest['has_files'] = any(
                _normalize_tar_member_name(m.name).startswith('files/') for m in members
            ) or bool(manifest['websites'])
            manifest['has_databases'] = bool(manifest['databases']) or any(
                _normalize_tar_member_name(m.name).startswith('databases/') for m in members
            )
            manifest['has_emails'] = bool(manifest['mailboxes'] or manifest['forwarders']) or any(
                _normalize_tar_member_name(m.name).startswith('vmail/') for m in members
            )
            manifest['has_ssl_dns'] = bool(manifest['ssl_certs'] or manifest['dns_records']) or any(
                _normalize_tar_member_name(m.name).startswith('ssl/') for m in members
            )
            return manifest

        # Legacy W3Panel archive (home/ + databases/*.sql)
        websites = []
        databases = []
        has_files = False
        for m in members:
            rel = _normalize_tar_member_name(m.name)
            if rel.startswith('home/'):
                has_files = True
            elif rel.startswith('databases/') and rel.endswith('.sql') and m.isfile():
                db_name = Path(rel).stem
                databases.append({
                    'name': db_name,
                    'db_type': 'mariadb',
                    'db_user': '',
                    'dump_file': rel,
                })
        return {
            'format': 'w3panel-legacy',
            'owner': '',
            'scope': 'full',
            'domain': '',
            'websites': websites,
            'databases': databases,
            'mailboxes': [],
            'forwarders': [],
            'dns_records': [],
            'ssl_certs': [],
            'warnings': ['Legacy backup format detected (no w3panel_backup.json manifest).'],
            'has_files': has_files,
            'has_databases': bool(databases),
            'has_emails': False,
            'has_ssl_dns': False,
        }
    finally:
        tar.close()
        if zst_tmp is not None:
            zst_tmp.unlink(missing_ok=True)


def _safe_extract_members(tar: tarfile.TarFile, members: list[tarfile.TarInfo], dest: Path) -> None:
    """Safely extract validated regular files and directories into dest."""
    dest_res = dest.resolve()
    for m in members:
        rel = _normalize_tar_member_name(m.name)
        if not rel or not is_safe_relpath(rel):
            continue
        target = (dest_res / rel).resolve()
        if dest_res != target and dest_res not in target.parents:
            raise ValueError(f'Path escapes extraction root: {m.name}')
        if m.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif m.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tar.extractfile(m)
            if src_fh is None:
                continue
            with src_fh, open(target, 'wb') as out_fh:
                shutil.copyfileobj(src_fh, out_fh)


def _verify_tenant_ownership(manifest: dict, owner, target_owner) -> None:
    """Reject cross-tenant overwrites before touching disk or databases."""
    from packages.core.models import Database, EmailForwarder, Mailbox, Website

    is_admin_actor = (target_owner is None) or (getattr(owner, 'role', '') == 'admin')
    if is_admin_actor:
        return
    for site_meta in manifest.get('websites', []):
        domain = site_meta.get('domain', '').strip().lower()
        if domain and Website.objects.filter(domain=domain).exclude(owner=owner).exists():
            raise PermissionError(f'Domain {domain} belongs to another user.')
    for db_meta in manifest.get('databases', []):
        db_name = db_meta.get('name', '').strip()
        if db_name and Database.objects.filter(name=db_name).exclude(owner=owner).exists():
            raise PermissionError(f'Database {db_name} belongs to another user.')
    for mbox_meta in manifest.get('mailboxes', []):
        email = mbox_meta.get('email', '').strip().lower()
        if email and Mailbox.objects.filter(email=email).exclude(owner=owner).exists():
            raise PermissionError(f'Mailbox {email} belongs to another user.')
    for fwd_meta in manifest.get('forwarders', []):
        src_email = fwd_meta.get('source', '').strip().lower()
        if src_email and EmailForwarder.objects.filter(source=src_email).exclude(owner=owner).exists():
            raise PermissionError(f'Forwarder {src_email} belongs to another user.')


def _resolve_owner(manifest: dict, target_owner):
    from packages.core.models import User

    if target_owner is not None:
        return target_owner
    owner_username = manifest.get('owner', '')
    owner = User.objects.filter(username=owner_username).first()
    if owner is None:
        raise ValueError(f'Backup owner account "{owner_username}" not found; select a target account.')
    return owner


def _apply_restored_tree(
    manifest: dict,
    extract_dir: Path,
    owner,
    restore_files: bool = True,
    restore_databases: bool = True,
    restore_emails: bool = True,
    restore_ssl_dns: bool = True,
    restic_restore_root: Path | None = None,
) -> dict:
    """Apply websites, files, databases, emails, SSL & DNS from an extracted or restic tree."""
    from packages.core.models import (
        Database,
        DNSRecord,
        EmailForwarder,
        Mailbox,
        Website,
    )

    summary = {
        'websites_restored': 0,
        'databases_restored': 0,
        'mailboxes_restored': 0,
        'forwarders_restored': 0,
        'ssl_restored': 0,
        'dns_restored': 0,
        'warnings': list(manifest.get('warnings', [])),
    }

    restic_paths = manifest.get('restic_paths') or {}
    restic_sites = restic_paths.get('sites') or {}
    restic_maildirs = restic_paths.get('maildirs') or {}
    site_objects: dict[str, Website] = {}

    with tempfile.TemporaryDirectory() as safe_stage_tmp:
        safe_stage_root = Path(safe_stage_tmp)

        # 1. Restore websites & files
        for site_meta in manifest.get('websites', []):
            domain = (site_meta.get('domain') or '').strip().lower()
            if not domain:
                continue
            framework = site_meta.get('framework') or 'none'
            php_version = site_meta.get('php_version') or '8.3'
            default_doc_root = str(get_doc_root(owner.username, domain, framework))

            existing_site = Website.objects.filter(domain=domain).first()
            if existing_site is None:
                site_obj = Website.objects.create(
                    owner=owner,
                    domain=domain,
                    doc_root=default_doc_root,
                    php_version=php_version,
                    framework=framework,
                    ssl_enabled=bool(site_meta.get('ssl_enabled', False)) if restore_ssl_dns else False,
                    proxy_real_ip=bool(site_meta.get('proxy_real_ip', False)),
                    port=site_meta.get('port') or 3000,
                    app_entrypoint=site_meta.get('app_entrypoint') or 'app.js',
                )
            else:
                site_obj = existing_site
                if restore_files:
                    site_obj.framework = framework
                    site_obj.php_version = php_version
                    if not site_obj.doc_root:
                        site_obj.doc_root = default_doc_root
                    site_obj.save()

            site_objects[domain] = site_obj

            if restore_files:
                staged_site_files = extract_dir / 'files' / domain
                if not staged_site_files.is_dir() and restic_restore_root is not None and domain in restic_sites:
                    direct_src = _restored_abs_path(restic_restore_root, restic_sites[domain])
                    if direct_src and direct_src.is_dir():
                        clean_dst = safe_stage_root / 'files' / domain
                        _copy_tree_no_symlinks(direct_src, clean_dst)
                        staged_site_files = clean_dst
                dest_doc_root = Path(site_obj.doc_root or default_doc_root)
                if staged_site_files.is_dir():
                    commit_staged_dir(staged_site_files, dest_doc_root, owner=f'{owner.username}:{owner.username}')
                try:
                    create_vhost(site_obj)
                except Exception as e:
                    summary['warnings'].append(f'Vhost sync note for {domain}: {e}')
                summary['websites_restored'] += 1

        # Legacy fallback files (`home/`) if manifest had no websites
        if restore_files and not manifest.get('websites'):
            legacy_home = extract_dir / 'home'
            if legacy_home.is_dir():
                dest_home = Path(os.environ.get('W3PANEL_USERS_BASE_DIR', '/home')) / owner.username
                commit_staged_dir(legacy_home, dest_home, owner=f'{owner.username}:{owner.username}')
                summary['websites_restored'] += 1

        # 2. Restore databases
        if restore_databases:
            for db_meta in manifest.get('databases', []):
                db_name = (db_meta.get('name') or '').strip()
                db_type = db_meta.get('db_type') or 'mariadb'
                db_user = (db_meta.get('db_user') or db_name).strip()
                dump_rel = (db_meta.get('dump_file') or '').strip()
                if not db_name:
                    continue
                try:
                    _validate_db_identifier(db_name, 'database name')
                    _validate_db_identifier(db_user, 'database user')
                except ValueError as e:
                    summary['warnings'].append(f'Skipped invalid DB entry {db_name}: {e}')
                    continue

                db_obj = Database.objects.filter(name=db_name).first()
                if db_obj is None:
                    create_database(db_name, db_user, generate_secure_password(), db_type=db_type)
                    db_obj = Database.objects.create(
                        owner=owner,
                        name=db_name,
                        db_type=db_type,
                        db_user=db_user,
                    )
                else:
                    create_database(db_name, db_obj.db_user or db_user, generate_secure_password(), db_type=db_type)

                if dump_rel and is_safe_relpath(dump_rel):
                    sql_file = extract_dir / dump_rel
                    if sql_file.is_file():
                        ok, err = _import_database_sql(db_name, db_type, sql_file)
                        if not ok:
                            summary['warnings'].append(f'SQL import warning for {db_name}: {err}')
                summary['databases_restored'] += 1

        # 3. Restore emails (Mailboxes, Forwarders, Maildir)
        if restore_emails:
            vmail_base = _get_vmail_base()
            for mbox_meta in manifest.get('mailboxes', []):
                email = (mbox_meta.get('email') or '').strip().lower()
                if '@' not in email:
                    continue
                domain = mbox_meta.get('domain') or email.split('@', 1)[1]
                local_part = mbox_meta.get('local_part') or email.split('@', 1)[0]
                quota_mb = int(mbox_meta.get('quota_mb') or 1024)

                if not Mailbox.objects.filter(email=email).exists():
                    create_mailbox(email, password=generate_secure_password(), quota_mb=quota_mb)
                    Mailbox.objects.create(
                        owner=owner,
                        email=email,
                        domain=domain,
                        quota_mb=quota_mb,
                        is_active=bool(mbox_meta.get('is_active', True)),
                    )
                staged_maildir = None
                maildir_rel = (mbox_meta.get('maildir_rel') or '').strip()
                if maildir_rel and is_safe_relpath(maildir_rel) and (extract_dir / maildir_rel).is_dir():
                    staged_maildir = extract_dir / maildir_rel
                elif restic_restore_root is not None and email in restic_maildirs:
                    direct_mdir = _restored_abs_path(restic_restore_root, restic_maildirs[email])
                    if direct_mdir and direct_mdir.is_dir():
                        clean_mdir = safe_stage_root / 'vmail' / domain / local_part
                        _copy_tree_no_symlinks(direct_mdir, clean_mdir)
                        staged_maildir = clean_mdir
                if staged_maildir and staged_maildir.is_dir():
                    commit_staged_dir(
                        staged_maildir,
                        vmail_base / domain / local_part,
                        owner='vmail:vmail',
                    )
                summary['mailboxes_restored'] += 1

            for fwd_meta in manifest.get('forwarders', []):
                src_email = (fwd_meta.get('source') or '').strip().lower()
                dst_email = (fwd_meta.get('destination') or '').strip()
                domain = fwd_meta.get('domain') or (src_email.split('@', 1)[1] if '@' in src_email else '')
                if not src_email or not dst_email:
                    continue
                fwd_obj, created = EmailForwarder.objects.get_or_create(
                    source=src_email,
                    defaults={
                        'owner': owner,
                        'destination': dst_email,
                        'domain': domain,
                        'is_active': bool(fwd_meta.get('is_active', True)),
                    },
                )
                if not created:
                    fwd_obj.destination = dst_email
                    fwd_obj.is_active = bool(fwd_meta.get('is_active', True))
                    fwd_obj.save()
                try:
                    create_mail_alias(src_email, [d.strip() for d in dst_email.split(',') if d.strip()])
                except Exception:
                    pass
                summary['forwarders_restored'] += 1

        # 4. Restore SSL & DNS
        if restore_ssl_dns:
            ssl_dir = _get_ssl_dir()
            for ssl_meta in manifest.get('ssl_certs', []):
                domain = (ssl_meta.get('domain') or '').strip().lower()
                cert_rel = (ssl_meta.get('cert_rel') or '').strip()
                key_rel = (ssl_meta.get('key_rel') or '').strip()
                if not domain or not is_safe_relpath(cert_rel) or not is_safe_relpath(key_rel):
                    continue
                c_src = extract_dir / cert_rel
                k_src = extract_dir / key_rel
                if c_src.is_file() and k_src.is_file():
                    cert_dst = ssl_dir / f'{domain}.crt'
                    key_dst = ssl_dir / f'{domain}.key'
                    _write_privileged_file(cert_dst, c_src.read_text(errors='replace'))
                    _write_privileged_file(key_dst, k_src.read_text(errors='replace'))
                    try:
                        os.chmod(key_dst, 0o600)
                    except Exception:
                        pass
                    site_obj = site_objects.get(domain) or Website.objects.filter(domain=domain, owner=owner).first()
                    if site_obj:
                        site_obj.ssl_enabled = True
                        site_obj.save()
                        try:
                            create_vhost(site_obj, ssl_cert=str(cert_dst), ssl_key=str(key_dst))
                        except Exception:
                            pass
                    summary['ssl_restored'] += 1

            dns_domains_touched: set[str] = set()
            for dns_meta in manifest.get('dns_records', []):
                domain = (dns_meta.get('domain') or '').strip().lower()
                site_obj = site_objects.get(domain) or Website.objects.filter(domain=domain, owner=owner).first()
                if not site_obj:
                    continue
                DNSRecord.objects.get_or_create(
                    domain=site_obj,
                    record_type=dns_meta.get('record_type', 'A'),
                    name=dns_meta.get('name', '@'),
                    value=dns_meta.get('value', ''),
                    defaults={
                        'ttl': int(dns_meta.get('ttl') or 3600),
                        'priority': dns_meta.get('priority'),
                    },
                )
                dns_domains_touched.add(domain)
                summary['dns_restored'] += 1

            for dom in dns_domains_touched:
                site_obj = site_objects.get(dom) or Website.objects.filter(domain=dom).first()
                if site_obj:
                    export_zone_file(dom, site_obj.dns_records.all())

    return summary


def restore_backup(
    archive_path: Path,
    target_owner=None,
    restore_files: bool = True,
    restore_databases: bool = True,
    restore_emails: bool = True,
    restore_ssl_dns: bool = True,
) -> dict:
    """
    Restore websites, files, databases, emails, SSL certificates, and DNS records from an archive.
    Enforces zip-slip/symlink rejection and cross-tenant ownership isolation.
    """
    manifest = inspect_backup_archive(archive_path)
    owner = _resolve_owner(manifest, target_owner)
    _verify_tenant_ownership(manifest, owner, target_owner)

    tar, zst_tmp = open_tar_with_zst(archive_path)
    try:
        members = _validate_tar_members(tar)
        with tempfile.TemporaryDirectory() as tmp_dir:
            extract_dir = Path(tmp_dir)
            _safe_extract_members(tar, members, extract_dir)
            return _apply_restored_tree(
                manifest,
                extract_dir,
                owner,
                restore_files=restore_files,
                restore_databases=restore_databases,
                restore_emails=restore_emails,
                restore_ssl_dns=restore_ssl_dns,
            )
    finally:
        tar.close()
        if zst_tmp is not None:
            zst_tmp.unlink(missing_ok=True)


def materialize_backup_file(backup_obj, temp_dir: Path) -> Path:
    """Return a local readable Path for a Backup record, fetching from remote storage if needed."""
    if backup_obj.engine == 'restic' and backup_obj.restic_snapshot:
        restore_dir = temp_dir / 'restic_restore'
        _restic_restore(backup_obj.destination, backup_obj.owner, backup_obj.restic_snapshot, restore_dir)
        out_file = temp_dir / (backup_obj.name or 'backup.tar.gz')
        _pack_restic_restore_as_archive(restore_dir, manifest_from_backup_record(backup_obj), out_file)
        return out_file
    if backup_obj.file_path:
        p = Path(backup_obj.file_path)
        if p.is_file():
            return p
    if backup_obj.destination and backup_obj.remote_path:
        dest_file = temp_dir / (backup_obj.name or 'backup.tar.gz')
        if backup_obj.destination.dest_type in _S3_TYPES:
            return download_from_s3(backup_obj.destination, backup_obj.remote_path, dest_file)
        if backup_obj.destination.dest_type == 'sftp':
            return download_from_sftp(backup_obj.destination, backup_obj.remote_path, dest_file)
    raise FileNotFoundError(f'Backup archive file not found for "{backup_obj.name}".')


def restore_backup_record(
    backup_obj,
    target_owner=None,
    restore_files: bool = True,
    restore_databases: bool = True,
    restore_emails: bool = True,
    restore_ssl_dns: bool = True,
) -> dict:
    """Restore directly from a Backup DB record (restic direct-include, local, SFTP, or S3)."""
    if backup_obj.engine == 'restic' and backup_obj.restic_snapshot:
        manifest = manifest_from_backup_record(backup_obj)
        owner = _resolve_owner(manifest, target_owner)
        _verify_tenant_ownership(manifest, owner, target_owner)

        restic_paths = manifest.get('restic_paths') or {}
        include_paths: list[str] = []
        meta_stage = restic_paths.get('meta_stage', '')
        if meta_stage:
            include_paths.append(f'{meta_stage}/w3panel_backup.json')
            if restore_databases:
                include_paths.append(f'{meta_stage}/databases')
            if restore_ssl_dns:
                include_paths.append(f'{meta_stage}/ssl')
            if restore_files:
                for p in (restic_paths.get('sites') or {}).values():
                    include_paths.append(p)
            if restore_emails:
                for p in (restic_paths.get('maildirs') or {}).values():
                    include_paths.append(p)

        with tempfile.TemporaryDirectory() as tmp_dir:
            restore_dir = Path(tmp_dir) / 'restic_restore'
            _restic_restore(
                backup_obj.destination,
                backup_obj.owner,
                backup_obj.restic_snapshot,
                restore_dir,
                include_paths=include_paths or None,
            )
            tree_root = _find_restic_tree_root(restore_dir)
            meta_file = tree_root / 'w3panel_backup.json'
            if meta_file.is_file():
                try:
                    manifest = json.loads(meta_file.read_text())
                    _verify_tenant_ownership(manifest, owner, target_owner)
                except (ValueError, TypeError):
                    pass
            return _apply_restored_tree(
                manifest,
                tree_root,
                owner,
                restore_files=restore_files,
                restore_databases=restore_databases,
                restore_emails=restore_emails,
                restore_ssl_dns=restore_ssl_dns,
                restic_restore_root=restore_dir,
            )

    with tempfile.TemporaryDirectory() as tmp_dir:
        local_archive = materialize_backup_file(backup_obj, Path(tmp_dir))
        return restore_backup(
            local_archive,
            target_owner=target_owner,
            restore_files=restore_files,
            restore_databases=restore_databases,
            restore_emails=restore_emails,
            restore_ssl_dns=restore_ssl_dns,
        )


def delete_backup(backup_obj) -> bool:
    """Delete a backup archive from local disk and/or its remote destination, then the DB row."""
    if backup_obj.file_path:
        p = Path(backup_obj.file_path)
        try:
            if p.exists():
                p.unlink()
        except PermissionError:
            prefix = _priv_prefix()
            if prefix:
                subprocess.run(prefix + ['rm', '-f', str(p)], capture_output=True, timeout=10)
    if backup_obj.engine == 'restic' and backup_obj.restic_snapshot:
        _restic_forget(backup_obj.destination, backup_obj.owner, backup_obj.restic_snapshot)
    elif backup_obj.destination and backup_obj.remote_path:
        if backup_obj.destination.dest_type in _S3_TYPES:
            delete_from_s3(backup_obj.destination, backup_obj.remote_path)
        elif backup_obj.destination.dest_type == 'sftp':
            delete_from_sftp(backup_obj.destination, backup_obj.remote_path)
    backup_obj.delete()
    return True


def delete_user_backup(username: str, filename: str) -> bool:
    """Backward-compatible helper deleting a local backup file inside a user's backup dir."""
    user_dir = (get_backup_base_dir() / username).resolve()
    backup_file = (user_dir / filename).resolve()
    if user_dir != backup_file and user_dir not in backup_file.parents:
        return False
    if backup_file.exists():
        try:
            backup_file.unlink()
            return True
        except Exception:
            return False
    return False


def sync_backup_cron() -> bool:
    """Write or remove /etc/cron.d/w3panel-backups based on active BackupSchedule records."""
    from packages.core.models import BackupSchedule

    cron_dir = get_cron_dir()
    cron_file = cron_dir / 'w3panel-backups'
    active_count = BackupSchedule.objects.filter(is_active=True).count()
    if active_count == 0:
        try:
            if cron_file.exists():
                cron_file.unlink()
        except PermissionError:
            prefix = _priv_prefix()
            if prefix:
                subprocess.run(prefix + ['rm', '-f', str(cron_file)], capture_output=True, timeout=10)
        return True

    manage_py = Path(__file__).resolve().parents[2] / 'manage.py'
    venv_py = Path(__file__).resolve().parents[2] / 'venv' / 'bin' / 'python'
    py_bin = str(venv_py) if venv_py.exists() else 'python3'
    content = (
        '# W3Panel Automated Backup Schedules\n'
        'SHELL=/bin/bash\n'
        'PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n'
        f'15 * * * * root {py_bin} {manage_py} run_backup_schedules >> /var/log/w3panel-backups.log 2>&1\n'
    )
    return _write_privileged_file(cron_file, content)


def run_due_backup_schedules(now=None, force: bool = False, schedule_id: int | None = None) -> dict:
    """Execute due BackupSchedule jobs and prune backups older than retention_days."""
    from packages.core.models import Backup, BackupSchedule

    now = now or timezone.now()
    executed = 0
    failed = 0
    pruned = 0

    qs = BackupSchedule.objects.filter(is_active=True).select_related('owner', 'website', 'destination')
    if schedule_id is not None:
        qs = BackupSchedule.objects.filter(id=schedule_id).select_related('owner', 'website', 'destination')

    for sched in qs:
        if not force and sched.last_run_at is not None:
            min_delta = timedelta(hours=23) if sched.frequency == 'daily' else timedelta(days=6, hours=23)
            if (now - sched.last_run_at) < min_delta:
                continue

        try:
            create_backup(
                user=sched.owner,
                website=sched.website,
                destination=sched.destination,
                include_files=sched.include_files,
                include_databases=sched.include_databases,
                include_emails=sched.include_emails,
                include_ssl_dns=sched.include_ssl_dns,
                backup_mode=sched.backup_mode,
            )
            sched.last_run_at = now
            sched.last_status = 'completed'
            sched.save(update_fields=['last_run_at', 'last_status'])
            executed += 1

            if sched.retention_days > 0:
                cutoff = now - timedelta(days=sched.retention_days)
                old_qs = Backup.objects.filter(
                    owner=sched.owner,
                    backup_mode=sched.backup_mode,
                    destination=sched.destination,
                    created_at__lt=cutoff,
                )
                if sched.website_id:
                    old_qs = old_qs.filter(website_id=sched.website_id)
                old_list = list(old_qs)
                restic_expired = [b for b in old_list if b.engine == 'restic' and b.restic_snapshot]
                tar_expired = [b for b in old_list if not (b.engine == 'restic' and b.restic_snapshot)]

                if restic_expired:
                    snap_ids = [b.restic_snapshot for b in restic_expired]
                    _restic_forget_batch(sched.destination, sched.owner, snap_ids)
                    for old_bk in restic_expired:
                        old_bk.delete()
                        pruned += 1

                for old_bk in tar_expired:
                    delete_backup(old_bk)
                    pruned += 1
        except Exception as e:
            logger.error(f'Scheduled backup "{sched.name}" failed: {e}')
            sched.last_run_at = now
            sched.last_status = f'failed: {str(e)[:200]}'
            sched.save(update_fields=['last_run_at', 'last_status'])
            failed += 1

    return {'executed': executed, 'failed': failed, 'pruned': pruned}
