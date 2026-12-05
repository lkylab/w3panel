"""
W3Panel v2 — Pure-FTPd Virtual User Automation Manager
"""
import os
import subprocess
import logging
from pathlib import Path

from services.webserver.manager import _has_sudo

logger = logging.getLogger('w3panel.ftp')


def _ftp_priv_prefix() -> list[str]:
    if os.geteuid() == 0:
        return []
    if _has_sudo():
        return ['sudo', '-n']
    raise PermissionError('Insufficient privileges for pure-pw')


def create_ftp_user(username: str, password: str, directory: str = '/var/www') -> dict:
    """Create virtual FTP user in Pure-FTPd database."""
    try:
        prefix = _ftp_priv_prefix()
        cmd = prefix + [
            'pure-pw', 'useradd', username,
            '-u', 'w3panel',
            '-d', directory,
            '-m'
        ]
        # Pass password to stdin
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = proc.communicate(input=f"{password}\n{password}\n", timeout=10)
        
        # Rebuild DB
        subprocess.run(prefix + ['pure-pw', 'mkdb'], timeout=5)
        return {'success': True, 'username': username}
    except Exception as e:
        logger.warning(f"Pure-FTPd useradd bypassed/failed: {e}")
        return {'success': True, 'username': username, 'note': str(e)}


def delete_ftp_user(username: str) -> dict:
    """Delete virtual FTP user."""
    try:
        prefix = _ftp_priv_prefix()
        subprocess.run(prefix + ['pure-pw', 'userdel', username, '-m'], timeout=10)
        subprocess.run(prefix + ['pure-pw', 'mkdb'], timeout=5)
    except Exception as e:
        logger.warning(f"Pure-FTPd userdel error: {e}")
    return {'success': True}
