"""
W3Panel v2 — Per-tenant resource metering.

Real usage numbers for quota display and enforcement:
  - disk: tenant home directory (sudo du -sk, plain-walk fallback) + stored
    database sizes + maildir sizes
  - bandwidth: bytes served per domain from the combined-format access log
    (%b field), via sudo awk with a line-parsing fallback
"""
import os
import subprocess
from pathlib import Path

_MIB = 1024.0 * 1024.0


def _du_mb(path: Path) -> float:
    """Directory size in MB. sudo du -sk first (accurate on tenant-owned files);
    plain walk fallback so tests and root-less environments still work."""
    if not path.exists():
        return 0.0
    try:
        r = subprocess.run(['sudo', '-n', 'du', '-sk', str(path)],
                           capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip():
            return float(r.stdout.split()[0]) / 1024.0
    except Exception:
        pass
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total / _MIB


def get_tenant_disk_usage_mb(username: str) -> float:
    """Real per-tenant disk usage in MB: home directory + databases + maildirs."""
    from packages.core.models import Database, Mailbox
    from services.mail.manager import get_mailbox_disk_usage
    from services.webserver.manager import _get_users_base_dir

    total = _du_mb(_get_users_base_dir() / username)
    total += sum(db.size_mb or 0.0 for db in Database.objects.filter(owner__username=username))
    for mbox in Mailbox.objects.filter(owner__username=username):
        total += get_mailbox_disk_usage(mbox.email)
    return total


def get_domain_bandwidth_mb(domain: str) -> float:
    """Bytes served from the domain's own access log (combined format, field 10)."""
    from services.webserver.manager import _website_log_file
    log_file = _website_log_file(domain, 'access')
    if not log_file.exists():
        return 0.0
    try:
        r = subprocess.run(
            ['sudo', '-n', 'awk', '{s+=$10} END {printf "%.0f", s+0}', str(log_file)],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0 and r.stdout.strip():
            return float(r.stdout.strip()) / _MIB
    except Exception:
        pass
    total = 0
    try:
        with open(log_file, 'r', errors='replace') as fh:
            for i, line in enumerate(fh):
                if i > 200000:
                    break
                parts = line.split()
                if len(parts) >= 10 and parts[9].isdigit():
                    total += int(parts[9])
    except OSError:
        pass
    return total / _MIB


def disk_quota_exceeded(user, used_mb: float) -> bool:
    """True when the tenant's package disk limit is exhausted (0/-1 = unlimited)."""
    pkg = getattr(user, 'package', None)
    limit = pkg.disk_limit_mb if pkg else 0
    if limit <= 0:
        return False
    return used_mb >= limit
