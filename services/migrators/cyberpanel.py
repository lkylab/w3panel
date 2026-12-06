"""
W3Panel v2 — Full CyberPanel (OpenLiteSpeed / LiteSpeed) Migration Plugin
Supports:
- Live Remote CyberPanel Server Migration (SSH cyberpanel CLI listWebsitesJson + createBackup + SCP, single & bulk)
- Local/Uploaded CyberPanel backup archives (.tar.gz, .tgz, .tar, .tar.bz2, .tar.xz, .tar.zst) or extracted dirs
- Website, child domains (active/suspended state), and domain aliases
- OpenLiteSpeed vhost.conf & .htaccess rules preservation (or Nginx redirect translation + .user.ini directives)
- Hardcoded /home/<domain>/... path rewriting in wp-config.php / configuration.php / .user.ini
- MariaDB databases (.sql / .sql.gz) + multi-user grants + app credential matching + MySQL hash preservation
- Email accounts + Dovecot password hashes + vmail/ Maildir & legacy <domain>.tar.gz mail archives
- DNS records (from meta.xml dnsrecords with optional A-record IP remapping)
- SSL certificates (fullchain.pem / privkey.pem / cert.pem)
"""
import gzip
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from packages.core.models import (
    AuditLog,
    DNSRecord,
    Database,
    Mailbox,
    Package,
    SystemSetting,
    User,
    Website,
)
from services.migrators.common import (
    SKIP_DB_NAMES,
    SUPPORTED_DNS_TYPES,
    apply_mariadb_password_hash,
    comment_htaccess_php_directives,
    commit_staged_dir,
    extract_app_db_credentials,
    is_safe_relpath,
    map_php_version,
    open_tar_with_zst,
    rewrite_hardcoded_paths,
    ssh_base_cmd,
    translate_htaccess,
    unquote,
)

logger = logging.getLogger('w3panel.migrators.cyberpanel')

_DOMAIN_RE = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$')
_DB_IDENT_RE = re.compile(r'^[a-zA-Z0-9_.-]{1,64}$')


def _safe_parse_xml(xml_text: str) -> ET.Element:
    """Parse meta.xml safely while rejecting DTD/ENTITY declarations (XXE defense)."""
    if not xml_text or not xml_text.strip():
        raise ValueError('CyberPanel meta.xml is empty.')
    if re.search(r'<!(?:DOCTYPE|ENTITY)\b', xml_text, re.IGNORECASE):
        raise ValueError('Unsafe DTD/ENTITY declaration detected in meta.xml.')
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f'Invalid CyberPanel meta.xml: {exc}') from exc


def _suggest_username(raw_user: str, external_app: str, master_domain: str) -> str:
    """Choose a safe W3Panel customer username (never colliding with panel admin/root)."""
    reserved = {'admin', 'root', 'cyberpanel', 'w3panel', 'nobody', 'www-data'}
    for candidate in (raw_user, external_app):
        cand = re.sub(r'[^a-zA-Z0-9_-]', '', (candidate or '').strip())
        if cand and cand.lower() not in reserved and re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', cand):
            return cand
    dom_slug = re.sub(r'[^a-zA-Z0-9_-]', '_', master_domain.lower()).strip('_-')
    dom_slug = dom_slug[:24] or 'cyberuser'
    if not dom_slug[0].isalnum():
        dom_slug = f'u_{dom_slug}'[:24]
    if dom_slug.lower() in reserved:
        dom_slug = f'{dom_slug}_cp'[:24]
    return dom_slug


# ---------------------------------------------------------------------------
# Archive Abstraction (tarfile or extracted directory) with Zip-Slip Safety
# ---------------------------------------------------------------------------

class _CyberPanelSource:
    """Unified reader over a CyberPanel backup archive or extracted directory."""

    def __init__(self, source_path: str | Path):
        self.source_path = Path(source_path)
        if not self.source_path.exists():
            raise FileNotFoundError(f'Source path does not exist: {self.source_path}')

        self.is_dir = self.source_path.is_dir()
        self.tar: tarfile.TarFile | None = None
        self._zst_temp_tar: Path | None = None
        self._members_by_name: dict[str, tarfile.TarInfo] = {}
        self._nested_dirs: list[Path] = []
        self._nested_cache: dict[str, Path] = {}
        self.root_prefix = ''

        if not self.is_dir:
            self.tar, self._zst_temp_tar = open_tar_with_zst(self.source_path)
            for member in self.tar.getmembers():
                norm = member.name.lstrip('./')
                if not norm or not is_safe_relpath(norm):
                    continue
                if member.issym() or member.islnk():
                    link_target = member.linkname
                    if link_target.startswith('/') or '..' in Path(link_target).parts:
                        continue
                self._members_by_name[norm] = member

        self.root_prefix = self._detect_root_prefix()

    def close(self):
        if self.tar is not None:
            self.tar.close()
            self.tar = None
        if self._zst_temp_tar is not None:
            self._zst_temp_tar.unlink(missing_ok=True)
            self._zst_temp_tar = None
        for d in self._nested_dirs:
            shutil.rmtree(d, ignore_errors=True)
        self._nested_dirs.clear()
        self._nested_cache.clear()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _detect_root_prefix(self) -> str:
        """Locate meta.xml root prefix (top-level or single nested backup dir)."""
        if self.is_dir:
            if (self.source_path / 'meta.xml').is_file():
                return ''
            for child in self.source_path.iterdir():
                if child.is_dir() and (child / 'meta.xml').is_file():
                    return f'{child.name}/'
            raise ValueError('Could not locate meta.xml in CyberPanel backup directory.')

        if 'meta.xml' in self._members_by_name:
            return ''
        for name in self._members_by_name:
            parts = name.split('/')
            if len(parts) == 2 and parts[1] == 'meta.xml':
                return f'{parts[0]}/'
        raise ValueError('Could not locate meta.xml inside CyberPanel backup archive.')

    def _full(self, rel_path: str) -> str:
        rel_path = rel_path.lstrip('/')
        return f'{self.root_prefix}{rel_path}'

    def list_files(self, rel_dir: str = '') -> list[str]:
        """Return archive paths relative to root_prefix inside rel_dir (or all files if empty)."""
        target = self._full(rel_dir).rstrip('/')
        prefix = f'{target}/' if target else ''
        out = []
        if self.is_dir:
            base = self.source_path / target if target else self.source_path
            if not base.exists() or not base.is_dir():
                return []
            root_base = self.source_path / self.root_prefix.rstrip('/') if self.root_prefix else self.source_path
            for p in base.rglob('*'):
                if p.is_file():
                    out.append(str(p.relative_to(root_base)).replace('\\', '/'))
            return sorted(out)

        root_len = len(self.root_prefix)
        for name, member in self._members_by_name.items():
            if not member.isfile():
                continue
            if not prefix or name.startswith(prefix):
                out.append(name[root_len:] if root_len and name.startswith(self.root_prefix) else name)
        return sorted(out)

    def exists(self, rel_path: str) -> bool:
        full = self._full(rel_path).rstrip('/')
        if self.is_dir:
            return (self.source_path / full).exists()
        if full in self._members_by_name:
            return True
        sub_prefix = f'{full}/'
        return any(name.startswith(sub_prefix) for name in self._members_by_name)

    def read_bytes(self, rel_path: str) -> bytes | None:
        if not is_safe_relpath(rel_path):
            return None
        full = self._full(rel_path)
        if self.is_dir:
            p = self.source_path / full
            return p.read_bytes() if p.is_file() else None
        member = self._members_by_name.get(full)
        if member and member.isfile() and self.tar is not None:
            f = self.tar.extractfile(member)
            return f.read() if f else None
        return None

    def read_text(self, rel_path: str) -> str | None:
        raw = self.read_bytes(rel_path)
        if raw is None:
            return None
        return raw.decode('utf-8', errors='replace')

    def open_nested_tar_dir(self, nested_rel_path: str) -> Path | None:
        """Safely extract a CyberPanel <2.0 nested tar.gz (e.g. public_html.tar.gz) to temp dir."""
        if nested_rel_path in self._nested_cache:
            return self._nested_cache[nested_rel_path]
        raw = self.read_bytes(nested_rel_path)
        if not raw:
            return None
        tmpdir = Path(tempfile.mkdtemp(prefix='w3p_cpnested_'))
        self._nested_dirs.append(tmpdir)
        tf_path = tmpdir / '_nested.tar.gz'
        tf_path.write_bytes(raw)
        with tarfile.open(tf_path, 'r:*') as ntar:
            for member in ntar.getmembers():
                norm = member.name.lstrip('./')
                if not norm or not is_safe_relpath(norm):
                    continue
                if member.issym() or member.islnk():
                    if member.linkname.startswith('/') or '..' in Path(member.linkname).parts:
                        continue
                if member.isdir():
                    (tmpdir / norm).mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    out_file = (tmpdir / norm).resolve()
                    try:
                        out_file.relative_to(tmpdir.resolve())
                    except ValueError:
                        continue
                    out_file.parent.mkdir(parents=True, exist_ok=True)
                    fobj = ntar.extractfile(member)
                    if fobj:
                        with open(out_file, 'wb') as fout:
                            shutil.copyfileobj(fobj, fout)
        tf_path.unlink(missing_ok=True)
        self._nested_cache[nested_rel_path] = tmpdir
        return tmpdir

    def extract_subtree(self, rel_dir: str, dest_dir: Path) -> int:
        """Safely extract rel_dir files into dest_dir preserving relative layout."""
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest_dir.resolve()
        rel_clean = rel_dir.strip('/')
        full_prefix = self._full(rel_clean).rstrip('/') + '/'
        count = 0

        if self.is_dir:
            src_base = self.source_path / self._full(rel_clean)
            if not src_base.exists() or not src_base.is_dir():
                return 0
            for item in src_base.rglob('*'):
                if item.is_symlink():
                    continue
                rel = item.relative_to(src_base)
                if not is_safe_relpath(str(rel)):
                    continue
                target = (dest_resolved / rel).resolve()
                try:
                    target.relative_to(dest_resolved)
                except ValueError:
                    continue
                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                elif item.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, target)
                    count += 1
            return count

        if self.tar is None:
            return 0

        for norm, member in self._members_by_name.items():
            if not norm.startswith(full_prefix):
                continue
            sub_rel = norm[len(full_prefix):].lstrip('/')
            if not sub_rel or not is_safe_relpath(sub_rel):
                continue
            target = (dest_resolved / sub_rel).resolve()
            try:
                target.relative_to(dest_resolved)
            except ValueError:
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                fobj = self.tar.extractfile(member)
                if fobj:
                    with open(target, 'wb') as out_f:
                        shutil.copyfileobj(fobj, out_f)
                    count += 1
        return count


# ---------------------------------------------------------------------------
# CyberPanel Parsers (meta.xml, OLS vhost.conf, .htaccess, DNS, Paths, SSL)
# ---------------------------------------------------------------------------

def _resolve_master_docroot_rel(src: _CyberPanelSource, backup_whole_dir: bool) -> tuple[str, Path | None]:
    """
    Determine archive location of master domain public_html files.
    Returns (archive_rel_dir, optional_nested_dir_path).
    """
    if backup_whole_dir or src.exists('public_html/public_html'):
        return 'public_html/public_html', None
    if src.exists('public_html'):
        return 'public_html', None
    nested = src.open_nested_tar_dir('public_html.tar.gz')
    if nested is not None:
        if (nested / 'public_html').is_dir():
            return '', nested / 'public_html'
        return '', nested
    return 'public_html', None


def _resolve_child_docroot_rel(
    src: _CyberPanelSource,
    child_domain: str,
    child_path: str,
    master_domain: str,
    backup_whole_dir: bool,
) -> str:
    """Resolve archive subtree path for a CyberPanel child domain."""
    clean_path = (child_path or '').strip().rstrip('/')
    home_prefix = f'/home/{master_domain}/'
    if clean_path.startswith(home_prefix):
        sub = clean_path[len(home_prefix):].strip('/')
        if backup_whole_dir or src.exists('public_html/public_html'):
            candidate = f'public_html/{sub}' if sub else 'public_html/public_html'
            if src.exists(candidate):
                return candidate
        else:
            if sub == 'public_html':
                return 'public_html'
            if sub.startswith('public_html/'):
                return sub

    # Older CyberPanel backups stored external child docroots at <domain>-docroot
    if src.exists(f'{child_domain}-docroot'):
        return f'{child_domain}-docroot'
    # Fallback relative guess inside public_html
    if src.exists(f'public_html/{child_domain}'):
        return f'public_html/{child_domain}'
    if src.exists(f'public_html/public_html/{child_domain}'):
        return f'public_html/public_html/{child_domain}'
    return f'public_html/{child_domain}'


def _detect_framework_cyberpanel(src: _CyberPanelSource, rel_doc_root: str, nested_dir: Path | None = None) -> str:
    if nested_dir is not None and nested_dir.is_dir():
        if (nested_dir / 'wp-config.php').is_file() or (nested_dir / 'wp-includes/version.php').is_file():
            return 'wordpress'
        if (nested_dir / 'artisan').is_file() or (nested_dir.parent / 'artisan').is_file():
            return 'laravel'
        if (nested_dir / 'package.json').is_file() and not (nested_dir / 'index.php').is_file():
            return 'nodejs'
        return 'none'

    base = rel_doc_root.strip('/')
    if src.exists(f'{base}/wp-config.php') or src.exists(f'{base}/wp-includes/version.php'):
        return 'wordpress'
    if src.exists(f'{base}/artisan') or (base.endswith('/public') and src.exists(f'{base[:-7]}/artisan')):
        return 'laravel'
    if src.exists(f'{base}/package.json') and not src.exists(f'{base}/index.php'):
        return 'nodejs'
    return 'none'


def _parse_ols_vhost_conf(conf_text: str) -> tuple[list[str], str, list[str]]:
    """
    Extract PHP ini overrides, custom rewrite rules summary, and compatibility warnings
    from a CyberPanel OpenLiteSpeed vhost.conf file.
    Returns (user_ini_lines, ols_rewrite_snippet, warnings).
    """
    ini_lines: list[str] = []
    rewrite_lines: list[str] = []
    warnings: list[str] = []
    if not conf_text:
        return ini_lines, '', warnings

    # Extract php_value / php_flag / php_admin_value inside phpIniOverride
    for m in re.finditer(r'php_(?:admin_)?(?:value|flag)\s+([A-Za-z0-9_.]+)\s+([^\r\n}]+)', conf_text, re.IGNORECASE):
        key = m.group(1)
        val = unquote(m.group(2))
        if re.match(r'^[A-Za-z0-9_.]+$', key) and '\n' not in val and ';' not in val:
            ini_lines.append(f'{key} = {val}')

    # Detect custom rewrite rules or proxy contexts in vhost.conf
    in_rewrite = False
    for raw in conf_text.splitlines():
        line = raw.strip()
        if line.lower().startswith('rewrite') and '{' in line:
            in_rewrite = True
            continue
        if in_rewrite:
            if line == '}':
                in_rewrite = False
                continue
            low = line.lower()
            if low.startswith(('rewritecond', 'rewriterule')):
                rewrite_lines.append(line)

    if rewrite_lines:
        warnings.append(f'Detected {len(rewrite_lines)} OLS vhost.conf rewrite directive(s).')
    if 'proxyApacheBackendSSL' in conf_text or 'extprocessor' in conf_text.lower() and 'type                    proxy' in conf_text.lower():
        warnings.append('CyberPanel vhost.conf contains proxy/backend processor directives; review after migration.')

    return ini_lines, '\n'.join(rewrite_lines), warnings


def _find_ssl_pair(src: _CyberPanelSource, domain: str) -> tuple[str, str] | None:
    """Locate CyberPanel SSL certificate and private key inside archive."""
    candidates = [
        (f'{domain}.fullchain.pem', f'{domain}.privkey.pem'),
        (f'{domain}.cert.pem', f'{domain}.privkey.pem'),
        (f'ssl/{domain}.crt', f'ssl/{domain}.key'),
        (f'{domain}.crt', f'{domain}.key'),
    ]
    for cert_path, key_path in candidates:
        if src.exists(cert_path) and src.exists(key_path):
            return cert_path, key_path
    return None


def _normalize_dns_record(raw_type: str, raw_name: str, raw_content: str, raw_prio: str, master_domain: str) -> dict | None:
    rtype = (raw_type or '').strip().upper()
    if rtype not in SUPPORTED_DNS_TYPES:
        return None
    val = (raw_content or '').strip()
    if not val:
        return None

    name_clean = (raw_name or '@').strip().rstrip('.').lower()
    dom_low = master_domain.strip().rstrip('.').lower()
    if not name_clean or name_clean == dom_low:
        name = '@'
    elif name_clean.endswith(f'.{dom_low}'):
        name = name_clean[:-(len(dom_low) + 1)] or '@'
    else:
        name = name_clean

    if rtype in ('CNAME', 'MX', 'NS', 'SRV') and val.endswith('.'):
        val = val.rstrip('.')
    if rtype == 'TXT' and len(val) >= 2 and val.startswith('"') and val.endswith('"'):
        val = val[1:-1]

    try:
        prio = int(raw_prio or 0)
    except (TypeError, ValueError):
        prio = 0

    return {
        'record_type': rtype,
        'name': name[:255],
        'value': val[:1000],
        'ttl': 3600,
        'priority': max(0, prio),
    }


def _copy_tree_safe(src_dir: Path, dest_dir: Path) -> int:
    """Copy extracted directory contents safely into dest_dir."""
    if not src_dir.is_dir():
        return 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_res = dest_dir.resolve()
    copied = 0
    for item in src_dir.rglob('*'):
        if item.is_symlink():
            continue
        rel = item.relative_to(src_dir)
        if not is_safe_relpath(str(rel)):
            continue
        target = (dest_res / rel).resolve()
        try:
            target.relative_to(dest_res)
        except ValueError:
            continue
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
            copied += 1
    return copied


def _find_sql_dump_path(src: _CyberPanelSource, db_name: str) -> str:
    """Locate .sql or .sql.gz dump for db_name in CyberPanel backup archive."""
    for candidate in (
        f'{db_name}.sql.gz',
        f'{db_name}.sql',
        f'mysql/{db_name}.sql.gz',
        f'mysql/{db_name}.sql',
        f'databases/{db_name}.sql.gz',
        f'databases/{db_name}.sql',
    ):
        if src.exists(candidate):
            return candidate
    return ''


# ---------------------------------------------------------------------------
# Public Inspect API
# ---------------------------------------------------------------------------

def inspect_cyberpanel_archive(source_path: str | Path) -> dict:
    """Parse a CyberPanel backup archive or extracted directory without altering the system."""
    default_php = SystemSetting.get('default_php', '8.3')
    warnings: list[str] = []

    with _CyberPanelSource(source_path) as src:
        meta_xml = src.read_text('meta.xml')
        root = _safe_parse_xml(meta_xml or '')

        master_domain = (root.findtext('masterDomain') or '').strip().lower()
        if not master_domain or not _DOMAIN_RE.match(master_domain):
            raise ValueError(f'Invalid or missing masterDomain in CyberPanel meta.xml: "{master_domain}"')

        raw_user = (root.findtext('userName') or '').strip()
        external_app = (root.findtext('externalApp') or '').strip()
        username = _suggest_username(raw_user, external_app, master_domain)
        email = (root.findtext('email') or '').strip() or f'admin@{master_domain}'
        version = (root.findtext('VERSION') or '').strip()
        build = (root.findtext('BUILD') or '').strip()
        backup_whole_dir = str(root.findtext('BackupWholeDir') or '0').strip() == '1'
        php_ver = map_php_version(root.findtext('phpSelection') or '', default_php)

        master_doc_rel, master_nested = _resolve_master_docroot_rel(src, backup_whole_dir)
        master_fw = _detect_framework_cyberpanel(src, master_doc_rel, nested_dir=master_nested)
        master_has_ht = (
            (master_nested / '.htaccess').is_file() if master_nested is not None
            else src.exists(f'{master_doc_rel}/.htaccess')
        )
        master_has_vhost = src.exists('vhost.conf')

        aliases = [
            (al.text or '').strip().lower()
            for al in root.findall('Aliases/alias')
            if (al.text or '').strip() and _DOMAIN_RE.match((al.text or '').strip().lower())
        ]

        domains: list[dict] = [{
            'domain': master_domain,
            'kind': 'primary',
            'php_version': php_ver,
            'framework': master_fw,
            'source_doc_root': master_doc_rel,
            'raw_source_doc_root': f'/home/{master_domain}/public_html',
            'has_htaccess': master_has_ht,
            'has_ols_vhost': master_has_vhost,
            'vhost_conf_path': 'vhost.conf' if master_has_vhost else '',
            'uses_nested_tar': master_nested is not None,
            'suspended': False,
        }]

        seen_domains = {master_domain}
        for child_el in root.findall('ChildDomains/domain'):
            cdom = (child_el.findtext('domain') or '').strip().lower()
            if not cdom or not _DOMAIN_RE.match(cdom) or cdom in seen_domains:
                continue
            seen_domains.add(cdom)
            cpath = (child_el.findtext('path') or '').strip()
            cphp = map_php_version(child_el.findtext('phpSelection') or '', php_ver)
            cstate = (child_el.findtext('state') or '1').strip()
            csusp = (cstate == '0')
            c_rel = _resolve_child_docroot_rel(src, cdom, cpath, master_domain, backup_whole_dir)
            cfw = _detect_framework_cyberpanel(src, c_rel)
            c_vhost = f'{cdom}.vhost.conf' if src.exists(f'{cdom}.vhost.conf') else ''
            domains.append({
                'domain': cdom,
                'kind': 'child',
                'php_version': cphp,
                'framework': cfw,
                'source_doc_root': c_rel,
                'raw_source_doc_root': cpath or f'/home/{master_domain}/{cdom}',
                'has_htaccess': src.exists(f'{c_rel}/.htaccess'),
                'has_ols_vhost': bool(c_vhost),
                'vhost_conf_path': c_vhost,
                'uses_nested_tar': False,
                'suspended': csusp,
            })

        # Databases + multi-user grants & hashes
        databases: list[dict] = []
        for db_el in root.findall('Databases/database'):
            db_name = (db_el.findtext('dbName') or '').strip()
            if not db_name or db_name.lower() in SKIP_DB_NAMES or not _DB_IDENT_RE.match(db_name):
                continue

            users_info: list[dict] = []
            for du_el in db_el.findall('databaseUsers'):
                u_name = (du_el.findtext('dbUser') or '').strip()
                u_pass = (du_el.findtext('password') or '').strip()
                u_host = (du_el.findtext('dbHost') or 'localhost').strip()
                if u_name and _DB_IDENT_RE.match(u_name) and u_host in ('localhost', '127.0.0.1', '%'):
                    users_info.append({'db_user': u_name, 'password_hash': u_pass, 'host': u_host})
            if not users_info:
                legacy_user = (db_el.findtext('dbUser') or '').strip()
                legacy_pass = (db_el.findtext('password') or '').strip()
                if legacy_user and _DB_IDENT_RE.match(legacy_user):
                    users_info.append({'db_user': legacy_user, 'password_hash': legacy_pass, 'host': 'localhost'})

            primary_user = users_info[0]['db_user'] if users_info else db_name
            dump_path = _find_sql_dump_path(src, db_name)
            databases.append({
                'name': db_name,
                'db_type': 'mariadb',
                'db_user': primary_user,
                'all_users': users_info,
                'archive_path': dump_path,
                'has_dump': bool(dump_path),
            })

        # Email accounts & Maildir detection
        mailboxes: list[dict] = []
        legacy_mail_tar = src.open_nested_tar_dir(f'{master_domain}.tar.gz')
        for em_el in root.findall('emails/emailAccount'):
            addr = (em_el.findtext('email') or '').strip().lower()
            pw_hash = (em_el.findtext('password') or '').strip()
            if '@' not in addr:
                continue
            localpart, mdom = addr.split('@', 1)
            if not localpart or not mdom:
                continue
            has_maildir = (
                src.exists(f'vmail/{localpart}')
                or src.exists(f'vmail/{mdom}/{localpart}')
                or (legacy_mail_tar is not None and (
                    (legacy_mail_tar / localpart).is_dir() or (legacy_mail_tar / mdom / localpart).is_dir()
                ))
            )
            mailboxes.append({
                'email': addr,
                'localpart': localpart,
                'domain': mdom,
                'password_hash': pw_hash,
                'quota_mb': 1024,
                'has_maildir': has_maildir,
            })

        # DNS records
        dns_records: list[dict] = []
        for rec_el in root.findall('dnsrecords/dnsrecord'):
            parsed = _normalize_dns_record(
                rec_el.findtext('type') or '',
                rec_el.findtext('name') or '',
                rec_el.findtext('content') or '',
                rec_el.findtext('priority') or '0',
                master_domain,
            )
            if parsed:
                dns_records.append(parsed)

        dns_zones = [{'domain': master_domain, 'record_count': len(dns_records)}] if dns_records else []

        # SSL Certs
        ssl_certs = []
        for d in domains:
            if _find_ssl_pair(src, d['domain']):
                ssl_certs.append(d['domain'])

        try:
            site_limit = int(root.findtext('initWebsitesLimit') or 0)
        except (TypeError, ValueError):
            site_limit = 0

        if not raw_user or raw_user.lower() == 'admin':
            warnings.append(
                f'CyberPanel owner "{raw_user or "admin"}" mapped to W3Panel user "{username}" to protect panel admin.'
            )

        return {
            'panel': 'cyberpanel',
            'cyberpanel_version': f'{version}.{build}'.strip('.'),
            'backup_whole_dir': backup_whole_dir,
            'username': username,
            'source_user': raw_user,
            'external_app': external_app,
            'email': email,
            'shell_enabled': False,
            'old_ip': '',
            'plan_name': '',
            'quota_mb': 0,
            'bwlimit_gb': 0,
            'limits': {
                'websites': site_limit,
                'databases': 0,
                'email': 0,
                'ftp': 0,
            },
            'domains': domains,
            'parked_domains': aliases,
            'databases': databases,
            'mailboxes': mailboxes,
            'mail_forwarders': [],
            'dns_zones': dns_zones,
            'dns_records': dns_records,
            'ftp_accounts': [],
            'cron_jobs': [],
            'ssl_certs': ssl_certs,
            'warnings': warnings,
        }


# ---------------------------------------------------------------------------
# Live Remote CyberPanel Server Operations (SSH + cyberpanel CLI + SCP)
# ---------------------------------------------------------------------------

def _parse_cyberpanel_websites_json(raw_stdout: str, host: str) -> list[dict]:
    """Parse stdout from `cyberpanel listWebsitesJson` into normalized account entries."""
    txt = (raw_stdout or '').strip()
    if not txt or txt == '0':
        raise ValueError('CyberPanel CLI returned empty or error website list.')

    rows = None
    for line in reversed(txt.splitlines()):
        s = line.strip()
        if s.startswith('['):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    rows = parsed
                    break
            except json.JSONDecodeError:
                continue

    if rows is None:
        start_idx = txt.find('[')
        if start_idx > 0:
            txt = txt[start_idx:]
        try:
            rows = json.loads(txt)
        except json.JSONDecodeError as exc:
            raise ValueError(f'Failed to parse CyberPanel listWebsitesJson output: {exc}') from exc

    accounts: list[dict] = []
    for item in rows:
        dom = (item.get('domain') or '').strip().lower()
        if not dom:
            continue
        state = (item.get('state') or 'Active').strip()
        accounts.append({
            'user': dom,
            'domain': dom,
            'owner': (item.get('admin') or 'admin').strip(),
            'email': (item.get('adminEmail') or '').strip(),
            'plan': (item.get('package') or 'Default').strip(),
            'ip': (item.get('ipAddress') or host).strip(),
            'diskused': '',
            'disklimit': '',
            'suspended': state.lower() == 'suspended',
        })
    return accounts


def _wrap_sudo_remote(ssh_user: str, script: str, sudo_password: str = '') -> tuple[str, str | None]:
    """Wrap a remote CyberPanel CLI script with sudo when ssh_user is non-root."""
    if ssh_user == 'root':
        return script, None
    q_script = shlex.quote(script)
    if sudo_password:
        wrapped = (
            f'if sudo -n true 2>/dev/null; then sudo -n bash -c {q_script}; '
            f'else sudo -S -p "" bash -c {q_script}; fi'
        )
        return wrapped, f'{sudo_password}\n'
    wrapped = (
        f'if sudo -n true 2>/dev/null; then sudo -n bash -c {q_script}; '
        f'else echo "Non-root SSH user requires NOPASSWD sudo or a sudo password." >&2; exit 1; fi'
    )
    return wrapped, None


def list_remote_accounts(conn: dict) -> list[dict]:
    """Fetch live websites from a remote CyberPanel server over SSH using cyberpanel CLI."""
    host = (conn.get('host') or '').strip()
    if not host or not re.match(r'^[A-Za-z0-9._:-]+$', host):
        raise ValueError('Valid remote host/IP is required.')

    ssh_user = (conn.get('ssh_user') or 'root').strip()
    sudo_password = conn.get('sudo_password') or conn.get('ssh_password', '')
    (ssh_cmd, _), env, key_file = ssh_base_cmd(conn)

    raw_cmd = (
        'if command -v cyberpanel >/dev/null 2>&1; then cyberpanel listWebsitesJson; '
        'elif [ -x /usr/local/CyberCP/bin/python ]; then /usr/local/CyberCP/bin/python /usr/local/CyberCP/cli/cyberPanel.py listWebsitesJson; '
        'else echo "CYBERPANEL_CLI_MISSING" >&2; exit 127; fi'
    )
    remote_cmd, stdin_data = _wrap_sudo_remote(ssh_user, raw_cmd, sudo_password)
    try:
        res = subprocess.run(
            ssh_cmd + [f'{ssh_user}@{host}', remote_cmd],
            input=stdin_data,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise ValueError(res.stderr.strip() or 'Failed to list websites from remote CyberPanel host via SSH.')
        return _parse_cyberpanel_websites_json(res.stdout, host)
    finally:
        if key_file:
            Path(key_file).unlink(missing_ok=True)


def iter_migrate_remote(conn: dict, domains: list[str], options: dict | None = None):
    """
    Create CyberPanel backup archive(s) over SSH via `cyberpanel createBackup`,
    transfer via SCP to staging, and migrate each website into W3Panel.
    Supports both root and non-root sudo SSH users.
    """
    from services.migrators import get_staging_dir

    host = (conn.get('host') or '').strip()
    if not host or not re.match(r'^[A-Za-z0-9._:-]+$', host):
        raise ValueError('Valid remote host/IP is required.')
    if not domains:
        raise ValueError('Select at least one CyberPanel website to migrate.')

    ssh_user = (conn.get('ssh_user') or 'root').strip()
    sudo_password = conn.get('sudo_password') or conn.get('ssh_password', '')
    (ssh_cmd, scp_cmd), env, key_file = ssh_base_cmd(conn)
    staging = get_staging_dir()
    base_opts = dict(options or {})

    total = len(domains)
    try:
        for idx, raw_dom in enumerate(domains, start=1):
            dom = (raw_dom or '').strip().lower()
            if not dom or not _DOMAIN_RE.match(dom):
                raise ValueError(f'Invalid remote domain name: "{raw_dom}"')

            pct_base = int(((idx - 1) / total) * 100)
            yield {
                'percent': pct_base + 2,
                'step': f'[{idx}/{total}] Backing up {dom} on {host}...',
                'line': f'>> Running CyberPanel createBackup for {dom} on {ssh_user}@{host}...',
            }

            q_dom = shlex.quote(dom)
            q_user = shlex.quote(ssh_user)
            stage_handover = ''
            if ssh_user != 'root':
                # CyberPanel creates backups with mode 0600; hand a 0600 copy to ssh_user in /tmp for SCP
                stage_handover = (
                    f'if [ -n "$ARCHIVE_PATH" ] && [ -f "$ARCHIVE_PATH" ]; then '
                    f'STAGE="/tmp/w3p-cp-{dom}-$$.tar.gz"; '
                    f'cp -f "$ARCHIVE_PATH" "$STAGE" && chown {q_user}: "$STAGE" && chmod 0600 "$STAGE" && '
                    f'rm -f -- "$ARCHIVE_PATH" && echo "$STAGE"; '
                    f'fi'
                )
            else:
                stage_handover = 'if [ -n "$ARCHIVE_PATH" ]; then echo "$ARCHIVE_PATH"; fi'

            raw_backup_script = (
                f'BDIR="/home/{dom}/backup"; '
                f'rm -f "$BDIR/status" "$BDIR/backupFileName"; '
                f'if command -v cyberpanel >/dev/null 2>&1; then cyberpanel createBackup --domainName {q_dom} >/dev/null; '
                f'else /usr/local/CyberCP/bin/python /usr/local/CyberCP/cli/cyberPanel.py createBackup --domainName {q_dom} >/dev/null; fi; '
                f'for i in $(seq 1 180); do '
                f'if [ -f "$BDIR/status" ]; then '
                f'if grep -q "Completed" "$BDIR/status"; then break; fi; '
                f'if grep -qi "Aborted" "$BDIR/status"; then cat "$BDIR/status" >&2; exit 1; fi; '
                f'fi; sleep 2; '
                f'done; '
                f'ARCHIVE_PATH=""; '
                f'if [ -f "$BDIR/backupFileName" ]; then '
                f'BNAME=$(cat "$BDIR/backupFileName" | tr -d "\\r\\n"); '
                f'if [ -f "$BDIR/${{BNAME}}.tar.gz" ]; then ARCHIVE_PATH="$BDIR/${{BNAME}}.tar.gz"; fi; '
                f'fi; '
                f'if [ -z "$ARCHIVE_PATH" ]; then '
                f'ARCHIVE_PATH=$(ls -1t "$BDIR"/backup-{dom}-*.tar.gz 2>/dev/null | head -n1); '
                f'fi; '
                f'{stage_handover}'
            )
            remote_backup_script, stdin_data = _wrap_sudo_remote(ssh_user, raw_backup_script, sudo_password)

            pkg_res = subprocess.run(
                ssh_cmd + [f'{ssh_user}@{host}', remote_backup_script],
                input=stdin_data,
                env=env,
                capture_output=True,
                text=True,
                timeout=360,
            )
            if pkg_res.returncode != 0:
                raise ValueError(f'Remote CyberPanel backup failed for {dom}: {pkg_res.stderr.strip() or pkg_res.stdout.strip()}')

            expected_prefix = '/tmp/w3p-cp-' if ssh_user != 'root' else f'/home/{dom}/backup/'
            remote_archive = ''
            for line in reversed(pkg_res.stdout.splitlines()):
                cand = line.strip()
                if cand.startswith(expected_prefix) and cand.endswith('.tar.gz'):
                    remote_archive = cand
                    break
            if not remote_archive:
                raise ValueError(f'Could not locate created CyberPanel backup archive for {dom} on {host}.')

            local_archive = staging / f'cyberpanel-remote-{dom}-{os.path.basename(remote_archive)}'
            yield {
                'percent': pct_base + 5,
                'step': f'[{idx}/{total}] Transferring {os.path.basename(remote_archive)}...',
                'line': f'>> Downloading {remote_archive} via SCP...',
            }
            try:
                scp_res = subprocess.run(
                    scp_cmd + [f'{ssh_user}@{host}:{remote_archive}', str(local_archive)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=360,
                )
                if scp_res.returncode != 0:
                    raise ValueError(f'SCP transfer failed for {dom}: {scp_res.stderr.strip()}')

                # Cleanup remote transfer archive
                subprocess.run(
                    ssh_cmd + [f'{ssh_user}@{host}', f'rm -f -- {shlex.quote(remote_archive)}'],
                    env=env,
                    capture_output=True,
                    timeout=20,
                )

                dom_opts = dict(base_opts)
                if total > 1:
                    dom_opts.pop('target_username', None)

                for evt in iter_migrate_cyberpanel_archive(local_archive, options=dom_opts):
                    scaled_pct = pct_base + int((evt.get('percent', 0) / 100) * (100 / total))
                    out_evt = {
                        'percent': min(99 if idx < total else 100, scaled_pct),
                        'step': f'[{idx}/{total}] {evt.get("step", "")}',
                        'line': evt.get('line', ''),
                    }
                    if evt.get('complete'):
                        if idx == total:
                            out_evt['complete'] = True
                            out_evt['percent'] = 100
                        out_evt['summary'] = evt['summary']
                    yield out_evt
            finally:
                local_archive.unlink(missing_ok=True)
    finally:
        if key_file:
            Path(key_file).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Migration Execution (Archive / Directory)
# ---------------------------------------------------------------------------

def iter_migrate_cyberpanel_archive(source_path: str | Path, options: dict | None = None):
    """Generator executing migration from a CyberPanel backup archive or directory into W3Panel."""
    from services.database import (
        create_database,
        create_database_user,
        generate_secure_password,
        grant_user_privileges,
    )
    from services.dns import export_zone_file
    from services.mail import create_mailbox, set_mailbox_password_hash
    from services.mail.manager import _get_vmail_base
    from services.ssl.manager import _get_ssl_dir
    from services.webserver import (
        create_user_php_pool,
        create_vhost,
        get_active_webserver,
        get_doc_root,
        sync_system_user_password,
        sync_system_user_shell,
    )
    from services.webserver.manager import _get_users_base_dir, _has_sudo, _write_privileged_file

    opts = options or {}
    active_ws = get_active_webserver()

    def _evt(percent, step, line):
        return {'percent': percent, 'step': step, 'line': line}

    yield _evt(5, 'Inspecting CyberPanel backup...', f'>> Inspecting source: {source_path}')
    manifest = inspect_cyberpanel_archive(source_path)

    master_domain = manifest['domains'][0]['domain']
    target_username = (opts.get('target_username') or manifest['username']).strip()
    if not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$', target_username):
        raise ValueError(f'Invalid target username: "{target_username}"')

    target_email = (opts.get('email') or manifest['email']).strip()
    skip_existing = bool(opts.get('skip_existing', False))

    import_websites = opts.get('import_websites', True)
    import_databases = opts.get('import_databases', True)
    import_mailboxes = opts.get('import_mailboxes', True)
    import_dns = opts.get('import_dns', True)
    update_dns_ip = opts.get('update_dns_ip', True)
    import_ssl = opts.get('import_ssl', True)

    summary = {
        'username': target_username,
        'account_password': '',
        'websites': [],
        'databases': [],
        'mailboxes': [],
        'mail_forwarders': [],
        'dns_zones': [],
        'ftp_accounts': [],
        'cron_jobs': [],
        'ssl_certs': [],
        'warnings': list(manifest.get('warnings', [])),
    }

    with _CyberPanelSource(source_path) as src:
        # 1. User Account Provisioning
        yield _evt(12, 'Provisioning user account...', f'>> Provisioning W3Panel user "{target_username}"')
        user = User.objects.filter(username=target_username).first()
        if user:
            if not skip_existing:
                raise ValueError(f'User "{target_username}" already exists. Enable "Skip existing" or choose a different username.')
            yield _evt(15, 'Using existing user account', f'>> Existing user "{target_username}" reused.')
        else:
            pkg = Package.objects.filter(name='Default').first()
            account_pass = generate_secure_password(16)
            user = User.objects.create_user(
                username=target_username,
                email=target_email,
                password=account_pass,
                role='user',
                package=pkg,
                shell_enabled=False,
            )
            summary['account_password'] = account_pass
            sync_system_user_shell(target_username, False)
            sync_system_user_password(target_username, account_pass)
            yield _evt(18, 'Created user account', f'>> Created user "{target_username}" (email: {target_email})')

        default_php = SystemSetting.get('default_php', '8.3')
        create_user_php_pool(username=target_username, php_version=default_php)

        # 2. Websites (Master + Child Domains + Aliases), OLS vhost.conf/.htaccess, SSL
        app_db_creds: list[dict] = []
        created_websites: dict[str, Website] = {}
        users_base = _get_users_base_dir()
        master_nested = None
        if any(d.get('uses_nested_tar') for d in manifest['domains']):
            master_nested = src.open_nested_tar_dir('public_html.tar.gz')

        if import_websites and manifest['domains']:
            total_doms = len(manifest['domains'])
            for idx, dinfo in enumerate(manifest['domains'], start=1):
                dom = dinfo['domain']
                pct = 20 + int((idx / max(total_doms, 1)) * 26)
                yield _evt(pct, f'Migrating website {dom}...', f'>> [{idx}/{total_doms}] Migrating {dom} ({dinfo["kind"]})')

                existing_site = Website.objects.filter(domain=dom).first()
                if existing_site:
                    if skip_existing:
                        created_websites[dom] = existing_site
                        summary['warnings'].append(f'Skipped existing website {dom}.')
                        continue
                    raise ValueError(f'Domain "{dom}" already exists in W3Panel.')

                framework = dinfo['framework']
                php_ver = dinfo['php_version']
                doc_root = get_doc_root(target_username, dom, framework)
                src_rel = dinfo['source_doc_root']

                use_sudo_stage = (os.geteuid() != 0 and _has_sudo())
                stage_tmp = Path(tempfile.mkdtemp(prefix='w3p_cyb_web_')) if use_sudo_stage else None
                try:
                    if stage_tmp is not None:
                        extract_root = stage_tmp / 'public_html' if (framework == 'laravel' and (src_rel.endswith('/public') or src.exists(f'{src_rel}/public'))) else stage_tmp
                        stage_base = stage_tmp if extract_root != stage_tmp else stage_tmp
                    else:
                        extract_root = doc_root

                    if dinfo.get('uses_nested_tar') and master_nested is not None:
                        copy_src = master_nested / 'public_html' if (master_nested / 'public_html').is_dir() else master_nested
                        copied = _copy_tree_safe(copy_src, extract_root)
                    elif framework == 'laravel' and src_rel.endswith('/public'):
                        copied = src.extract_subtree(src_rel[:-7], stage_tmp if stage_tmp is not None else doc_root.parent)
                    elif framework == 'laravel' and src.exists(f'{src_rel}/public'):
                        copied = src.extract_subtree(src_rel, stage_tmp if stage_tmp is not None else doc_root.parent)
                    else:
                        copied = src.extract_subtree(src_rel, extract_root)

                    yield _evt(pct, f'Copied files for {dom}', f'   Copied {copied} file(s) to {doc_root}')

                    if extract_root.exists():
                        app_db_creds.extend(extract_app_db_credentials(extract_root))
                        old_candidates = [
                            dinfo.get('raw_source_doc_root', ''),
                            f'/home/{master_domain}/public_html',
                            f'/home/{master_domain}',
                        ]
                        rewrite_hardcoded_paths(extract_root, old_candidates, str(doc_root))

                    # .htaccess & CyberPanel OLS vhost.conf directives
                    extra_nginx_rules = ''
                    collected_ini_lines: list[str] = []

                    ht_file = extract_root / '.htaccess'
                    if ht_file.is_file():
                        ht_text = ht_file.read_text(errors='replace')
                        nginx_rules, ht_ini, ht_warnings = translate_htaccess(ht_text, ssl_enabled=import_ssl and bool(_find_ssl_pair(src, dom)))
                        if active_ws == 'nginx':
                            extra_nginx_rules = nginx_rules
                            summary['warnings'].extend(f'{dom}: {w}' for w in ht_warnings)
                        elif active_ws == 'apache':
                            cleaned_ht, changed_ht = comment_htaccess_php_directives(ht_text)
                            if changed_ht:
                                ht_file.write_text(cleaned_ht)
                        collected_ini_lines.extend(ht_ini)

                    vhost_conf_rel = dinfo.get('vhost_conf_path', '')
                    if vhost_conf_rel:
                        vconf_text = src.read_text(vhost_conf_rel) or ''
                        ols_ini, _, ols_warnings = _parse_ols_vhost_conf(vconf_text)
                        collected_ini_lines.extend(ols_ini)
                        if active_ws != 'openlitespeed':
                            summary['warnings'].extend(f'{dom}: {w}' for w in ols_warnings)

                    if collected_ini_lines and extract_root.is_dir():
                        ini_file = extract_root / '.user.ini'
                        existing_ini = ini_file.read_text(errors='replace') if ini_file.is_file() else ''
                        added = []
                        for ln in collected_ini_lines:
                            if ln not in existing_ini and ln not in added:
                                added.append(ln)
                        if added:
                            ini_file.write_text((existing_ini.rstrip() + '\n' if existing_ini else '') + '\n'.join(added) + '\n')

                    if stage_tmp is not None:
                        target_commit_dest = doc_root.parent if (extract_root != stage_tmp) else doc_root
                        commit_staged_dir(stage_tmp, target_commit_dest, owner=f'{target_username}:{target_username}')
                finally:
                    if stage_tmp is not None:
                        shutil.rmtree(stage_tmp, ignore_errors=True)

                # SSL certificates
                ssl_cert_path = ''
                ssl_key_path = ''
                ssl_enabled = False
                if import_ssl:
                    pair = _find_ssl_pair(src, dom)
                    if pair:
                        cert_bytes = src.read_bytes(pair[0])
                        key_bytes = src.read_bytes(pair[1])
                        if cert_bytes and key_bytes:
                            ssl_dir = _get_ssl_dir()
                            cfile = ssl_dir / f'{dom}.crt'
                            kfile = ssl_dir / f'{dom}.key'
                            cert_text = cert_bytes.decode('utf-8', errors='replace')
                            key_text = key_bytes.decode('utf-8', errors='replace')
                            if not (_write_privileged_file(cfile, cert_text) and _write_privileged_file(kfile, key_text)):
                                fallback_ssl = Path('/tmp/w3panel/ssl')
                                fallback_ssl.mkdir(parents=True, exist_ok=True)
                                cfile = fallback_ssl / f'{dom}.crt'
                                kfile = fallback_ssl / f'{dom}.key'
                                cfile.write_text(cert_text)
                                kfile.write_text(key_text)
                            try:
                                os.chmod(kfile, 0o600)
                                os.chmod(cfile, 0o644)
                            except Exception:
                                pass
                            ssl_cert_path = str(cfile)
                            ssl_key_path = str(kfile)
                            ssl_enabled = True
                            summary['ssl_certs'].append(dom)

                aliases = manifest['parked_domains'] if dinfo['kind'] == 'primary' else None

                site = Website.objects.create(
                    owner=user,
                    domain=dom,
                    doc_root=str(doc_root),
                    php_version=php_ver,
                    framework=framework,
                    ssl_enabled=ssl_enabled,
                    is_active=not dinfo.get('suspended', False),
                )
                create_vhost(site, ssl_cert=ssl_cert_path, ssl_key=ssl_key_path, aliases=aliases, extra_nginx_rules=extra_nginx_rules)

                if _has_sudo():
                    subprocess.run(['sudo', '-n', 'chown', '-R', f'{target_username}:{target_username}', str(users_base / target_username / dom)], capture_output=True, timeout=30)

                created_websites[dom] = site
                summary['websites'].append({'domain': dom, 'framework': framework, 'php_version': php_ver, 'files': copied})

        # 3. MariaDB Databases + SQL Dumps + App Credentials + Password Hash Preservation
        if import_databases and manifest['databases']:
            cred_by_user = {c['db_user']: c['db_pass'] for c in app_db_creds if c.get('db_user') and c.get('db_pass')}
            total_dbs = len(manifest['databases'])
            for idx, db_info in enumerate(manifest['databases'], start=1):
                db_name = db_info['name'][:64]
                db_user = db_info['db_user'][:64]
                pct = 48 + int((idx / max(total_dbs, 1)) * 18)
                yield _evt(pct, f'Migrating MariaDB database {db_name}...', f'>> [{idx}/{total_dbs}] Importing database {db_name}')

                if Database.objects.filter(owner=user, name=db_name).exists():
                    if skip_existing:
                        summary['warnings'].append(f'Skipped existing database {db_name}.')
                        continue
                    raise ValueError(f'Database "{db_name}" already exists for user "{target_username}".')

                all_users = db_info.get('all_users') or [{'db_user': db_user, 'password_hash': ''}]
                primary_hash = all_users[0].get('password_hash', '')

                db_pass = cred_by_user.get(db_user) or generate_secure_password(16)
                create_database(db_name, db_user, db_pass, db_type='mariadb')

                hash_preserved = False
                if db_user not in cred_by_user and primary_hash:
                    hash_preserved = apply_mariadb_password_hash(db_user, primary_hash)

                for extra in all_users[1:]:
                    extra_user = (extra.get('db_user') or '')[:64]
                    if not extra_user or extra_user == db_user:
                        continue
                    extra_pass = cred_by_user.get(extra_user) or generate_secure_password(16)
                    create_database_user(extra_user, extra_pass, db_type='mariadb')
                    grant_user_privileges(db_name, extra_user, db_type='mariadb')
                    if extra_user not in cred_by_user and extra.get('password_hash'):
                        apply_mariadb_password_hash(extra_user, extra['password_hash'])

                dump_rel = db_info.get('archive_path', '')
                sql_bytes = (src.read_bytes(dump_rel) or b'') if dump_rel else b''
                if dump_rel.endswith('.gz') and sql_bytes:
                    sql_bytes = gzip.decompress(sql_bytes)

                imported_sql = False
                if sql_bytes and (_has_sudo() or os.geteuid() == 0) and shutil.which('mysql'):
                    with tempfile.NamedTemporaryFile(suffix='.sql', delete=False) as tmp_sql:
                        tmp_sql.write(sql_bytes)
                        tmp_sql_path = Path(tmp_sql.name)
                    try:
                        cmd = ['mysql', db_name] if os.geteuid() == 0 else ['sudo', '-n', 'mysql', db_name]
                        with open(tmp_sql_path, 'rb') as sql_in:
                            res = subprocess.run(cmd, stdin=sql_in, capture_output=True, timeout=180)
                        imported_sql = (res.returncode == 0)
                        if not imported_sql:
                            summary['warnings'].append(f'SQL import warning for {db_name}: {res.stderr.decode(errors="replace")[:200]}')
                    finally:
                        tmp_sql_path.unlink(missing_ok=True)

                size_mb = round(len(sql_bytes) / (1024 * 1024), 2)
                Database.objects.create(
                    owner=user,
                    name=db_name,
                    db_type='mariadb',
                    db_user=db_user,
                    size_mb=size_mb,
                )
                summary['databases'].append({
                    'name': db_name,
                    'db_type': 'mariadb',
                    'db_user': db_user,
                    'db_pass': '' if (db_user in cred_by_user or hash_preserved) else db_pass,
                    'matched_app_config': db_user in cred_by_user,
                    'hash_preserved': hash_preserved,
                    'sql_imported': imported_sql,
                })

        # 4. Mailboxes + Dovecot Hashes + vmail Maildir
        if import_mailboxes and manifest['mailboxes']:
            legacy_mail_dir = src.open_nested_tar_dir(f'{master_domain}.tar.gz')
            total_mb = len(manifest['mailboxes'])
            for idx, mbox in enumerate(manifest['mailboxes'], start=1):
                email_addr = mbox['email']
                pct = 68 + int((idx / max(total_mb, 1)) * 14)
                yield _evt(pct, f'Migrating mailbox {email_addr}...', f'>> [{idx}/{total_mb}] Migrating mailbox {email_addr}')

                if Mailbox.objects.filter(email=email_addr).exists():
                    if skip_existing:
                        summary['warnings'].append(f'Skipped existing mailbox {email_addr}.')
                        continue
                    raise ValueError(f'Mailbox "{email_addr}" already exists.')

                mbox_pass = generate_secure_password(16)
                mbox_res = create_mailbox(email_addr, password=mbox_pass, quota_mb=mbox['quota_mb'])
                maildir_dest = Path(mbox_res.get('maildir') or (_get_vmail_base() / mbox['domain'] / mbox['localpart']))

                copied_mail = 0
                localpart = mbox['localpart']
                mdom = mbox['domain']
                use_sudo_mail = (os.geteuid() != 0 and _has_sudo())
                mail_stage = Path(tempfile.mkdtemp(prefix='w3p_cyb_mail_')) if use_sudo_mail else None
                mail_target = mail_stage if mail_stage is not None else maildir_dest
                try:
                    if src.exists(f'vmail/{localpart}'):
                        copied_mail = src.extract_subtree(f'vmail/{localpart}', mail_target)
                    elif src.exists(f'vmail/{mdom}/{localpart}'):
                        copied_mail = src.extract_subtree(f'vmail/{mdom}/{localpart}', mail_target)
                    elif legacy_mail_dir is not None:
                        if (legacy_mail_dir / localpart).is_dir():
                            copied_mail = _copy_tree_safe(legacy_mail_dir / localpart, mail_target)
                        elif (legacy_mail_dir / mdom / localpart).is_dir():
                            copied_mail = _copy_tree_safe(legacy_mail_dir / mdom / localpart, mail_target)
                    if mail_stage is not None and copied_mail > 0:
                        commit_staged_dir(mail_stage, maildir_dest, owner='vmail:vmail')
                finally:
                    if mail_stage is not None:
                        shutil.rmtree(mail_stage, ignore_errors=True)

                hash_saved = False
                pw_hash = mbox.get('password_hash', '')
                if pw_hash and (pw_hash.startswith('{') or pw_hash.startswith('$')):
                    h_res = set_mailbox_password_hash(email_addr, pw_hash, str(maildir_dest))
                    hash_saved = bool(h_res.get('success'))

                Mailbox.objects.create(
                    owner=user,
                    email=email_addr,
                    domain=mdom,
                    quota_mb=mbox['quota_mb'],
                )
                summary['mailboxes'].append({
                    'email': email_addr,
                    'password': '' if hash_saved else mbox_pass,
                    'hash_preserved': hash_saved,
                    'messages_copied': copied_mail,
                })

        # 5. DNS Zone & Records
        if import_dns and manifest['dns_records']:
            target_ip = SystemSetting.get('server_ip', '').strip()
            site = created_websites.get(master_domain) or Website.objects.filter(owner=user, domain=master_domain).first()
            if site:
                yield _evt(86, f'Migrating DNS zone {master_domain}...', f'>> Importing {len(manifest["dns_records"])} DNS record(s) for {master_domain}')
                DNSRecord.objects.filter(domain=site).delete()
                created_recs = []
                for rec in manifest['dns_records']:
                    val = target_ip if (update_dns_ip and target_ip and rec['record_type'] == 'A' and rec['name'] in ('@', 'www')) else rec['value']
                    created_recs.append(DNSRecord.objects.create(
                        domain=site,
                        record_type=rec['record_type'],
                        name=rec['name'],
                        value=val,
                        ttl=rec['ttl'],
                        priority=rec['priority'],
                    ))
                export_zone_file(master_domain, created_recs)
                summary['dns_zones'].append({'domain': master_domain, 'records': len(created_recs)})

        AuditLog.objects.create(user=user, action='cyberpanel_migration', target=target_username)
        yield {
            'percent': 100,
            'step': 'CyberPanel migration completed',
            'line': f'>> Migration completed for "{master_domain}" (user: "{target_username}")',
            'complete': True,
            'summary': summary,
        }


def migrate_cyberpanel_archive(source_path: str | Path, options: dict | None = None, progress_cb=None) -> dict:
    """Synchronous wrapper returning CyberPanel migration summary."""
    summary = {}
    for evt in iter_migrate_cyberpanel_archive(source_path, options=options):
        if evt.get('complete'):
            summary = evt['summary']
        if progress_cb and 'line' in evt:
            progress_cb(evt['percent'], evt['step'], evt['line'])
    return summary


# Standardized Migrator Plugin Interface
inspect = inspect_cyberpanel_archive
iter_migrate = iter_migrate_cyberpanel_archive
