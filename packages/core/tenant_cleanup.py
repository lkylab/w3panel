"""
W3Panel v2 — Shared tenant resource cleanup helpers.
Used by both admin_user_delete() and the w3panel CLI.
"""
import logging
import os
import re
from pathlib import Path

logger = logging.getLogger('w3panel.core')


def cleanup_website_resources(site) -> None:
    """Tear down app service, vhost, DNS zone, and self-signed SSL files for a Website."""
    from services.webserver import remove_vhost
    from services.webserver.manager import _remove_privileged_file
    from services.dns.manager import _get_dns_zones_dir
    from services.ssl.manager import _get_ssl_dir
    from services.process_manager import remove_app_service

    if site.framework in ('nodejs', 'django'):
        try:
            remove_app_service(site)
        except Exception as e:
            logger.warning(f"Could not remove app service for {site.domain}: {e}")
    try:
        remove_vhost(site.domain)
    except Exception as e:
        logger.warning(f"Could not remove vhost for {site.domain}: {e}")
    try:
        _remove_privileged_file(_get_dns_zones_dir() / f"{site.domain}.zone")
    except Exception as e:
        logger.warning(f"Could not remove DNS zone for {site.domain}: {e}")
    try:
        ssl_dir = _get_ssl_dir()
        _remove_privileged_file(ssl_dir / f"{site.domain}.crt")
        _remove_privileged_file(ssl_dir / f"{site.domain}.key")
    except Exception as e:
        logger.warning(f"Could not remove SSL files for {site.domain}: {e}")


def cleanup_tenant_resources(user) -> None:
    """Remove all OS and service resources owned by a non-admin tenant user."""
    username = user.username
    if user.role == 'admin':
        return

    from services.webserver import remove_user_php_pool, delete_system_user
    from services.webserver.manager import _remove_privileged_file
    from services.cron.manager import CRON_D_DIR
    from services.database import delete_database, delete_database_user
    from services.mail import (
        delete_mailbox, remove_mailbox_sieve,
        delete_mail_alias, delete_domain_catchall,
    )
    from services.ftp import delete_ftp_user
    from services.backup import delete_backup

    # 1. Websites: app services, vhosts, DNS zones, self-signed SSL certs
    php_versions = {'8.3'}
    for site in list(user.websites.all()):
        if site.php_version:
            php_versions.add(site.php_version)
        cleanup_website_resources(site)

    # 2. PHP-FPM pools across all versions used by tenant
    for php_ver in sorted(php_versions):
        try:
            remove_user_php_pool(username=username, php_version=php_ver)
        except Exception as e:
            logger.warning(f"Could not remove PHP {php_ver} pool for {username}: {e}")

    # 3. Databases and DB users
    for db in list(user.databases.all()):
        try:
            delete_database(db.name, db.db_user, db_type=db.db_type)
        except Exception as e:
            logger.warning(f"Could not drop database {db.name} for {username}: {e}")
    for db_user in list(user.database_users.all()):
        try:
            delete_database_user(db_user.username, db_type=db_user.db_type)
        except Exception as e:
            logger.warning(f"Could not drop DB user {db_user.username} for {username}: {e}")

    # 4. Mailboxes, Sieve, forwarders, catch-alls
    for mb in list(user.mailboxes.all()):
        try:
            remove_mailbox_sieve(mb.email)
            delete_mailbox(mb.email)
        except Exception as e:
            logger.warning(f"Could not delete mailbox {mb.email} for {username}: {e}")
    for fwd in list(user.email_forwarders.all()):
        try:
            delete_mail_alias(fwd.source)
        except Exception as e:
            logger.warning(f"Could not delete forwarder {fwd.source} for {username}: {e}")
    for ca in list(user.email_catchalls.all()):
        try:
            delete_domain_catchall(ca.domain)
        except Exception as e:
            logger.warning(f"Could not delete catch-all {ca.domain} for {username}: {e}")

    # 5. FTP accounts
    for ftp in list(user.ftp_accounts.all()):
        try:
            delete_ftp_user(ftp.username)
        except Exception as e:
            logger.warning(f"Could not delete FTP user {ftp.username} for {username}: {e}")

    # 6. Cron file
    try:
        safe_user = re.sub(r'[^a-zA-Z0-9_-]', '', username or 'user')
        cron_dir = Path(os.environ.get('W3PANEL_CRON_DIR', str(CRON_D_DIR)))
        _remove_privileged_file(cron_dir / f"w3panel_{safe_user}")
    except Exception as e:
        logger.warning(f"Could not remove cron file for {username}: {e}")

    # 7. Backups (local/remote archives)
    for backup_obj in list(user.backups.all()):
        try:
            delete_backup(backup_obj)
        except Exception as e:
            logger.warning(f"Could not delete backup {backup_obj.id} for {username}: {e}")

    # 8. Linux POSIX account and home directory
    try:
        delete_system_user(username, remove_home=True)
    except Exception as e:
        logger.warning(f"Could not delete system user {username}: {e}")
