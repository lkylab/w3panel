"""Curated quick commands for the W3Panel admin web terminal."""
import re

_SAFE_DOMAIN_RE = re.compile(
    r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    r'(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$'
)


def _cmd(label, command, title='', confirm=''):
    return {
        'label': label,
        'command': command,
        'title': title or label,
        'confirm': confirm,
    }


def get_admin_quick_command_groups(primary_domain=''):
    """Return grouped diagnostic commands rendered by the admin terminal."""
    domain = (primary_domain or '').strip()
    if not _SAFE_DOMAIN_RE.match(domain):
        domain = ''

    if domain:
        url_target = f'"https://{domain}"'
        ssl_connect = f'{domain}:443'
        ssl_servername = domain
        dig_target = domain
    else:
        url_target = '"https://$(hostname -f)"'
        ssl_connect = '"$(hostname -f):443"'
        ssl_servername = '"$(hostname -f)"'
        dig_target = '"$(hostname -f)"'

    timing_cmd = (
        "curl -o /dev/null -s -w "
        "'dns:%{time_namelookup} connect:%{time_connect} "
        "ttfb:%{time_starttransfer} total:%{time_total}\\n' "
        f"{url_target}"
    )
    ssl_cmd = (
        "echo | openssl s_client "
        f"-connect {ssl_connect} -servername {ssl_servername} "
        "2>/dev/null | openssl x509 -noout -dates"
    )
    mx_cmd = f"dig MX {dig_target} +short; dig TXT {dig_target} +short"

    return [
        {
            'id': 'system',
            'label': 'System',
            'title': 'System / Slowness',
            'commands': [
                _cmd('disk space', 'df -h', 'Filesystem disk space usage'),
                _cmd('disk inodes', 'df -i', 'Inode usage per filesystem'),
                _cmd('big dirs', 'du -xh / --max-depth=1 2>/dev/null | sort -rh | head -15', 'Largest top-level directories'),
                _cmd('big files', r'find / -xdev -type f -size +500M -exec ls -lh {} \; 2>/dev/null | head', 'Files larger than 500 MB'),
                _cmd('modified files', r'find . -type f -mmin -60 -ls 2>/dev/null | head -n 50', 'Files modified in the last 1 hour (change -60 to minutes, e.g. -360 for 6h)'),
                _cmd('largest in dir', r"find . -type f -printf '%s %p\n' 2>/dev/null | sort -rn | head -n 20", 'Largest files in the current directory'),
                _cmd('top RAM', 'ps aux --sort=-%mem | head -11', 'Top memory-consuming processes'),
                _cmd('top CPU', 'ps aux --sort=-%cpu | head -11', 'Top CPU-consuming processes'),
                _cmd('load / cores', 'cat /proc/loadavg; nproc', 'Load average and CPU core count'),
                _cmd('vmstat', 'vmstat 1 5', 'Virtual memory and CPU stats (5 samples)'),
                _cmd('disk IO', 'iostat -x 1 3', 'Per-device disk I/O stats (3 samples)'),
                _cmd('swap usage', 'swapon --show; free -h', 'Swap devices and memory usage'),
                _cmd('OOM kills', r"dmesg -T | grep -iE 'oom|killed process' | tail -20", 'Recent out-of-memory kills'),
                _cmd('zombies', """ps aux | awk '$8=="Z"'""", 'Zombie processes'),
                _cmd('deleted open files', 'lsof +L1 | head -20', 'Deleted files still holding disk space'),
                _cmd('open files', 'cat /proc/sys/fs/file-nr', 'System-wide open file handles'),
                _cmd('failed services', 'systemctl --failed', 'Failed systemd units'),
                _cmd('system errors', 'journalctl -p err -b --no-pager | tail -30', 'Error-level journal entries from this boot'),
                _cmd('syslog', 'tail -n 50 /var/log/syslog', 'Recent syslog lines'),
                _cmd('last logins', 'last -n 20', 'Recent login history'),
                _cmd('who is on', 'w', 'Logged-in users and activity'),
                _cmd('reboot history', 'last reboot | head -5', 'Recent reboot history'),
                _cmd('os / kernel', 'cat /etc/os-release; uname -a', 'OS release and kernel details'),
                _cmd('time sync', 'timedatectl', 'Time zone and NTP sync status'),
                _cmd('pending updates', 'apt list --upgradable 2>/dev/null | head -20', 'Available package upgrades'),
                _cmd('cron jobs', 'crontab -l; ls /etc/cron.d', 'Root crontab and system cron jobs'),
                _cmd('all user crontabs', 'for u in $(cut -f1 -d: /etc/passwd); do crontab -l -u "$u" 2>/dev/null && echo "--- $u"; done', 'Crontabs across all local users'),
                _cmd('free ram', 'free -h', 'Memory and swap usage'),
                _cmd('uptime', 'uptime', 'System uptime and load average'),
                _cmd('w3panel status', 'systemctl status w3panel-admin --no-pager', 'W3Panel admin service status'),
            ],
        },
        {
            'id': 'network',
            'label': 'Network',
            'title': 'Network / Connections',
            'commands': [
                _cmd('established per IP', r"""ss -Htn state established '( sport = :80 or sport = :443 )' | awk '{print $4}' | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head -15""", 'Established HTTP/HTTPS connections grouped by client IP'),
                _cmd('SYN-RECV count', 'ss -Htn state syn-recv | wc -l', 'Half-open connection count'),
                _cmd('TIME-WAIT count', 'ss -Htn state time-wait | wc -l', 'Connections waiting to close'),
                _cmd('socket summary', 'ss -s', 'Socket connection summary'),
                _cmd('listening ports', 'ss -tulpn | head -n 30', 'Open listening ports'),
                _cmd('web/db ports', r"""ss -tlnp | grep -E ':(80|443|3306|6379)\b' || echo 'No standard web/db ports listening'""", 'Check ports 80, 443, 3306, 6379'),
                _cmd('connections', 'ss -tan state established | head -n 30', 'Active established connections'),
                _cmd('interface stats', 'ip -s link', 'Interface counters and errors'),
                _cmd('routes', 'ip route', 'Kernel routing table'),
                _cmd('DNS resolve', 'dig +short google.com; cat /etc/resolv.conf', 'Resolver config and a test lookup'),
                _cmd('ping', 'ping -c 4 8.8.8.8', 'Reachability test'),
                _cmd('mtr', 'mtr -rwc 10 8.8.8.8', 'Traceroute with packet loss'),
                _cmd('public IP', 'curl -s --max-time 5 ifconfig.me || hostname -I', 'Server public IP address'),
            ],
        },
        {
            'id': 'web',
            'label': 'Web',
            'title': 'Web (Nginx / Apache / PHP)',
            'commands': [
                _cmd('access log', 'tail -n 50 /var/log/nginx/access.log', 'Recent Nginx access log lines'),
                _cmd('status codes', r"""awk '{print $9}' /var/log/nginx/access.log | sort | uniq -c | sort -rn""", 'HTTP status code summary'),
                _cmd('top IPs', r"""awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -15""", 'Most frequent client IPs'),
                _cmd('top URLs', r"""awk '{print $7}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -15""", 'Most requested URLs'),
                _cmd('recent 5xx', r"""awk '$9 ~ /^5/' /var/log/nginx/access.log | tail -20""", 'Recent server errors'),
                _cmd('response timing', timing_cmd, 'DNS, connect, TTFB and total time for the primary domain'),
                _cmd('SSL expiry', ssl_cmd, 'Certificate validity dates for the primary domain'),
                _cmd('nginx journal', 'journalctl -u nginx -n 50 --no-pager', 'Recent Nginx service journal'),
                _cmd('nginx test', 'nginx -t', 'Test Nginx configuration'),
                _cmd('nginx status', 'systemctl status nginx --no-pager', 'Nginx service status'),
                _cmd('nginx error log', 'tail -n 20 /var/log/nginx/error.log', 'Recent Nginx error log lines'),
                _cmd('OLS status', 'systemctl status lsws --no-pager', 'OpenLiteSpeed service status'),
                _cmd('OLS error log', 'tail -n 50 /usr/local/lsws/logs/error.log /usr/local/lsws/logs/stderr.log 2>/dev/null', 'Recent OpenLiteSpeed error and stderr logs'),
                _cmd('php-fpm status', 'systemctl list-units "php*-fpm*" --no-pager', 'PHP-FPM service units'),
                _cmd('php-fpm log', 'tail -n 50 /var/log/php*-fpm.log', 'Recent PHP-FPM log lines'),
                _cmd('PHP fatal errors', r"grep -iE 'fatal|oom|memory size|timeout' /var/log/php*-fpm.log | tail -n 30", 'Recent PHP fatal, memory, and timeout errors'),
                _cmd('php-fpm workers', 'ps -ylC php-fpm --sort:rss | head -20', 'PHP-FPM worker memory usage'),
                _cmd('apache test', 'apachectl configtest', 'Test Apache configuration'),
                _cmd('apache status', 'systemctl status apache2 --no-pager', 'Apache service status'),
                _cmd('vhosts', 'ls -la /etc/w3panel/vhosts', 'Configured W3Panel virtual hosts'),
                _cmd('http check', 'curl -I -s --max-time 5 http://127.0.0.1 | head -n 10', 'Test local HTTP response'),
            ],
        },
        {
            'id': 'database',
            'label': 'Database',
            'title': 'Database',
            'commands': [
                _cmd('mysql processlist', 'mysqladmin processlist', 'Active MySQL/MariaDB queries'),
                _cmd('mysql status', 'mysqladmin status', 'MySQL/MariaDB server status'),
                _cmd('largest DBs', 'mysql -e "SELECT table_schema, ROUND(SUM(data_length+index_length)/1024/1024,1) AS MB FROM information_schema.tables GROUP BY table_schema ORDER BY MB DESC;"', 'MySQL/MariaDB database sizes in MB'),
                _cmd('mysql error log', 'tail -n 50 /var/log/mysql/error.log', 'Recent MySQL/MariaDB errors'),
                _cmd('db status', 'systemctl status mariadb mysql --no-pager 2>/dev/null | head -n 20', 'Database service status'),
                _cmd('postgres ready', 'pg_isready', 'PostgreSQL readiness check'),
                _cmd('redis ping', 'redis-cli ping', 'Redis connectivity check'),
            ],
        },
        {
            'id': 'mail',
            'label': 'Mail',
            'title': 'Mail (Postfix / Dovecot)',
            'commands': [
                _cmd('mail queue', 'postqueue -p | tail -20', 'Current Postfix queue'),
                _cmd('queue count', 'postqueue -p | tail -1', 'Postfix queue size'),
                _cmd('postfix status', 'systemctl status postfix --no-pager', 'Postfix service status'),
                _cmd('postfix check', 'postfix check', 'Postfix configuration check'),
                _cmd('mail log', 'tail -n 50 /var/log/mail.log', 'Recent mail log lines'),
                _cmd('rejects / bounces', r"""grep -iE 'reject|bounced|deferred' /var/log/mail.log | tail -20""", 'Recent rejects, bounces and deferrals'),
                _cmd('dovecot status', 'systemctl status dovecot --no-pager', 'Dovecot service status'),
                _cmd('dovecot sessions', 'doveadm who', 'Active Dovecot sessions'),
                _cmd('mailbox sizes', 'du -sh /var/vmail/* 2>/dev/null | sort -rh | head -n 20', 'Disk usage per mail domain'),
                _cmd('mail ports', r"""ss -tlnp | grep -E ':(25|465|587|110|143|993|995)\s'""", 'Listening mail ports'),
                _cmd('MX / SPF', mx_cmd, 'DNS MX and TXT records for the primary domain'),
                _cmd('flush queue (action)', 'postqueue -f', 'Flush the Postfix mail queue now', confirm='Flush the Postfix mail queue now?'),
            ],
        },
        {
            'id': 'ftp',
            'label': 'FTP',
            'title': 'FTP',
            'commands': [
                _cmd('vsftpd status', 'systemctl status vsftpd --no-pager', 'vsftpd service status'),
                _cmd('pure-ftpd status', 'systemctl status pure-ftpd --no-pager', 'Pure-FTPd service status'),
                _cmd('proftpd status', 'systemctl status proftpd --no-pager', 'ProFTPD service status'),
                _cmd('ftp connections', r"""ss -tn | grep -E ':21\s'""", 'Active FTP control connections'),
                _cmd('ftp log', 'tail -n 50 /var/log/vsftpd.log', 'Recent vsftpd log lines'),
                _cmd('pure-ftpd sessions', 'pure-ftpwho', 'Active Pure-FTPd sessions'),
            ],
        },
        {
            'id': 'security',
            'label': 'Security',
            'title': 'Firewall / Security',
            'commands': [
                _cmd('ufw', 'ufw status verbose', 'UFW firewall rules'),
                _cmd('iptables', 'iptables -L -n -v --line-numbers', 'iptables rules'),
                _cmd('nftables', 'nft list ruleset', 'nftables ruleset'),
                _cmd('firewalld', 'firewall-cmd --list-all', 'firewalld configuration'),
                _cmd('fail2ban', 'fail2ban-client status', 'Fail2ban jails'),
                _cmd('fail2ban sshd', 'fail2ban-client status sshd', 'Fail2ban SSH jail'),
                _cmd('failed SSH', r"""grep 'Failed password' /var/log/auth.log | tail -20""", 'Recent failed SSH passwords'),
                _cmd('top failed SSH IPs', r"""grep 'Failed password' /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -10""", 'Source IPs with the most failed SSH attempts'),
                _cmd('failed logins', 'lastb | head -20', 'Recent failed login records'),
                _cmd('sshd config test', 'sshd -t', 'Validate the SSH daemon configuration'),
                _cmd('suspicious procs', 'ps aux --sort=-%cpu | head -5', 'Top CPU processes for quick triage'),
                _cmd('modified scripts', r"find . -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.js' \) -mmin -60 -ls 2>/dev/null | head -n 50", 'PHP/JS scripts modified in the last 1 hour (change -60 to minutes)'),
                _cmd('world-writable', r'find . -type f -perm -0002 -ls 2>/dev/null | head -n 50', 'World-writable files in the current directory'),
                _cmd('SUID / SGID', r'find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null', 'Files with SUID or SGID bits set'),
                _cmd('hidden files', r"find . -maxdepth 3 -name '.*' -ls 2>/dev/null | head -n 50", 'Hidden files and directories up to 3 levels deep'),
                _cmd('shell users', r"grep -E '(/bin/bash|/bin/sh|/bin/zsh)$' /etc/passwd", 'Accounts configured with an interactive login shell'),
                _cmd('UID 0 accounts', r"awk -F: '$3==0 {print $1}' /etc/passwd", 'Verify only root has UID 0'),
                _cmd('recent installs', r"grep ' install ' /var/log/dpkg.log | tail -n 20", 'Recently installed Debian/Ubuntu packages'),
            ],
        },
        {
            'id': 'docker',
            'label': 'Docker',
            'title': 'Docker',
            'commands': [
                _cmd('containers', 'docker ps -a', 'All Docker containers'),
                _cmd('container resources', 'docker stats --no-stream', 'Current container resource usage'),
                _cmd('docker disk', 'docker system df', 'Docker disk usage'),
            ],
        },
    ]
