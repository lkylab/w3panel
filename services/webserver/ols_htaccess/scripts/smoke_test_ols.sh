#!/usr/bin/env bash
set -euo pipefail

# Live OpenLiteSpeed HTTP smoke test for w3p_htaccess.so against the default Example vhost.
# Usage: sudo bash scripts/smoke_test_ols.sh [http://127.0.0.1:8088]

BASE_URL="${1:-http://127.0.0.1:8088}"
EXAMPLE_DIR="/usr/local/lsws/Example"
DOC_ROOT="${EXAMPLE_DIR}/html"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOD_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo bash $0 $BASE_URL" >&2
    exit 1
fi

BACKUP_DIR="$(mktemp -d /tmp/w3p_ols_smoke_backup.XXXXXX)"
cleanup() {
    rm -rf "${DOC_ROOT}/w3p_smoke" "${EXAMPLE_DIR}/.w3p_smoke_htpasswd" "${EXAMPLE_DIR}/.w3p_smoke_htgroup"
    if [[ -f "${BACKUP_DIR}/htaccess.orig" ]]; then
        cp -a "${BACKUP_DIR}/htaccess.orig" "${DOC_ROOT}/.htaccess"
    else
        rm -f "${DOC_ROOT}/.htaccess"
    fi
    rm -rf "${BACKUP_DIR}"
}
trap cleanup EXIT

echo "[1/5] Building & installing w3p_htaccess.so..."
make -C "${MOD_DIR}" all test
cp "${MOD_DIR}/w3p_htaccess.so" /usr/local/lsws/modules/w3p_htaccess.so
chmod 755 /usr/local/lsws/modules/w3p_htaccess.so

if ! grep -q "module w3p_htaccess" /usr/local/lsws/conf/httpd_config.conf; then
    cat >> /usr/local/lsws/conf/httpd_config.conf <<'CONF'

# BEGIN W3PANEL HTACCESS MODULE
module w3p_htaccess {
  ls_enabled              1
  htaccess_cache_ttl      2000
  htaccess_max_depth      16
}
# END W3PANEL HTACCESS MODULE
CONF
fi

echo "[2/5] Validating config & restarting OpenLiteSpeed..."
/usr/local/lsws/bin/openlitespeed -t || true
/usr/local/lsws/bin/lswsctrl restart
sleep 2

if ! grep -q "w3p_htaccess" /usr/local/lsws/logs/error.log; then
    echo "WARNING: w3p_htaccess init line not found in /usr/local/lsws/logs/error.log" >&2
fi

echo "[3/5] Provisioning isolated smoke test directory under ${DOC_ROOT}/w3p_smoke..."
if [[ -f "${DOC_ROOT}/.htaccess" ]]; then
    cp -a "${DOC_ROOT}/.htaccess" "${BACKUP_DIR}/htaccess.orig"
fi

mkdir -p "${DOC_ROOT}/w3p_smoke/sub" "${DOC_ROOT}/w3p_smoke/empty" "${DOC_ROOT}/w3p_smoke/auth"
echo "<h1>Smoke OK</h1>" > "${DOC_ROOT}/w3p_smoke/sub/home.html"
echo "secret" > "${DOC_ROOT}/w3p_smoke/secret.txt"
echo "public" > "${DOC_ROOT}/w3p_smoke/hello.txt"
echo "<rss/>" > "${DOC_ROOT}/w3p_smoke/feed.custom"
echo "auth ok" > "${DOC_ROOT}/w3p_smoke/auth/index.html"
echo "wp-login" > "${DOC_ROOT}/w3p_smoke/wp-login.php"

printf "alice:%s\n" "$(openssl passwd -apr1 smokePass123)" > "${EXAMPLE_DIR}/.w3p_smoke_htpasswd"
printf "admins: alice\n" > "${EXAMPLE_DIR}/.w3p_smoke_htgroup"

cat > "${DOC_ROOT}/w3p_smoke/.htaccess" <<'HT'
Options -Indexes
Header always set X-W3P-Module "active"
Header setifempty X-W3P-Module "should-not-overwrite"
RedirectMatch 301 ^/w3p_smoke/old/([0-9]+)$ /w3p_smoke/new/$1
ExpiresActive On
ExpiresByType text/plain "access plus 1 hour"

<Files "secret.txt">
  Require all denied
</Files>

<Files "feed.custom">
  ForceType application/rss+xml
</Files>

BruteForceProtection On
BruteForceAllowedAttempts 2
BruteForceWindow 60
BruteForceBlockDuration 60
BruteForceAction 429
BruteForceProtectedPaths /w3p_smoke/wp-login.php
HT

cat > "${DOC_ROOT}/w3p_smoke/sub/.htaccess" <<'HT'
DirectoryIndex home.html
HT

cat > "${DOC_ROOT}/w3p_smoke/auth/.htaccess" <<'HT'
AuthType Basic
AuthName "W3P Smoke"
AuthUserFile ../../.w3p_smoke_htpasswd
AuthGroupFile ../../.w3p_smoke_htgroup
Require group admins
HT

echo "[4/5] Running curl assertions against ${BASE_URL}..."
assert_status() {
    local expected="$1"
    shift
    local code
    code=$(curl -s -o /dev/null -w "%{http_code}" "$@")
    if [[ "$code" != "$expected" ]]; then
        echo "FAIL: expected HTTP $expected, got $code for: curl $*" >&2
        exit 1
    fi
    echo "PASS: HTTP $code ($*)"
}

assert_status 200 "${BASE_URL}/w3p_smoke/hello.txt"
curl -sI "${BASE_URL}/w3p_smoke/hello.txt" | grep -qi "X-W3P-Module: active"
curl -sI "${BASE_URL}/w3p_smoke/hello.txt" | grep -qi "Cache-Control: max-age=3600"
curl -sI "${BASE_URL}/w3p_smoke/feed.custom" | grep -qi "Content-Type: application/rss+xml"
assert_status 403 "${BASE_URL}/w3p_smoke/secret.txt"
assert_status 403 "${BASE_URL}/w3p_smoke/empty/"
assert_status 200 "${BASE_URL}/w3p_smoke/sub/"
assert_status 301 "${BASE_URL}/w3p_smoke/old/42"
assert_status 401 "${BASE_URL}/w3p_smoke/auth/index.html"
assert_status 200 -u "alice:smokePass123" "${BASE_URL}/w3p_smoke/auth/index.html"

assert_status 200 -X POST "${BASE_URL}/w3p_smoke/wp-login.php"
assert_status 200 -X POST "${BASE_URL}/w3p_smoke/wp-login.php"
assert_status 429 -X POST "${BASE_URL}/w3p_smoke/wp-login.php"

echo "[5/5] All live OpenLiteSpeed smoke tests passed!"
