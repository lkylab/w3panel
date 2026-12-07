# W3Panel OpenLiteSpeed `.htaccess` Module (`w3p_htaccess.so`)

Native C++17 **LSIAPI** (`ls.h` v1.2) module for OpenLiteSpeed (`LiteSpeed/1.9.x Open`) that adds Apache-style `.htaccess` processing alongside OpenLiteSpeed's native `autoLoadHtaccess` rewrite engine.

---

## Directory Layout

- `include/` — Vendored OpenLiteSpeed v1.9.5 public LSIAPI headers (`ls.h`, `lsdef.h`, `lsr/*`).
- `src/htaccess_engine.hpp` / `src/htaccess_engine.cpp` — Thread-safe, `mtime`/TTL-cached `.htaccess` directory-tree parser, evaluator, CIDR matcher, `.htpasswd`/`.htgroup` verifiers, and lock-free `MAP_SHARED` brute-force tracker.
- `src/w3p_htaccess.cpp` — OpenLiteSpeed LSIAPI bridge exporting `w3p_htaccess` (`LSI_HKPT_URI_MAP`, `LSI_HKPT_RCVD_RESP_HEADER`, `LSI_HKPT_HTTP_END`, and inline `ErrorDocument` request handler).
- `tests/test_htaccess_engine.cpp` — Standalone C++ unit test suite (no root or OLS daemon required).
- `scripts/smoke_test_ols.sh` — End-to-end `curl` smoke test against a running local OpenLiteSpeed instance.
- `Makefile` — Builds `w3p_htaccess.so` and runs `test_htaccess_engine`.

---

## Supported Directives

| Category | Supported Directives | Notes |
| :--- | :--- | :--- |
| **Headers** | `Header [always\|onsuccess] set\|setifempty\|append\|merge\|add\|unset\|edit\|edit*`<br>`RequestHeader set\|setifempty\|unset` | Supports `env=[!]VAR` conditions and `$0`–`$9` backreferences in `edit`/`edit*`. `RequestHeader` updates `HTTP_*` CGI/PHP environment variables. |
| **Redirects** | `Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch` | Statuses `301`, `302`, `303`, `307`, `308`, `410` (`gone`), plus `$0`–`$9` regex capture substitution. |
| **Access Control** | `Order Allow,Deny` / `Order Deny,Allow`, `Allow from`, `Deny from`, `Satisfy Any\|All`<br>`Require all granted\|denied`, `Require ip`, `Require not ip`, `Require env`, `Require not env`<br>`<RequireAll>`, `<RequireAny>`, `<RequireNone>` | Full IPv4, IPv6, and `::ffff:a.b.c.d` CIDR matching. |
| **Authentication** | `AuthType Basic`, `AuthName`, `AuthUserFile`, `AuthGroupFile`<br>`Require valid-user`, `Require user`, `Require group` | `.htpasswd` supports `$apr1$` (Apache MD5), `{SHA}` (Base64 SHA-1), `$2y$`/`$2a$`/`$2b$` (bcrypt), `$5$`/`$6$` (SHA-256/512), and DES `crypt_r`. Paths are confined inside the vhost root. |
| **Containers & Scoping** | `<IfModule [!]...>`, `<Files ...>`, `<FilesMatch ...>`, `<Limit ...>`, `<LimitExcept ...>` | `<Files>`/`<FilesMatch>` scopes access control, `Header`/`RequestHeader`, `ForceType`, `Expires*`, `SetEnv`, and `BruteForce*`. |
| **Caching (`mod_expires`)** | `ExpiresActive On\|Off`, `ExpiresDefault`, `ExpiresByType` | Supports `"access plus N seconds\|minutes\|hours\|days\|weeks\|months\|years"` and `A<sec>`/`M<sec>`, plus `type/*` wildcards. Emits `Cache-Control: max-age=...` and `Expires`. |
| **Environment** | `SetEnv`, `UnsetEnv`, `SetEnvIf`, `SetEnvIfNoCase`, `BrowserMatch`, `BrowserMatchNoCase` | Supports `Request_URI`, `Remote_Addr`, `Host`, `User-Agent`, `Referer`, `Request_Method`, `Query_String`, and arbitrary request headers. |
| **Directory & MIME** | `Options -Indexes\|+Indexes`, `DirectoryIndex`, `ForceType`, `AddType` | `DirectoryIndex` performs internal URI rewrite to the first existing index file; `Options -Indexes` denies empty directory listings with `403`. |
| **Error Pages** | `ErrorDocument <code> <target>` | Supports `/local/path` internal redirects, `http(s)://` redirects, and inline text/HTML strings for module denials (`401`/`403`/`429`) and missing static `404` paths. |
| **Brute Force Protection** | `BruteForceProtection On\|Off`, `BruteForceAllowedAttempts`, `BruteForceWindow`, `BruteForceBlockDuration`, `BruteForceAction`, `BruteForceMethod`, `BruteForceProtectedPaths`, `BruteForceWhitelist` | Lock-free `MAP_SHARED \| MAP_ANONYMOUS` 16,384-slot table shared across OLS workers; defaults to `POST` on `/wp-login.php` and `/xmlrpc.php`, returning `429` (or `403`) + `Retry-After`. |
| **PHP INI Overrides** | `php_value`, `php_flag` (via W3Panel `.user.ini` sync) | Stock OLS `ls.h` v1.2 does not expose internal `HttpContext::getPHPConfig()` `SpecialEnv`. W3Panel enables `LSPHP_ENABLE_USER_INI=on` and provides `sync_htaccess_php_user_ini()` to mirror safe directives into `.user.ini` while blocking `php_admin_*`, `open_basedir`, `disable_functions`, etc. |

---

## `.htaccess` Examples

### 1. Headers & `RequestHeader`
```apache
<IfModule mod_headers.c>
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set X-Content-Type-Options "nosniff"
    Header setifempty Cache-Control "public, max-age=3600"
    Header append Vary "Accept-Encoding"
    Header merge Cache-Control "no-transform"
    Header add X-Notice "line-1"
    Header unset X-Powered-By

    # Regex find-and-replace (`edit` = first match, `edit*` = all matches)
    Header edit Set-Cookie "^(PHPSESSID=[^;]+)$" "$1; HttpOnly; SameSite=Lax"
    Header edit* X-Tags "old" "new"

    # Conditional on environment variable
    Header set X-Bot "true" env=IS_BOT
    Header set X-Human "true" env=!IS_BOT

    # Sets HTTP_X_CUSTOM_APP for PHP/CGI
    RequestHeader set X-Custom-App "w3panel"
    RequestHeader unset X-Debug
</IfModule>
```

### 2. Redirects (`Redirect` & `RedirectMatch`)
```apache
Redirect 301 /old-path /new-path
RedirectPermanent /legacy /v2
RedirectTemp /promo /sale
Redirect gone /deprecated
RedirectMatch 302 ^/blog/([0-9]+)$ /articles/$1
```

### 3. Access Control (`Order`/`Allow`/`Deny` & Apache 2.4 `Require`)
```apache
# Legacy Apache 2.2 IPv4/IPv6 CIDR
Order Allow,Deny
Allow from 10.0.0.0/8 2001:db8::/32
Deny from 10.0.0.99

# Apache 2.4 boolean authz
<RequireAll>
    Require all granted
    Require not ip 198.51.100.0/24
    Require not env BLOCK_USER
</RequireAll>
```

### 4. HTTP Basic Authentication (`.htpasswd` & `.htgroup`)
```apache
AuthType Basic
AuthName "Admin Portal"
AuthUserFile ../../.htpasswd
AuthGroupFile ../../.htgroup

# Allow office IP OR authenticated admin group member
<RequireAny>
    Require ip 10.10.0.0/16
    Require group admins
</RequireAny>
```

### 5. `<Files>`, `<FilesMatch>`, `<Limit>`, `<LimitExcept>`
```apache
<Files "wp-config.php">
    Require all denied
</Files>

<Files "xmlrpc.php">
    <Limit POST>
        Require all denied
    </Limit>
</Files>

<FilesMatch "\.(css|js|png|webp)$">
    Header set Cache-Control "public, max-age=2592000"
    ExpiresActive On
    ExpiresDefault "access plus 30 days"
    SetEnv IS_STATIC 1
</FilesMatch>
```

### 6. Caching (`mod_expires`)
```apache
<IfModule mod_expires.c>
    ExpiresActive On
    ExpiresDefault "access plus 1 hour"
    ExpiresByType text/css "access plus 7 days"
    ExpiresByType image/* "access plus 1 month"
    ExpiresByType application/javascript "A86400"
</IfModule>
```

### 7. Environment Variables (`SetEnv`, `SetEnvIf`, `BrowserMatch`)
```apache
SetEnv APP_ENV production
UnsetEnv DEBUG_MODE

SetEnvIf Request_URI "^/api/" IS_API=1
SetEnvIfNoCase User-Agent "Googlebot" IS_BOT=1
BrowserMatch "MSIE" OLD_IE=1
BrowserMatchNoCase "curl" IS_CURL
```

### 8. `Options -Indexes`, `DirectoryIndex`, `ForceType`, `AddType`, `ErrorDocument`
```apache
Options -Indexes
DirectoryIndex home.html index.php index.html

AddType application/wasm .wasm
<Files "feed.custom">
    ForceType application/rss+xml
</Files>

ErrorDocument 404 /404.html
ErrorDocument 403 "Access Blocked"
ErrorDocument 401 https://example.test/login
```

### 9. Brute Force Protection
```apache
BruteForceProtection On
BruteForceAllowedAttempts 5
BruteForceWindow 300
BruteForceBlockDuration 600
BruteForceAction 429
BruteForceMethod POST
BruteForceProtectedPaths /wp-login.php /xmlrpc.php /admin/login
BruteForceWhitelist 10.0.0.0/8 192.168.1.50
```

### 10. PHP Directives (Synced to `.user.ini` by W3Panel)
```apache
php_value memory_limit 512M
php_value upload_max_filesize 64M
php_flag display_errors Off
```

---

## Security & Performance Guardrails

- **Path confinement:** `.htaccess` traversal stops at `doc_root` (up to `htaccess_max_depth`, default `16`). `AuthUserFile` and `AuthGroupFile` are resolved with `realpath()` and rejected if outside `vhost_root`.
- **Bounded parsing:** `.htaccess` and `.htpasswd` reads are capped at `512 KB` and `1024` directives; regexes use POSIX `REG_EXTENDED` capped at `512` characters.
- **Caching:** Parsed `.htaccess` ASTs are cached per directory with `stat()` `mtime`/size validation and configurable TTL (`htaccess_cache_ttl`, default `2000 ms`).

---

## Setup in OpenLiteSpeed

### Option A: Automatic Setup via W3Panel

When W3Panel configures or switches to OpenLiteSpeed (`ensure_webserver_configured('openlitespeed')` or `switch_webserver('openlitespeed')`), it automatically compiles `w3p_htaccess.so` (if `g++`/`make` are present), copies it to `/usr/local/lsws/modules/w3p_htaccess.so`, and writes the `module w3p_htaccess` block into `/usr/local/lsws/conf/httpd_config.conf`.

To trigger this manually from the W3Panel project root:

```bash
sudo ./venv/bin/python -c "import os, django; os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'panel.settings'); django.setup(); from services.webserver import ensure_webserver_configured, reload_webserver; print(ensure_webserver_configured('openlitespeed')); print('reloaded:', reload_webserver('openlitespeed'))"
```

---

### Option B: Manual Setup (Standalone OpenLiteSpeed)

#### 1. Install build prerequisites (Debian/Ubuntu)
```bash
sudo apt-get update && sudo apt-get install -y g++ make
```

#### 2. Compile `w3p_htaccess.so` and run unit tests
```bash
make -C services/webserver/ols_htaccess clean all test
```

#### 3. Copy the module into OpenLiteSpeed's `modules` directory
```bash
sudo cp services/webserver/ols_htaccess/w3p_htaccess.so /usr/local/lsws/modules/w3p_htaccess.so
sudo chmod 755 /usr/local/lsws/modules/w3p_htaccess.so
```

#### 4. Register the module in OpenLiteSpeed
Either edit `/usr/local/lsws/conf/httpd_config.conf` and add:

```text
module w3p_htaccess {
  ls_enabled              1
  htaccess_cache_ttl      2000
  htaccess_max_depth      16
}
```

Or add it from the **OpenLiteSpeed WebAdmin Console** (`https://<server-ip>:7080`):
1. Go to **Server Configuration → Modules → Add**.
2. Set **Module** = `w3p_htaccess`, **Enable** = `Yes`.
3. Optionally set **Module Parameters**:
   ```text
   htaccess_cache_ttl 2000
   htaccess_max_depth 16
   ```
4. Save the configuration.

*(Optional per-vhost override: the `htaccess_cache_ttl` and `htaccess_max_depth` parameters can also be customized inside a specific VirtualHost's module settings. Note that `w3p_htaccess` works alongside OLS's `rewrite { enable 1; autoLoadHtaccess 1 }` for `RewriteRule`/`RewriteCond`.)*

#### 5. Validate configuration and restart OpenLiteSpeed
```bash
sudo /usr/local/lsws/bin/openlitespeed -t
sudo /usr/local/lsws/bin/lswsctrl restart
```

#### 6. Verify the module loaded
```bash
sudo grep -i "w3p_htaccess" /usr/local/lsws/logs/error.log | tail -n 10
```
Expected output:
```text
[w3p_htaccess] Initialized (cache_ttl=2000ms, max_depth=16)
```

---

## Live OLS HTTP Smoke Test & Uninstall

### Live Smoke Test (Default `Example` VHost)
```bash
sudo bash services/webserver/ols_htaccess/scripts/smoke_test_ols.sh http://127.0.0.1:8088
```

### Disable or Remove the Module
1. Remove the `module w3p_htaccess { ... }` block from `/usr/local/lsws/conf/httpd_config.conf` (or disable it in WebAdmin → **Server Configuration → Modules**).
2. Optionally remove the binary:
   ```bash
   sudo rm -f /usr/local/lsws/modules/w3p_htaccess.so
   ```
3. Restart OpenLiteSpeed:
   ```bash
   sudo /usr/local/lsws/bin/lswsctrl restart
   ```
