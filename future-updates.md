# Future Updates — OpenLiteSpeed Enhancements

> **STATUS: IMPLEMENTED** — All seven items below shipped (see `services/webserver/manager.py`,
> `tests/test_ols_roadmap.py`). Directive spellings verified against OpenLiteSpeed master
> source (phpIniOverride, module cache storagepath, quicEnable, enableBrCompress,
> useIpInProxyHeader) and docs.openlitespeed.org (mod_security module block, lswsctrl reload).
> Keep this file as the design reference for future OLS work.

Planned OpenLiteSpeed improvements for W3Panel (`services/webserver/manager.py`, `services/webserver/ols_htaccess/`, and related views).

---

## 1. Per-Tenant PHP Isolation (`phpIniOverride`)
- **Current state:** `_generate_openlitespeed_vhost_config()` runs `extprocessor` with per-tenant `extUser`/`extGroup` and `LSPHP_ENABLE_USER_INI=on`, while `create_user_php_pool()` sets `open_basedir`, `upload_tmp_dir`, and `session.save_path` only for Nginx/Apache PHP-FPM pools.
- **Planned update:** Emit `phpIniOverride` inside OLS `vhconf.conf` with `php_admin_value` for `open_basedir`, `upload_tmp_dir`, `session.save_path`, `memory_limit`, and `upload_max_filesize` so OLS matches PHP-FPM tenant isolation.

## 2. LSCache Integration (`cache 1.66` / `module cache`)
- **Current state:** OpenLiteSpeed 1.9.5 ships with built-in `cache 1.66` (`/usr/local/lsws/modules/cache.def`), not yet managed by W3Panel.
- **Planned update:** Add a server/site toggle to enable `module cache` in `httpd_config.conf`, configure per-vhost cache storage under `/usr/local/lsws/cachedata/`, and integrate with the WordPress wizard.

## 3. ModSecurity v3 WAF (`mod_security 1.5`)
- **Current state:** OpenLiteSpeed 1.9.5 includes `mod_security 1.5` (`libmodsecurity v3.0.17`), not yet exposed in W3Panel.
- **Planned update:** Add an optional WAF toggle in Admin/User site settings to configure `module mod_security` and OWASP Core Rule Set (CRS) rules per server or per site.

## 4. HTTP/3 (QUIC) & `443/udp` Firewall Support
- **Current state:** OpenLiteSpeed includes `lsquic 4.11.2`, and W3Panel's `W3HTTPS` listener listens on `*:443`, while UFW rules currently open TCP ports.
- **Planned update:** Ensure `443/udp` is opened in UFW when OpenLiteSpeed is active and expose QUIC/HTTP/3 listener configuration in `_sync_openlitespeed_httpd_config()`.

## 5. Security Headers & `proxy_real_ip` Parity in OLS VHosts
- **Current state:** Nginx and Apache vhost generators emit `X-Frame-Options`, `X-Content-Type-Options`, `X-XSS-Protection`, `Referrer-Policy`, and Cloudflare/proxy Real-IP rules (`Website.proxy_real_ip`), whereas `_generate_openlitespeed_vhost_config()` omits them.
- **Planned update:** Add matching security headers (`extraHeaders` / `context` or `w3p_htaccess`) and `useIpInProxyHeader` / trusted proxy configuration when `proxy_real_ip` is enabled.


## 6. Brotli Compression & Graceful Reload (`lswsctrl reload`)
- **Current state:** `_generate_openlitespeed_vhost_config()` sets `enableGzip 1`, and `reload_webserver('openlitespeed')` calls `lswsctrl restart`.
- **Planned update:** Enable Brotli compression alongside gzip for OLS vhosts and use `lswsctrl reload` when OpenLiteSpeed is already running.
