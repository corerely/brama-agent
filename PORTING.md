# PHP agent port map and upstream notices

Brama is distributed under the GNU Affero General Public License version 3, without warranty. See [LICENSE](LICENSE).

Brama adapts code from [BunkerWeb 1.6.17](https://github.com/bunkerity/bunkerweb/tree/v1.6.17), copyright (C) Bunkerity, licensed under the GNU Affero General Public License version 3. The paths in this table are relative to the BunkerWeb source tree.

| Brama file | BunkerWeb source | Port details |
| --- | --- | --- |
| `src/Antibot.php`, `src/ChallengeGate.php` | `src/common/core/antibot/antibot.lua` | Challenges run after earlier firewall checks. As upstream, no request header exempts a request. Unlike upstream, a POST is never challenged: it goes on to the application so a form is not lost, or is refused when Automatic suspects the visitor and the URL is not a form page (ADR 0011). Brama selects the strongest match across direct and aggregate rules and Under Attack. Verified search crawler exemptions use signed IP ranges. |
| `src/ApcuStore.php` | `src/common/core/limit/limit.lua` | `limit_req_local` and `limit_req_timestamps`. |
| `src/BadBehavior.php` | `src/common/core/badbehavior/badbehavior.lua` | `badbehavior:log`, `badbehavior:timer`, and `badbehavior:increase`. The agent serves one site and caps its own event log, so it omits ban scopes and report limits. A new ban can replace one lifted by a Brama Cloud unban. |
| `src/Ban.php` | `src/bw/lua/bunkerweb/utils.lua`, `src/common/confs/server-http/access-lua.conf` | `utils.is_banned`, `utils.add_ban`, and the access check. Brama adds detect-mode bans and omits ban scopes, the ban lease, and TLS markers. A cloud unban leaves the stored ban in place and skips it during the check if the ban predates the unban. Sync cannot access php-fpm's APCu. See ADR 0008. |
| `src/Blacklist.php` | `src/common/core/blacklist/blacklist.lua` | IP, user agent, and URI checks with their `IGNORE_` lists, and `get_data` for the reason. The agent checks each request so list changes apply immediately. |
| `src/BlockPage.php` | `src/common/core/errors/errors.lua`, `src/common/core/errors/files/error.html` | `errors:render_template`, its default text, and the fields shown on the error page. Brama uses a shorter template and omits the `Strict-Transport-Security` and `Permissions-Policy` headers. It leaves the `Server` header in place. See Phase 1 decision A1.9. |
| `src/CaptchaChallenge.php`, `src/ChallengePage.php` | `src/common/core/antibot/antibot.lua`, `src/common/core/antibot/files/` | The engine generates image CAPTCHAs locally with GD, using a fixed alphabet without lookalike characters instead of `ANTIBOT_CAPTCHA_ALPHABET`, and serves all three challenge types on the original URL. Signed policy supplies presentation settings. Challenge responses set `private, no-store, max-age=0` to preserve visitor cookies through Magento's Varnish VCL. |
| `src/ChallengeAttempt.php`, `src/ChallengeCookie.php`, `src/ChallengeSession.php` | `src/common/core/antibot/antibot.lua`, `src/common/core/sessions/sessions.lua`, `src/bw/lua/bunkerweb/utils.lua` | Brama signs attempts and host-only cookies with site-specific key material supplied by bundle sync. The engine tracks challenge strength and expiry independently of the storefront session. |
| `src/Duration.php` | `src/bw/lua/bunkerweb/duration.lua` | `duration.parse_duration`. The duration tests cover the upstream parsing behavior. |
| `src/EnvFile.php` | `src/common/utils/env_file.py` | The `KEY=value` reading of `parse_env_lines` for `variables.env`. List values split on whitespace like Lua's `gmatch("%S+")`. |
| `src/EventLog.php` | `src/common/core/metrics/metrics.lua`, `src/common/core/badbehavior/badbehavior.lua` | The blocked-request record of `metrics:log` and the field truncation in `badbehavior:timer`. Brama records the host, country and network, limits field sizes and omits network and hostname matches when anonymising. |
| `src/IpNetworks.php` | `src/bw/lua/bunkerweb/utils.lua`, `src/deps/src/lua-resty-ipmatcher` | `utils.is_ip_in_networks` delegates to `resty.ipmatcher` (Apache-2.0). Brama implements the parsing and matching rules in PHP. |
| `src/JavaScriptChallenge.php` | `src/common/core/antibot/antibot.lua`, `src/common/core/antibot/files/javascript.html` | Decimal nonce proof of work with the upstream default of 16 leading zero bits in SHA-256. Brama uses a signed attempt’s MAC as the prefix and Web Crypto for browser hashing. |
| `src/Limit.php` | `src/common/core/limit/limit.lua` | Per-client limits from `limit:access` and `limit_req`. Global and connection limits are outside the MVP. |
| `src/LocalSettings.php` | `src/common/core/realip/plugin.json`, `src/common/core/realip/confs/server-http/real-ip.conf`, `src/common/core/redis/plugin.json`, `src/bw/lua/bunkerweb/clusterstore.lua` | Real IP and Redis settings. Brama adds `BRAMA_CLOUD_URL`, `SITE_KEY`, `REDIS_PREFIX`, and `SELF_CHECK_*`. |
| `src/NginxUri.php` | `src/bw/lua/bunkerweb/helpers.lua` | `ctx.bw.uri` comes from `var.uri`. The agent adapts nginx's URI parser, listed below. |
| `src/Override.php` | | Brama adds the `OVERRIDE_ALLOW_*` and `OVERRIDE_BLOCK_*` settings and uses the whitelist and blacklist matchers. |
| `src/Patterns.php` | `src/bw/lua/bunkerweb/utils.lua` | `utils.regex_match` as used by the whitelist and blacklist. |
| `src/RealIp.php` | `src/common/core/realip/plugin.json`, `src/common/core/realip/confs/server-http/real-ip.conf` | The realip plugin configures nginx's `set_real_ip_from`, `real_ip_header`, and `real_ip_recursive`. The PHP agent adapts the nginx implementation listed below. |
| `src/RedisStore.php` | `src/common/core/limit/limit.lua` | Redis scripts from `limit_req_redis` and `limit_req_global_redis`. |
| `src/ResponseEdits.php` | `src/common/core/headers/headers.lua`, `src/common/core/headers/plugin.json`, `src/common/core/headers/confs/server-http/cookies.conf` | Three empty-by-default line lists replace upstream numbered header and cookie entries, default header removals, and automatic Secure on HTTPS. Header and cookie rules apply to application responses. Managed and essential headers and Brama challenge cookies are protected. Named rules outrank an explicit wildcard. Cookie rules preserve separate Set-Cookie lines and replace SameSite instead of appending a conflicting attribute. |
| `src/ResponseHeaders.php` | `src/common/core/headers/headers.lua`, `src/common/core/headers/plugin.json` | All seven security headers are individually off by default. Brama takes an HSTS max age in seconds and builds the header with separate subdomain and preload switches, both off by default. It sends HSTS only on direct or trusted forwarded HTTPS. Report-only CSP changes only the report-only header, so an existing enforced policy stays in place. Brama accepts one Referrer-Policy directive, preserves application values unless replaced and preserves its own block and challenge page headers. PHP runs the policy just before sending headers. |
| `src/Request.php` | `src/bw/lua/bunkerweb/helpers.lua` | The `remote_addr`, `uri`, `http_user_agent`, `request_method`, and `request_uri` fields of `ctx.bw`. Brama adds the host, for its events. |
| `src/SecurityMode.php` | `src/common/settings.json`, `src/bw/lua/bunkerweb/utils.lua` | `SECURITY_MODE` and `utils.get_security_mode`. |
| `src/Sync/Mapping.php` | `src/common/core/blacklist/blacklist.lua`, `src/common/core/whitelist/whitelist.lua`, `src/common/core/limit/limit.lua`, `src/common/core/badbehavior/badbehavior.lua` | Merging list files with inline settings, pairing `LIMIT_REQ_URL` with `LIMIT_REQ_RATE` in `limit:init`, and reading settings in `badbehavior:log`. |
| `src/Sync/PolicySettings.php` | `src/common/core/badbehavior/plugin.json` | The checks of the status codes and, with an end anchor added, the threshold. The rest is Brama's own. |
| `src/Crawlers.php` | `src/bw/lua/bunkerweb/utils.lua` | The cached results of `utils.get_rdns` and `utils.rdns_forward_confirmed`. Brama checks names in cron, caches verified names in Redis or files and includes ordinary visitors for hostname blocks (ADR 0015). |
| `src/AccessList.php`, `src/Greylist.php` | `src/common/core/greylist/greylist.lua` | The whitelist, blacklist and greylist share the IP, ASN, verified suffix, user agent and URI matchers. ADR 0015 covers an empty list and unavailable ASN data. |
| `src/Country.php` | `src/common/core/country/country.lua` | Cloud expands groups into codes. The agent checks known countries after the greylist. |
| `src/Whitelist.php` | `src/common/core/whitelist/whitelist.lua` | IP, user agent, URI and rDNS checks. Brama skips URI rules for targets with a dot segment. A verified name comes from the saved results, a suffix must start with a dot, and the bundle's Google and Bing ranges count as verified while the list holds both names (ADR 0013). Both lists also match ASNs. Header checks remain deferred. |

## E6.5 HTTP controls

The upstream paths below are relative to BunkerWeb 1.6.17's `src/common/`. See the [settings map](../docs/settings-map.md) for the policy keys.

All five features start off. In detect mode the engine reports what would change and leaves requests and responses untouched. Only traffic that reaches PHP is in scope. A cache hit or a file served directly by the web server can bypass the engine.

| Upstream source | BunkerWeb behaviour | Brama decision |
| --- | --- | --- |
| `core/order.json`, `confs/server-http/access-lua.conf`, `confs/server-http/header-lua.conf` | After limits, access checks run in order through Basic Auth, methods, CORS and antibot. A whitelist match ends access checks. Header processing runs separately. | Keep that order. Whitelist and override allows still require Basic Auth and permitted methods. They skip optional CORS rejection, while the response still gets the configured headers. |
| `core/authbasic/authbasic.lua`, `core/authbasic/plugin.json` | One protected scope shares multiple users. The plugin hashes configured passwords during initialisation and records usernames. | Require direct HTTPS or HTTPS reported by a trusted proxy. Support multiple paths and explicit exclusions. Match exclusions against the normalized path and ignore them on targets containing dot segments. Preserve Authorization for the application. Brama Cloud keeps bcrypt hashes outside policy history. Requests served before PHP bypass the check. Count outcomes without logging credentials or usernames. Exclude initial prompts from bad behaviour counts. Count credential failures as 401 under the configured status and threshold rules, preserving the whitelist and override ban exemptions. |
| `core/misc/misc.lua`, `core/misc/plugin.json` | One method list defaults to `GET\|POST\|HEAD\|QUERY`. | Brama makes restriction opt-in and accepts space-delimited HTTP method tokens with literal path overrides. Magento gets GET, HEAD and POST, plus PUT and DELETE for REST. Return 405 with `Allow` for a disallowed method. Exempt valid preflights and verified challenge answers handled by the engine. |
| `core/headers/headers.lua`, `core/headers/plugin.json`, `core/headers/confs/server-http/cookies.conf` | Several headers and cookie flags have active defaults. A keep list preserves selected upstream headers. | Enable each header separately. Keep application headers unless explicitly replaced. Require separate choices for HSTS subdomains, preload and wildcard cookie rules. Custom rules can set and remove response headers and edit attributes on named application cookies. Protect essential headers from custom rules. Apply configured security headers to Brama responses, including redirects, preflights, blocks and challenges without weakening their own protections. PHP cannot remove a later web server header. |
| `core/cors/cors.lua`, `core/cors/plugin.json` | Site-wide origin matching supports regular expressions. Unmatched origins are denied by default. Preflight runs after authentication and method checks. | Manage CORS headers on selected paths or site-wide. Use exact origins or `*`, with no wildcard for credentials. Numbered rules match complete path segments in order. Block mode replaces application Access-Control headers and varies responses by Origin. Withhold permission by default and offer an explicit 403. Vary OPTIONS by requested method and headers as well. Check the requested method and headers before answering a preflight, and skip Basic Auth, method restrictions and antibot after the firewall checks. Emit credential permission for eligible preflights and actual responses. Max age uses integer seconds. |
| `core/redirect/confs/server-http/redirect.conf`, `core/redirect/plugin.json` | nginx location precedence selects a redirect before access checks. Rules default to 301, require an absolute URL and can append the entire request URI. | After checks, redirect GET and HEAD only. The first enabled exact, prefix or regular expression rule wins. Accept a local path or HTTPS URL and default to 302. Optionally scope rules by the Host received by PHP. Independent path and query switches append raw components to the configured destination. Cloud checks concrete redirect paths for cycles before saving. |

## nginx

Brama adapts parts of nginx 1.30.6, the version BunkerWeb builds under `src/deps/src/nginx`.

- `src/NginxUri.php` adapts `ngx_http_parse_complex_uri` in `src/http/ngx_http_parse.c` with slash merging enabled. See `NginxUriTest` for the nginx 1.30.6 fixtures.
- `src/RealIp.php` adapts `ngx_http_get_forwarded_addr_internal` in `src/http/ngx_http_core_module.c` and the address parsers and CIDR matching in `src/core/ngx_inet.c`. See `RealIpTest` for checks against nginx 1.28.3 and 1.30.6.

```text
Copyright (C) 2002-2021 Igor Sysoev
Copyright (C) 2011-2026 Nginx, Inc.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
```
