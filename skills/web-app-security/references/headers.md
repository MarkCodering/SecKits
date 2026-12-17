# Security headers

## Recommended baseline

| Header | Value | Notes |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | HTTPS responses only. Start lower (e.g. `max-age=300`) and raise once every subdomain is on HTTPS. Add `preload` only deliberately. |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'` | Generate a fresh nonce per response. Roll out with `-Report-Only` first. |
| `X-Content-Type-Options` | `nosniff` | Every response. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | `no-referrer` for sensitive apps. |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | List the features you do not use. |
| `X-Frame-Options` | `DENY` | Legacy fallback for `frame-ancestors`. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates the window from cross-origin openers. |
| `Cross-Origin-Resource-Policy` | `same-origin` | `cross-origin` only for assets meant to be embedded elsewhere. |
| `Cache-Control` | `no-store` | On responses containing personal or account data. |

Remove: `X-Powered-By`, version numbers in `Server`, `X-AspNet-Version`. Do not add `X-XSS-Protection`
(set it to `0` if a framework adds it; the legacy filter caused vulnerabilities).

For JSON APIs that never serve HTML: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
plus `nosniff`, HSTS and `Cache-Control`.

## Cookies

```
Set-Cookie: __Host-session=<opaque random id>; Path=/; Secure; HttpOnly; SameSite=Lax
```

- `Secure` always; `HttpOnly` for anything JavaScript does not need; `SameSite=Lax` by default, `Strict`
  for high-value apps, `None` only for genuine cross-site use and only with `Secure`.
- The `__Host-` prefix forces `Secure`, `Path=/` and no `Domain`, which blocks subdomain cookie injection.
- A CSRF token cookie that a script must read cannot be `HttpOnly`; keep it separate from the session.

## CORS

Decide with an allow-list, not a pattern:

```
allowed = {"https://app.example.com", "https://admin.example.com"}
if request.origin in allowed:
    Access-Control-Allow-Origin: <that exact origin>
    Vary: Origin
    Access-Control-Allow-Credentials: true     # only if cookies are actually needed
```

- Never echo back whatever `Origin` arrives. Never allow `null`. Never use suffix or substring matching
  (`endswith("example.com")` also matches `evilexample.com`).
- `Access-Control-Allow-Origin: *` is acceptable only for public, unauthenticated, read-only resources.
- Always send `Vary: Origin` when the value depends on the request.

## Where to set them

| Stack | How |
|---|---|
| Express / Node | The `helmet` middleware sets most of the baseline; configure its `contentSecurityPolicy` with nonces; `cors` package with an explicit `origin` array; `app.disable('x-powered-by')`. |
| Next.js | `headers()` in `next.config.js` for static headers; middleware for a per-request CSP nonce. |
| Django | `SecurityMiddleware` with `SECURE_HSTS_SECONDS`, `SECURE_SSL_REDIRECT`, `SECURE_CONTENT_TYPE_NOSNIFF`, `SECURE_REFERRER_POLICY`; `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`; `X_FRAME_OPTIONS = "DENY"`; built-in CSP support in recent versions or `django-csp`; `django-cors-headers` with `CORS_ALLOWED_ORIGINS`. Run `manage.py check --deploy`. |
| Flask | `flask-talisman` for headers and CSP; `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`; `flask-cors` with explicit origins. |
| FastAPI / Starlette | A small middleware that sets the headers on every response; `CORSMiddleware` with an explicit `allow_origins` list; `TrustedHostMiddleware`. |
| Rails | `config.force_ssl = true`; `config.content_security_policy` with nonces; default headers in `config.action_dispatch.default_headers`; `rack-cors` with explicit origins. |
| Spring Boot | Spring Security's `headers()` DSL (HSTS, frame options, CSP, referrer policy); `CorsConfiguration` with explicit origins; `server.servlet.session.cookie.*` properties. |
| ASP.NET Core | `UseHsts()`, `UseHttpsRedirection()`, a header middleware or a maintained package; `AddCors` with `WithOrigins(...)`; cookie options `SecurePolicy`, `HttpOnly`, `SameSite`. |
| Go `net/http` | A wrapping handler that sets the headers; a CORS library configured with an explicit origin list; `http.Cookie{Secure, HttpOnly, SameSite}`. |
| nginx / Caddy / CDN | `add_header ... always;` (nginx drops headers on error responses without `always`, and a location-level `add_header` replaces inherited ones). Good for static headers; a per-request CSP nonce must come from the app. |

Set each header in one layer. Duplicated or conflicting headers from the app and the proxy are a common
source of broken policies.

## Rolling out a Content-Security-Policy

1. Inventory what the pages load: scripts, styles, images, fonts, frames, API and WebSocket endpoints.
2. Ship the policy as `Content-Security-Policy-Report-Only` with a reporting endpoint.
3. Fix violations by moving inline scripts and handlers into files or giving them a nonce, not by
   loosening the policy.
4. Enforce, keep reporting on, and treat new violations as either a bug or an attack.

A strict policy uses nonces or hashes with `'strict-dynamic'`; fallback keywords such as `'unsafe-inline'`
and `https:` alongside a nonce are ignored by modern browsers and exist for old ones.
