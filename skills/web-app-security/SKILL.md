---
name: web-app-security
description: Secure a web application or HTTP API - authentication, sessions and JWTs, OAuth/OIDC, authorization, input validation, CSRF, CORS, security headers and CSP, cookies, rate limiting, file uploads, error handling - and check a running site's response headers. Use when building or reviewing login, signup, password reset, API endpoints, middleware or server configuration, when adding security headers or CORS, or when asked to harden or pen-test-prep a web app.
argument-hint: "[path or URL]"
compatibility: Python 3.9+. Network access to the URL being checked.
metadata:
  version: "2.0.0"
---

# Web application security

`${CLAUDE_SKILL_DIR}` is this skill's directory if your host does not substitute it.

## 1. Learn the stack

Identify the framework, where routes are defined, the authentication mechanism (session cookie, JWT,
OAuth/OIDC, API key), where authorization is enforced, and what sits in front (reverse proxy, CDN, gateway).
Much of web security is configuration of what the framework already provides: check the defaults were not
switched off before proposing custom code.

## 2. Review against the checklist

Work through [references/checklist.md](references/checklist.md) for the areas the task touches. When
reviewing the whole app, do all of it; when building a feature, do the sections it involves. For every
"no", point at the file and line and propose the specific change.

The areas, in the order that usually pays off:

1. **Authorization** on every endpoint and every object (the top real-world API flaw).
2. **Authentication and sessions:** password handling, session lifecycle, token verification, reset flows.
3. **Input and output handling:** validation at the boundary, parameterized queries, output encoding.
4. **Browser protections:** CSRF, CORS, cookies, security headers, CSP.
5. **Abuse resistance:** rate limiting, payload limits, enumeration.
6. **Operational:** errors, logging, secrets, TLS, dependency and config hygiene.

For tracing injection sinks in the code, use the `secure-code-review` skill alongside this one.

## 3. Check the running app's headers

For a URL the user owns or is authorized to test (a local dev server is ideal):

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/check_headers.py" http://localhost:3000
python3 "${CLAUDE_SKILL_DIR}/scripts/check_headers.py" https://staging.example.com --json
```

It sends one GET with a probe `Origin` header and grades transport, HSTS, CSP, framing, MIME sniffing,
referrer and permissions policies, cookie flags, CORS reflection and version disclosure. It sends no
credentials and prints cookie names only. `--fail-on info|low|medium|high|never` sets the exit threshold.

Only run it against hosts the user controls or has permission to test. Do not point it at third-party
sites, and do not use it to probe for vulnerabilities beyond the single request it makes. On `localhost`
the transport, HSTS and `Secure`-cookie checks are skipped because they do not apply.

Check the pages that matter, not just `/`: a logged-in page, an API endpoint, and an error page often
return different headers.

## 4. Fix

[references/headers.md](references/headers.md) has the recommended header set and where to configure it in
common stacks. Guidance for the fixes that go wrong most often:

- **CSP:** deploy as `Content-Security-Policy-Report-Only` first, watch what it would block, then enforce.
  Prefer nonces or hashes over host allow-lists. Do not "fix" a CSP violation by adding `'unsafe-inline'`.
- **CORS:** an exact allow-list compared with string equality. Never reflect the request origin, never
  trust `null`, never pair a wildcard with credentials. If the API uses bearer tokens, not cookies, it
  usually does not need `Allow-Credentials` at all.
- **Cookies:** `Secure; HttpOnly; SameSite=Lax` as the baseline for session cookies, `__Host-` prefix where
  the app allows it.
- **HSTS:** start with a short `max-age`, confirm every subdomain serves HTTPS, then raise it. Do not add
  `preload` unless the user explicitly wants it: it is hard to undo.
- **Authorization:** add the check in one shared place (middleware, policy object, query scope) and write a
  test that calls the endpoint as the wrong user.

Re-run the header check after the change, and run the app's tests: headers and auth changes break things
in ways that are obvious only at runtime.

## Limits

This skill reviews code and configuration and grades one HTTP response. It is not a penetration test: it
does not crawl, fuzz, authenticate or attempt exploitation. Recommend a proper assessment for anything
handling money, health data or credentials at scale.
