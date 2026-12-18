# Web application and API security checklist

Each line is a question to answer "yes" with evidence from the code or configuration.

## Authorization

- [ ] Every route is protected by default; public routes are an explicit, short allow-list.
- [ ] Every handler that takes an object ID verifies the caller may access *that object* (ownership or
      tenant scope in the query itself, not a check that can be skipped).
- [ ] Authorization is enforced on the server for every request, including API calls the UI never makes.
- [ ] Admin and internal endpoints require an admin role server-side and are not merely hidden.
- [ ] Writable fields are allow-listed per endpoint; clients cannot set `role`, `owner_id`, `price`,
      `verified` or similar.
- [ ] Tenant ID comes from the authenticated session, never from the request.
- [ ] List and search endpoints filter by the caller's scope; GraphQL resolvers each enforce access and
      queries have depth and complexity limits.
- [ ] There are tests that call endpoints as an unauthenticated user, the wrong user and the wrong tenant.

## Authentication

- [ ] Passwords are hashed with Argon2id, bcrypt or scrypt using a maintained library, with per-user salts.
- [ ] Minimum length is enforced (12+ recommended), long passphrases are accepted, known-breached passwords
      are rejected, and no arbitrary composition rules or silent truncation exist.
- [ ] Login, registration and reset return the same response whether or not the account exists.
- [ ] Login, OTP, reset and verification endpoints are rate limited per account and per client.
- [ ] MFA is available, and required for administrators.
- [ ] Reset, invite and magic-link tokens are random (CSPRNG, 128+ bits), single-use, short-lived, stored
      hashed and bound to the account.
- [ ] Changing the password or email requires re-authentication and notifies the old address.
- [ ] Secrets are compared in constant time.

## Sessions and tokens

- [ ] A new session identifier is issued at login and on privilege change.
- [ ] Logout and password change invalidate sessions server-side.
- [ ] Sessions have idle and absolute timeouts.
- [ ] Session cookies are `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, and scoped narrowly.
- [ ] Tokens are not placed in URLs and not stored in `localStorage` for browser apps.
- [ ] JWTs: the algorithm is fixed server-side; signature, `exp`, `iss` and `aud` are verified; lifetimes are
      short; there is a revocation or rotation strategy for refresh tokens; signing keys are not in the repo.
- [ ] OAuth/OIDC: authorization code flow with PKCE; `state` and `nonce` validated; redirect URIs matched
      exactly; ID token signature and audience verified; tokens from one client not accepted by another.
- [ ] API keys are stored hashed, shown once, scoped, revocable, and identified by a non-secret prefix.

## Input handling

- [ ] All input (body, query, path, headers, cookies, files) is validated against a schema at the boundary:
      type, length, range, format, allowed values. Unknown fields are rejected or dropped.
- [ ] Database access uses parameterized queries or an ORM; dynamic identifiers use an allow-list.
- [ ] No user input reaches a shell, `eval`, a template source, a deserializer or a file path unchecked.
- [ ] Server-side fetches of user-supplied URLs are allow-listed or blocked from internal address ranges,
      with redirects re-validated.
- [ ] Request body size, multipart parts, JSON depth and pagination limits are capped.
- [ ] Regular expressions applied to user input are safe from catastrophic backtracking.

## Output handling

- [ ] Template auto-escaping is on; raw-HTML sinks are rare, reviewed and fed only sanitized content.
- [ ] User-supplied URLs are restricted to `http`/`https` before being used in `href` or `src`.
- [ ] API responses return only the fields the caller needs, via explicit serializers.
- [ ] JSON responses use `Content-Type: application/json`; user files are served with a safe content type
      and `Content-Disposition: attachment` from a separate origin where possible.
- [ ] Redirect targets are relative paths or exact allow-listed hosts.

## CSRF and cross-origin

- [ ] State-changing requests authenticated by cookie require a CSRF token or a custom header checked
      server-side, with `SameSite` cookies as defense in depth.
- [ ] No state changes happen on `GET`.
- [ ] CORS allows only an exact list of origins; the origin is never reflected; `null` is not trusted;
      credentials are allowed only where needed.
- [ ] `postMessage` handlers verify `event.origin`; senders specify a target origin.
- [ ] WebSocket handshakes check `Origin` and authenticate the connection.

## File uploads

- [ ] Size, count and type are limited; type is verified from content, not extension or client header.
- [ ] Stored names are generated server-side; files live outside the web root or in object storage.
- [ ] Uploaded content is never executed or interpreted (no SVG or HTML served inline from the app origin).
- [ ] Image and document processing runs with patched libraries, limits and a sandbox where feasible.

## Abuse resistance

- [ ] Rate limits exist per identity and per IP on authentication, expensive operations and anything that
      sends email or SMS or costs money per call.
- [ ] Sequential or guessable identifiers are not the only protection on a resource.
- [ ] Idempotency keys or atomic operations protect payments, redemptions and other single-use actions.
- [ ] Bulk endpoints (export, search, batch) are bounded and audited.

## Errors, logging and monitoring

- [ ] Production responses contain no stack traces, SQL, file paths or framework debug pages; debug mode
      is off.
- [ ] Authentication events, authorization failures, admin actions and data exports are logged with actor,
      target, time and source.
- [ ] Logs contain no passwords, tokens, session IDs, full card numbers or unnecessary personal data.
- [ ] Alerts exist for spikes in failed logins, 403s and 5xx responses.

## Transport and configuration

- [ ] HTTPS only, with HTTP redirected; modern TLS configuration; HSTS enabled.
- [ ] Security headers are set (see `headers.md`) on every response, including errors and API responses.
- [ ] Secrets come from the environment or a secret manager, never the repository or client bundle.
- [ ] The app trusts `X-Forwarded-*` and `Host` only from its own proxy; host header is validated.
- [ ] Default accounts, sample apps, directory listings, source maps, `.git` and admin consoles are not
      exposed.
- [ ] Dependencies are audited and the framework is on a supported version.
