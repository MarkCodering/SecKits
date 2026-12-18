#!/usr/bin/env python3
"""Check the HTTP security headers, cookie flags and CORS behaviour of a URL you own or are authorized to test.

Standard library only. Sends one GET request (following up to 5 redirects) with a
probe Origin header, then grades what the server returned. It never sends
credentials and prints cookie names only, never values.

Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 request or usage error.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

PROBE_ORIGIN = 'https://seckits-origin-probe.example'
SEVERITY = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
SESSION_COOKIE = re.compile(r'(?i)sess|sid$|auth|token|jwt|login|remember|csrf|xsrf')
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1', '0.0.0.0'}


class RecordRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, timeout=15):
    """Return (final_url, status, headers, redirect_chain). headers is an email.message.Message."""
    redirects = RecordRedirects()
    opener = urllib.request.build_opener(redirects)
    req = urllib.request.Request(url, headers={'User-Agent': 'seckits-header-check', 'Origin': PROBE_ORIGIN,
                                               'Accept': 'text/html,application/json;q=0.9,*/*;q=0.8'})
    try:
        with opener.open(req, timeout=timeout) as res:
            return res.geturl(), res.status, res.headers, redirects.chain
    except urllib.error.HTTPError as err:  # 4xx/5xx still carry headers worth grading
        return err.geturl(), err.code, err.headers, redirects.chain


def parse_csp(value):
    directives = {}
    for part in value.split(';'):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), []).extend(t.lower() for t in tokens[1:])
    return directives


def is_local(url):
    host = urllib.parse.urlsplit(url).hostname or ''
    return host in LOCAL_HOSTS or host.endswith('.localhost')


def analyze(start_url, final_url, headers, chain=()):
    """Return a list of findings for the response headers. Pure function: no network access."""
    out = []

    def add(rule, severity, title, fix, detail=''):
        out.append({'id': rule, 'severity': severity, 'title': title, 'detail': detail, 'fix': fix})

    get = lambda name: (headers.get(name) or '').strip()
    https = final_url.lower().startswith('https://')
    local = is_local(final_url)

    if not https and not local:
        add('transport-plain-http', 'high', 'Page is served over plain HTTP',
            'Serve everything over HTTPS and redirect HTTP to it with a 301/308.', final_url)
    elif start_url.lower().startswith('http://') and https and chain and not local:
        hops = [u for _, u in chain]
        if not hops[0].lower().startswith('https://'):
            add('transport-redirect', 'low', 'First redirect does not go straight to HTTPS',
                'Redirect http:// directly to the https:// version of the same host before any other hop.', hops[0])

    if https and not local:
        hsts = get('Strict-Transport-Security')
        m = re.search(r'max-age\s*=\s*"?(\d+)', hsts, re.I)
        if not hsts or not m:
            add('hsts-missing', 'medium', 'No Strict-Transport-Security header',
                'Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` once HTTPS works on every subdomain.')
        elif int(m.group(1)) < 15552000:
            add('hsts-short', 'low', 'HSTS max-age is under 180 days', 'Raise max-age to at least 31536000 (one year).', hsts)
        elif 'includesubdomains' not in hsts.lower():
            add('hsts-subdomains', 'info', 'HSTS does not cover subdomains', 'Add includeSubDomains when every subdomain supports HTTPS.', hsts)

    policies = headers.get_all('Content-Security-Policy') or []
    csp = parse_csp('; '.join(policies))
    if not policies:
        report_only = get('Content-Security-Policy-Report-Only')
        add('csp-missing', 'medium', 'No Content-Security-Policy' + (' (report-only policy is not enforced)' if report_only else ''),
            "Start with `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` and widen only as needed.")
    else:
        script = csp.get('script-src', csp.get('default-src', []))
        strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in script)
        if "'unsafe-inline'" in script and not strict:
            add('csp-unsafe-inline', 'medium', "CSP allows inline scripts ('unsafe-inline')",
                'Move inline scripts to files or authorize them with a per-response nonce or hash.')
        if "'unsafe-eval'" in script:
            add('csp-unsafe-eval', 'low', "CSP allows eval ('unsafe-eval')", 'Remove eval-style code paths and drop the keyword.')
        broad = [s for s in script if s in ('*', 'http:', 'https:', 'data:', 'blob:')]
        if broad and "'strict-dynamic'" not in script:
            add('csp-broad-source', 'medium', 'CSP script sources are effectively unrestricted',
                'List exact origins or use nonces with strict-dynamic.', ' '.join(broad))
        if not script:
            add('csp-no-script-policy', 'medium', 'CSP has neither script-src nor default-src', "Add `default-src 'self'`.")
        if 'object-src' not in csp and "'none'" not in csp.get('default-src', []):
            add('csp-object-src', 'low', 'CSP does not restrict plugins', "Add `object-src 'none'`.")
        if 'base-uri' not in csp:
            add('csp-base-uri', 'low', 'CSP does not restrict <base> URLs', "Add `base-uri 'self'` (or 'none').")

    if 'frame-ancestors' not in csp and not re.match(r'(?i)deny|sameorigin', get('X-Frame-Options')):
        add('clickjacking', 'medium', 'Page can be framed by any site',
            "Add `frame-ancestors 'none'` (or 'self') to the CSP; X-Frame-Options: DENY covers old browsers.")
    if get('X-Content-Type-Options').lower() != 'nosniff':
        add('nosniff-missing', 'low', 'No X-Content-Type-Options: nosniff', 'Send `X-Content-Type-Options: nosniff` on every response.')
    referrer = get('Referrer-Policy').lower()
    if not referrer:
        add('referrer-policy-missing', 'low', 'No Referrer-Policy', 'Send `Referrer-Policy: strict-origin-when-cross-origin` (or no-referrer).')
    elif 'unsafe-url' in referrer or referrer == 'no-referrer-when-downgrade':
        add('referrer-policy-weak', 'low', 'Referrer-Policy leaks full URLs cross-origin', 'Use strict-origin-when-cross-origin.', referrer)
    if not get('Permissions-Policy'):
        add('permissions-policy-missing', 'info', 'No Permissions-Policy',
            'Disable unused browser features, e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.')

    for raw in headers.get_all('Set-Cookie') or []:
        name = raw.split('=', 1)[0].strip()
        attrs = {a.strip().split('=', 1)[0].lower(): (a.split('=', 1)[1].strip().lower() if '=' in a else '')
                 for a in raw.split(';')[1:]}
        sensitive = bool(SESSION_COOKIE.search(name))
        missing = []
        if 'secure' not in attrs and not local:
            missing.append('Secure')
        if 'httponly' not in attrs and not re.search(r'(?i)csrf|xsrf', name):
            missing.append('HttpOnly')
        if 'samesite' not in attrs:
            missing.append('SameSite')
        if attrs.get('samesite') == 'none' and 'secure' not in attrs:
            missing.append('Secure (required with SameSite=None)')
        if missing:
            add('cookie-flags', 'medium' if sensitive and missing != ['SameSite'] else 'low',
                f'Cookie `{name}` is missing {", ".join(missing)}',
                'Set session cookies with `Secure; HttpOnly; SameSite=Lax` (or Strict) and a __Host- prefix where possible.')

    acao, acac = get('Access-Control-Allow-Origin'), get('Access-Control-Allow-Credentials').lower() == 'true'
    if acao == PROBE_ORIGIN:
        add('cors-reflects-origin', 'high' if acac else 'medium',
            'CORS reflects an arbitrary Origin' + (' and allows credentials' if acac else ''),
            'Compare the Origin against an exact allowlist; never echo it back. Any site can otherwise read responses'
            + (' as the logged-in user.' if acac else '.'))
    elif acao == 'null':
        add('cors-null-origin', 'medium', 'CORS trusts the "null" origin', 'Remove it: sandboxed iframes and local files send Origin: null.')
    elif acao == '*' and acac:
        add('cors-wildcard-credentials', 'medium', 'CORS wildcard combined with Allow-Credentials',
            'Browsers reject this pairing; it usually signals a misconfigured allowlist. Return one exact origin.')
    elif acao == '*':
        add('cors-wildcard', 'info', 'CORS allows any origin',
            'Fine for truly public, unauthenticated data. Otherwise allowlist exact origins.')

    for name in ('Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version', 'X-Generator'):
        value = get(name)
        if value and (name != 'Server' or re.search(r'\d', value)):
            add('version-disclosure', 'low', f'`{name}` header discloses software details',
                'Remove or genericize it so attackers cannot fingerprint versions.', f'{name}: {value}')
    out.sort(key=lambda f: SEVERITY[f['severity']])
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('url', help='http(s) URL of a site you own or are authorized to test')
    p.add_argument('--timeout', type=float, default=15)
    p.add_argument('--fail-on', choices=['info', 'low', 'medium', 'high', 'never'], default='medium')
    p.add_argument('--json', action='store_true', help='machine-readable output')
    args = p.parse_args(argv)
    parts = urllib.parse.urlsplit(args.url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        print('URL must start with http:// or https://', file=sys.stderr)
        return 2
    try:
        final_url, status, headers, chain = fetch(args.url, args.timeout)
    except Exception as exc:
        reason = getattr(exc, 'reason', exc)
        print(f'Request failed ({type(exc).__name__}): {reason}', file=sys.stderr)
        return 2
    findings = analyze(args.url, final_url, headers, chain)
    if args.json:
        print(json.dumps({'url': args.url, 'final_url': final_url, 'status': status,
                          'redirects': [u for _, u in chain], 'findings': findings}, indent=2))
    else:
        print(f'{final_url}  (HTTP {status}' + (f', {len(chain)} redirect(s)' if chain else '') + ')')
        for f in findings:
            print(f"\n{f['severity'].upper():<7} {f['id']}: {f['title']}" + (f"\n        seen: {f['detail']}" if f['detail'] else '')
                  + f"\n        fix:  {f['fix']}")
        print(f'\n{len(findings)} finding(s). Headers are one layer: this does not test authentication, authorization or injection.')
    if args.fail_on == 'never':
        return 0
    return 1 if any(SEVERITY[f['severity']] <= SEVERITY[args.fail_on] for f in findings) else 0


if __name__ == '__main__':
    sys.exit(main())
