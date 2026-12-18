import http.server
import threading
import unittest
from email.message import Message

from _load import load

hdr = load('web-app-security', 'check_headers.py')


def headers(pairs):
    msg = Message()
    for name, value in pairs:
        msg[name] = value
    return msg


def ids(findings):
    return sorted(f['id'] for f in findings)


HARDENED = [
    ('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'),
    ('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'strict-origin-when-cross-origin'),
    ('Permissions-Policy', 'camera=()'), ('Set-Cookie', '__Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax'),
]


class TestAnalyze(unittest.TestCase):
    def analyze(self, pairs, url='https://app.example.com/'):
        return hdr.analyze(url, url, headers(pairs))

    def test_hardened_site_is_clean(self):
        self.assertEqual(self.analyze(HARDENED), [])

    def test_bare_site(self):
        self.assertEqual(ids(self.analyze([])), ['clickjacking', 'csp-missing', 'hsts-missing', 'nosniff-missing',
                                                 'permissions-policy-missing', 'referrer-policy-missing'])

    def test_plain_http(self):
        self.assertIn('transport-plain-http', ids(self.analyze([], 'http://app.example.com/')))

    def test_localhost_skips_transport_checks(self):
        found = ids(self.analyze([('Set-Cookie', 'session=x; HttpOnly; SameSite=Lax')], 'http://localhost:3000/'))
        self.assertFalse({'transport-plain-http', 'hsts-missing', 'cookie-flags'} & set(found))

    def test_weak_csp(self):
        pairs = [h for h in HARDENED if h[0] != 'Content-Security-Policy']
        pairs.append(('Content-Security-Policy', "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:"))
        self.assertEqual(ids(self.analyze(pairs)), ['clickjacking', 'csp-base-uri', 'csp-broad-source', 'csp-object-src',
                                                    'csp-unsafe-eval', 'csp-unsafe-inline'])

    def test_nonce_based_csp_tolerates_fallback_keywords(self):
        pairs = [h for h in HARDENED if h[0] != 'Content-Security-Policy']
        pairs.append(('Content-Security-Policy', "script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:; "
                                                 "object-src 'none'; base-uri 'none'; frame-ancestors 'self'"))
        self.assertEqual(self.analyze(pairs), [])

    def test_cookie_flags_never_print_values(self):
        found = self.analyze(HARDENED + [('Set-Cookie', 'sessionid=TOPSECRETVALUE; Path=/'), ('Set-Cookie', 'theme=dark; Secure; HttpOnly')])
        cookies = [f for f in found if f['id'] == 'cookie-flags']
        self.assertEqual([f['severity'] for f in cookies], ['medium', 'low'])
        self.assertNotIn('TOPSECRETVALUE', str(found))

    def test_cors(self):
        reflect = [('Access-Control-Allow-Origin', hdr.PROBE_ORIGIN), ('Access-Control-Allow-Credentials', 'true')]
        found = self.analyze(HARDENED + reflect)
        self.assertEqual([(f['id'], f['severity']) for f in found], [('cors-reflects-origin', 'high')])
        self.assertEqual(ids(self.analyze(HARDENED + [('Access-Control-Allow-Origin', '*')])), ['cors-wildcard'])
        self.assertEqual(self.analyze(HARDENED + [('Access-Control-Allow-Origin', 'https://app.example.com')]), [])

    def test_version_disclosure(self):
        found = self.analyze(HARDENED + [('Server', 'nginx/1.18.0'), ('X-Powered-By', 'Express')])
        self.assertEqual(ids(found), ['version-disclosure', 'version-disclosure'])
        self.assertEqual(self.analyze(HARDENED + [('Server', 'cloudflare')]), [])


class Handler(http.server.BaseHTTPRequestHandler):
    seen_origin = None

    def do_GET(self):
        if self.path == '/old':
            self.send_response(302)
            self.send_header('Location', '/new')
            self.end_headers()
            return
        Handler.seen_origin = self.headers.get('Origin')
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', self.headers.get('Origin', ''))
        self.send_header('Access-Control-Allow-Credentials', 'true')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()

    def log_message(self, *args):
        pass


class TestLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_fetch_follows_redirect_and_probes_cors(self):
        final_url, status, got, chain = hdr.fetch(self.base + '/old')
        self.assertEqual((final_url, status, len(chain)), (self.base + '/new', 200, 1))
        self.assertEqual(Handler.seen_origin, hdr.PROBE_ORIGIN)
        found = hdr.analyze(self.base + '/old', final_url, got, chain)
        self.assertIn('cors-reflects-origin', ids(found))
        self.assertNotIn('nosniff-missing', ids(found))

    def test_cli(self):
        self.assertEqual(hdr.main([self.base + '/new']), 1)
        self.assertEqual(hdr.main([self.base + '/new', '--fail-on', 'never']), 0)
        self.assertEqual(hdr.main(['ftp://example.com']), 2)
        self.assertEqual(hdr.main(['http://127.0.0.1:1/', '--timeout', '2']), 2)


if __name__ == '__main__':
    unittest.main()
