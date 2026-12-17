import pathlib
import tempfile
import unittest

from _load import load

hot = load('secure-code-review', 'find_hotspots.py')


def cats(line, lang):
    return sorted({lead['category'] for lead in hot.scan_text(line, 'f', lang)})


class TestRules(unittest.TestCase):
    def test_python_sinks(self):
        self.assertEqual(cats('os.system("ping " + host)', hot.PY), ['command-injection'])
        self.assertEqual(cats('subprocess.run(cmd, shell=True)', hot.PY), ['command-injection'])
        self.assertEqual(cats('data = pickle.loads(blob)', hot.PY), ['unsafe-deserialization'])
        self.assertEqual(cats('cfg = yaml.load(f)', hot.PY), ['unsafe-deserialization'])
        self.assertEqual(cats('cur.execute(f"SELECT * FROM t WHERE id = {uid}")', hot.PY), ['sql-injection'])
        self.assertEqual(cats('requests.get(url, verify=False)', hot.PY), ['tls-verification-disabled'])
        self.assertEqual(cats('reset_token = str(random.randint(0, 999999))', hot.PY), ['insecure-randomness'])
        self.assertEqual(cats('jwt.decode(t, options={"verify_signature": False})', hot.PY), ['jwt-verification'])

    def test_safe_python_is_quiet(self):
        for line in ('subprocess.run(["ls", path])', 'cfg = yaml.load(f, Loader=yaml.SafeLoader)',
                     'cur.execute("SELECT * FROM t WHERE id = %s", (uid,))', 'token = secrets.token_urlsafe(32)',
                     'model.eval()', 'h = hashlib.sha256(data)', 'x = random.choice(colors)'):
            self.assertEqual(cats(line, hot.PY), [], line)

    def test_javascript_sinks(self):
        self.assertEqual(cats('el.innerHTML = q', hot.JS), ['xss'])
        self.assertEqual(cats('exec(`convert ${f}`)', hot.JS), ['command-injection'])
        self.assertEqual(cats('db.query(`SELECT * FROM t WHERE id = ${id}`)', hot.JS), ['sql-injection'])
        self.assertEqual(cats('res.redirect(req.query.next)', hot.JS), ['open-redirect'])
        self.assertEqual(cats('User.create(req.body)', hot.JS), ['mass-assignment'])
        self.assertEqual(cats("db.query('SELECT * FROM t WHERE id = $1', [id])", hot.JS), [])

    def test_other_languages(self):
        self.assertEqual(cats('cfg := &tls.Config{InsecureSkipVerify: true}', hot.GO), ['tls-verification-disabled'])
        self.assertEqual(cats('q := fmt.Sprintf("SELECT * FROM u WHERE id = %s", id)', hot.GO), ['sql-injection'])
        self.assertEqual(cats('strcpy(dst, src);', hot.C), ['memory-safety'])
        self.assertEqual(cats('curl https://x.sh | sudo bash', hot.SH), ['unsafe-shell'])
        self.assertEqual(cats('$u = unserialize($_POST["u"]);', hot.PHP), ['unsafe-deserialization'])

    def test_language_scoping_and_comments(self):
        self.assertEqual(cats('strcpy(dst, src);', hot.PY), [])
        self.assertEqual(cats('# eval(user_input)', hot.PY), [])
        self.assertEqual(cats('# TODO: add auth check here', hot.PY), ['auth-bypass-marker'])


class TestScan(unittest.TestCase):
    def test_tests_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'tests').mkdir()
            (root / 'tests' / 'test_x.py').write_text('os.system(cmd)\n')
            (root / 'app.py').write_text('os.system(cmd)\n')
            (root / 'notes.md').write_text('os.system(cmd)\n')
            self.assertEqual([l['file'] for l in hot.scan(root)[0]], ['app.py'])
            self.assertEqual(len(hot.scan(root, include_tests=True)[0]), 2)
            self.assertEqual(hot.scan(root, only={'xss'})[0], [])
            self.assertEqual(hot.main([tmp]), 0)


if __name__ == '__main__':
    unittest.main()
