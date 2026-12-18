import json
import pathlib
import subprocess
import tempfile
import unittest

from _load import load

scan = load('secrets-scan', 'scan_secrets.py')

# Fake credentials are assembled at runtime so this file never contains a matching literal.
GITHUB = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'
AWS_ID = 'AKIA' + 'Q7R2M4N6P3S5T7V2'
STRIPE = 'sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc'
DB_URL = 'postgres://app:' + 'S3cure-Pa55w0rd' + '@db.internal:5432/app'


def rules(line):
    return [f['rule'] for f in scan.scan_line(line, 'f.py', 1)]


class TestRules(unittest.TestCase):
    def test_provider_tokens(self):
        self.assertEqual(rules(f'token = "{GITHUB}"'), ['github-token'])
        self.assertEqual(rules(f'KEY={AWS_ID}'), ['aws-access-key-id'])
        self.assertEqual(rules(f'stripe: {STRIPE}'), ['stripe-secret-key'])
        self.assertEqual(rules('-----BEGIN ' + 'OPENSSH PRIVATE KEY-----'), ['private-key'])

    def test_database_url(self):
        self.assertEqual(rules(f'DATABASE_URL = "{DB_URL}"'), ['database-url-password'])
        self.assertEqual(rules('url = "postgres://postgres:postgres@localhost/app"'), [])

    def test_generic_assignment(self):
        self.assertEqual(rules('db_password = "' + 'Tr0ub4dor&3xyz' + '"'), ['generic-secret'])

    def test_one_finding_per_secret(self):
        self.assertEqual(len(rules(f'api_token = "{GITHUB}"')), 1)

    def test_placeholders_and_references_ignored(self):
        for line in ('password = "changeme"', 'api_key = os.environ["API_KEY"]', 'secret = "${SECRET}"',
                     'token = "<your-token-here>"', 'secret_name = "my-app-secret"', 'max_tokens = "40961234"',
                     'author = "someuser12345"', 'password_hint = "first pet name"', 'token = "{GITHUB}"',
                     'password = "%(password)s"'):
            self.assertEqual(rules(line), [], line)

    def test_allow_marker(self):
        self.assertEqual(rules(f'token = "{GITHUB}"  # seckits:allow'), [])

    def test_output_is_redacted(self):
        finding = next(scan.scan_line(f'token = "{GITHUB}"', 'f.py', 1))
        self.assertNotIn(GITHUB, json.dumps(finding))
        self.assertNotIn(GITHUB[8:], json.dumps(finding))

    def test_lockfile_skips_heuristics_but_keeps_precise_rules(self):
        text = 'integrity_token = "' + 'Zm9vYmFyYmF6cXV4MTIzNDU2' + '"\n' + f'x = "{GITHUB}"\n'
        self.assertEqual([f['rule'] for f in scan.scan_text(text, 'package-lock.json')], ['github-token'])


class TestGitModes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.git('init', '-q')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'test')
        self.git('config', 'commit.gpgsign', 'false')

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(['git', '-C', str(self.root), *args], check=True, capture_output=True)

    def test_working_tree_respects_gitignore(self):
        (self.root / '.gitignore').write_text('.env\n')
        (self.root / '.env').write_text(f'GH={GITHUB}\n')
        (self.root / 'app.py').write_text(f'GH = "{STRIPE}"\n')
        findings, scanned = scan.scan_working_tree(self.root)
        self.assertEqual([(f['file'], f['rule']) for f in findings], [('app.py', 'stripe-secret-key')])

    def test_staged_scans_index_not_disk(self):
        (self.root / 'a.py').write_text(f'GH = "{GITHUB}"\n')
        self.git('add', 'a.py')
        (self.root / 'a.py').write_text('GH = None\n')
        findings, _ = scan.scan_staged(self.root)
        self.assertEqual([f['rule'] for f in findings], ['github-token'])
        self.assertEqual(scan.main([str(self.root), '--staged']), 1)

    def test_history_finds_deleted_secret(self):
        (self.root / 'a.py').write_text(f'GH = "{GITHUB}"\n')
        self.git('add', '.'); self.git('commit', '-qm', 'add')
        (self.root / 'a.py').write_text('GH = None\n')
        self.git('commit', '-qam', 'remove')
        self.assertEqual(scan.scan_working_tree(self.root)[0], [])
        findings, commits = scan.scan_history(self.root, 0)
        self.assertEqual((len(findings), commits), (1, 2))
        self.assertTrue(findings[0]['commit'])

    def test_baseline_suppresses_only_recorded_findings(self):
        (self.root / 'a.py').write_text(f'GH = "{GITHUB}"\n')
        self.assertEqual(scan.main([str(self.root), '--write-baseline']), 0)
        self.assertEqual(scan.main([str(self.root)]), 0)
        (self.root / 'b.py').write_text(f'S = "{STRIPE}"\n')
        self.assertEqual(scan.main([str(self.root)]), 1)

    def test_install_hook_blocks_commit(self):
        self.assertEqual(scan.main([str(self.root), '--install-hook']), 0)
        (self.root / 'a.py').write_text(f'GH = "{GITHUB}"\n')
        self.git('add', 'a.py')
        blocked = subprocess.run(['git', '-C', str(self.root), 'commit', '-qm', 'x'], capture_output=True, text=True)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertNotIn(GITHUB, blocked.stdout + blocked.stderr)

    def test_install_hook_keeps_existing_hook(self):
        hook = self.root / '.git' / 'hooks' / 'pre-commit'
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text('#!/bin/sh\necho mine\n')
        self.assertEqual(scan.main([str(self.root), '--install-hook']), 2)
        self.assertIn('echo mine', hook.read_text())


if __name__ == '__main__':
    unittest.main()
