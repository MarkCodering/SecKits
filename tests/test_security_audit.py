import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from _load import SKILLS, load

audit = load('security-audit', 'run_audit.py')
GITHUB = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'


class TestRunAudit(unittest.TestCase):
    def run_cli(self, root, *args):
        script = SKILLS / 'security-audit' / 'scripts' / 'run_audit.py'
        return subprocess.run([sys.executable, str(script), str(root), '--offline', *args], capture_output=True, text=True)

    def test_clean_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, 'app.py').write_text('print("hello")\n')
            proc = self.run_cli(tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn('dependencies (offline)', proc.stdout)

    def test_findings_are_merged_and_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'app.py').write_text(f'TOKEN = "{GITHUB}"\nimport os\nos.system(cmd)\n')
            (root / 'Dockerfile').write_text('FROM node:latest\n')
            (root / 'requirements.txt').write_text('django==3.2.0\n')
            proc = self.run_cli(root, '--json')
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertNotIn(GITHUB, proc.stdout)
            results = json.loads(proc.stdout)['results']
            self.assertEqual({name: r['status'] for name, r in results.items()},
                             dict.fromkeys(['secrets', 'dependencies', 'infrastructure', 'hotspots'], 'ok'))
            self.assertEqual(results['secrets']['data']['findings'][0]['rule'], 'github-token')
            self.assertEqual(results['dependencies']['data']['packages'], 1)
            self.assertEqual({f['id'] for f in results['infrastructure']['data']['findings']}, {'DF001', 'DF002'})
            self.assertEqual(results['hotspots']['data']['leads'][0]['category'], 'command-injection')

    def test_missing_or_failing_scanner_is_not_a_pass(self):
        original = dict(audit.SCANNERS)
        audit.SCANNERS['secrets'] = ('missing-skill/scripts/nope.py', [])
        try:
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(audit.run_scanner('secrets', tmp)['status'], 'not-installed')
                self.assertEqual(audit.main([tmp, '--offline']), 2)
        finally:
            audit.SCANNERS.update(original)


if __name__ == '__main__':
    unittest.main()
