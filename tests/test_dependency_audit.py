import json
import pathlib
import tempfile
import unittest

from _load import load

deps = load('dependency-audit', 'audit_deps.py')


def names(found):
    return sorted((p['ecosystem'], p['name'], p['version']) for p in found)


class TestParsers(unittest.TestCase):
    def test_package_lock_v3_marks_private_registry(self):
        lock = {'lockfileVersion': 3, 'packages': {
            '': {'name': 'app'},
            'packages/local': {'version': '1.0.0'},
            'node_modules/lodash': {'version': '4.17.15', 'resolved': 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz'},
            'node_modules/a/node_modules/@scope/b': {'version': '2.0.0'},
            'node_modules/@acme/internal': {'version': '1.0.0', 'resolved': 'https://npm.acme.internal/x.tgz'},
            'node_modules/linked': {'link': True, 'resolved': 'packages/local'}}}
        found = deps.parse_package_lock(json.dumps(lock))
        self.assertEqual(names(found), [('npm', '@acme/internal', '1.0.0'), ('npm', '@scope/b', '2.0.0'), ('npm', 'lodash', '4.17.15')])
        self.assertEqual([p['name'] for p in found if p['private']], ['@acme/internal'])

    def test_package_lock_v1(self):
        lock = {'dependencies': {'a': {'version': '1.0.0', 'dependencies': {'b': {'version': '2.0.0'}}},
                                 'g': {'version': 'git+ssh://git@example.com/x.git#abc'}}}
        self.assertEqual(names(deps.parse_package_lock(json.dumps(lock))), [('npm', 'a', '1.0.0'), ('npm', 'b', '2.0.0')])

    def test_yarn_classic_and_berry(self):
        classic = '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.12.3"\n\nlodash@^4.17.0:\n  version "4.17.21"\n'
        berry = ('__metadata:\n  version: 8\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n\n'
                 '"app@workspace:.":\n  version: 0.0.0-use.local\n')
        self.assertEqual(names(deps.parse_yarn_lock(classic)), [('npm', '@babel/core', '7.12.3'), ('npm', 'lodash', '4.17.21')])
        self.assertEqual(names(deps.parse_yarn_lock(berry)), [('npm', 'lodash', '4.17.21')])
        private = ('"@acme/internal@^1.0.0":\n  version "1.0.0"\n  resolved "https://npm.acme.internal/internal-1.0.0.tgz#abc"\n\n'
                   'lodash@^4.17.0:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"\n')
        self.assertEqual([(p['name'], p['private']) for p in deps.parse_yarn_lock(private)],
                         [('@acme/internal', True), ('lodash', False)])

    def test_pnpm_key_formats(self):
        text = ("lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        version: 4.17.21\n\n"
                "packages:\n\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n\n  '@scope/pkg@1.2.3(react@18.2.0)':\n"
                "    resolution: {integrity: sha512-y}\n\n  /old-style/3.0.0_peer@1:\n    dev: false\n")
        self.assertEqual(names(deps.parse_pnpm_lock(text)),
                         [('npm', '@scope/pkg', '1.2.3'), ('npm', 'lodash', '4.17.21'), ('npm', 'old-style', '3.0.0')])
        private = ("packages:\n\n  '@acme/internal@1.0.0':\n    resolution: {integrity: sha512-x, tarball: https://npm.acme.internal/i.tgz}\n\n"
                   "  lodash@4.17.21:\n    resolution: {integrity: sha512-y}\n")
        self.assertEqual([(p['name'], p['private']) for p in deps.parse_pnpm_lock(private)],
                         [('@acme/internal', True), ('lodash', False)])

    def test_requirements_pins_and_unpinned(self):
        text = 'Django==3.2.0\nrequests>=2.0\nflask\nPy_YAML[extra]==5.3 ; python_version > "3"\n-r other.txt\n# c\nuvicorn==0.30.*\n'
        self.assertEqual(names(deps.parse_requirements(text)), [('PyPI', 'django', '3.2.0'), ('PyPI', 'py-yaml', '5.3')])
        self.assertEqual(deps.unpinned_requirements(text), ['requests', 'flask', 'uvicorn'])

    def test_toml_lockfiles(self):
        poetry = ('[[package]]\nname = "Requests"\nversion = "2.31.0"\n\n[package.dependencies]\nidna = "*"\n\n'
                  '[[package]]\nname = "internal"\nversion = "1.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://pypi.acme.internal/simple"\n\n'
                  '[metadata]\nlock-version = "2.0"\n')
        found = deps.parse_poetry_lock(poetry)
        self.assertEqual(names(found), [('PyPI', 'internal', '1.0'), ('PyPI', 'requests', '2.31.0')])
        self.assertEqual([p['name'] for p in found if p['private']], ['internal'])
        uv = ('[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
              '[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n')
        self.assertEqual(names(deps.parse_uv_lock(uv)), [('PyPI', 'httpx', '0.27.0')])
        cargo = ('[[package]]\nname = "mycrate"\nversion = "0.1.0"\n\n[[package]]\nname = "time"\nversion = "0.1.43"\n'
                 'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
        self.assertEqual(names(deps.parse_cargo_lock(cargo)), [('crates.io', 'time', '0.1.43')])

    def test_go_mod_ignores_replace_and_strips_v(self):
        text = ('module x\n\ngo 1.22\n\nrequire github.com/a/b v1.2.3\n\nrequire (\n\tgolang.org/x/crypto v0.1.0 // indirect\n'
                '\tgithub.com/c/d v2.0.0+incompatible\n)\n\nreplace (\n\tgithub.com/e/f v1.0.0 => ../f\n)\n')
        self.assertEqual(names(deps.parse_go_mod(text)),
                         [('Go', 'github.com/a/b', '1.2.3'), ('Go', 'github.com/c/d', '2.0.0'), ('Go', 'golang.org/x/crypto', '0.1.0')])

    def test_other_ecosystems(self):
        gem = 'GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.10.0-x86_64-linux)\n    rack (2.0.1)\n      foo (>= 1)\n\nPLATFORMS\n  ruby\n'
        self.assertEqual(names(deps.parse_gemfile_lock(gem)), [('RubyGems', 'nokogiri', '1.10.0'), ('RubyGems', 'rack', '2.0.1')])
        composer = json.dumps({'packages': [{'name': 'guzzlehttp/guzzle', 'version': 'v6.5.0'}], 'packages-dev': []})
        self.assertEqual(names(deps.parse_composer_lock(composer)), [('Packagist', 'guzzlehttp/guzzle', '6.5.0')])
        pipfile = json.dumps({'default': {'Flask': {'version': '==2.0.0'}}, 'develop': {'x': {'git': 'https://example.com'}}})
        self.assertEqual(names(deps.parse_pipfile_lock(pipfile)), [('PyPI', 'flask', '2.0.0')])
        nuget = json.dumps({'dependencies': {'net8.0': {'Newtonsoft.Json': {'type': 'Direct', 'resolved': '12.0.1'},
                                                        'Local': {'type': 'Project'}}}})
        self.assertEqual(names(deps.parse_nuget_lock(nuget)), [('NuGet', 'Newtonsoft.Json', '12.0.1')])


def fake_osv(vulnerable):
    """Build a fetch() that answers like OSV for the given {package name: [record, ...]}."""
    calls = []

    def fetch(url, payload=None, timeout=30):
        calls.append((url, payload))
        if payload is not None:
            return {'results': [{'vulns': [{'id': r['id']} for r in vulnerable.get(q['package']['name'], [])]}
                                for q in payload['queries']]}
        vuln_id = url.rsplit('/', 1)[1]
        return next(r for records in vulnerable.values() for r in records if r['id'] == vuln_id)
    fetch.calls = calls
    return fetch


def record(vuln_id, name, severity, fixed, cve=None):
    return {'id': vuln_id, 'summary': f'{vuln_id} summary', 'aliases': [cve] if cve else [],
            'database_specific': {'severity': severity} if severity else {},
            'affected': [{'package': {'ecosystem': 'npm', 'name': name},
                          'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}] + [{'fixed': f} for f in fixed]}]}]}


class TestAudit(unittest.TestCase):
    def packages(self):
        return [dict(deps.pkg('npm', 'lodash', '4.17.15'), sources=['package-lock.json']),
                dict(deps.pkg('npm', '@acme/internal', '1.0.0', private=True), sources=['package-lock.json']),
                dict(deps.pkg('npm', 'safe', '1.0.0'), sources=['package-lock.json'])]

    def test_private_packages_are_never_sent(self):
        fetch = fake_osv({})
        self.assertEqual(deps.audit(self.packages(), fetch), [])
        sent = [q['package']['name'] for _, payload in fetch.calls if payload for q in payload['queries']]
        self.assertEqual(sent, ['lodash', 'safe'])

    def test_findings_deduplicated_by_cve_and_sorted(self):
        fetch = fake_osv({'lodash': [record('GHSA-aaaa', 'lodash', 'HIGH', ['4.17.19'], 'CVE-2020-1'),
                                     record('NPM-1', 'lodash', None, [], 'CVE-2020-1'),
                                     record('GHSA-bbbb', 'lodash', 'CRITICAL', ['4.17.21'])]})
        findings = deps.audit(self.packages(), fetch)
        self.assertEqual([(f['id'], f['severity']) for f in findings], [('GHSA-bbbb', 'CRITICAL'), ('GHSA-aaaa', 'HIGH')])
        self.assertEqual(deps.suggested_upgrade('4.17.15', findings), '4.17.21')

    def test_malformed_response_raises(self):
        with self.assertRaises(ValueError):
            deps.query_osv(self.packages(), lambda url, payload=None, timeout=30: {'results': []})

    def test_suggested_upgrade_ignores_older_branches_and_pseudo_versions(self):
        advisories = [{'fixed': ['2.2.28', '3.2.5']}, {'fixed': ['0.58.1-0.20261009181718-2f1f834330b2']}, {'fixed': []}]
        self.assertEqual(deps.suggested_upgrade('3.2.0', advisories), '3.2.5')


class TestCollect(unittest.TestCase):
    def test_hygiene_and_uncovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / 'web').mkdir()
            (root / 'web' / 'package.json').write_text('{"dependencies": {"lodash": "^4"}}')
            (root / 'requirements.txt').write_text('flask\ndjango==3.2.0\n')
            (root / 'pom.xml').write_text('<project/>')
            packages, hygiene, lockfiles, uncovered = deps.collect(root)
            self.assertEqual(names(packages), [('PyPI', 'django', '3.2.0')])
            self.assertEqual(sorted(h['id'] for h in hygiene), ['missing-lockfile', 'unpinned-requirement'])
            self.assertEqual(len(uncovered), 1)
            self.assertEqual(deps.main([tmp, '--offline']), 0)
            self.assertEqual(deps.main([tmp, '--offline', '--strict']), 1)

    def test_network_failure_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, 'requirements.txt').write_text('django==3.2.0\n')
            original = deps.audit
            deps.audit = lambda packages: (_ for _ in ()).throw(TimeoutError())
            try:
                self.assertEqual(deps.main([tmp]), 2)
            finally:
                deps.audit = original


if __name__ == '__main__':
    unittest.main()
