#!/usr/bin/env python3
"""Audit resolved dependencies against OSV.dev and flag supply-chain hygiene gaps.

Standard library only. Reads lockfiles (npm, Yarn, pnpm, pip, Poetry, uv, Pipenv,
Go, Cargo, Bundler, Composer, NuGet), sends only public package names and exact
versions to https://api.osv.dev, and reports known vulnerabilities with fixed
versions. Packages whose lockfile entry points at a non-public registry are never
sent; use --exclude for private names the lockfile format cannot distinguish.

Exit codes: 0 nothing found, 1 vulnerabilities (or hygiene issues with --strict),
2 error, including any failed OSV request: an unanswered query is not a pass.
"""
import argparse
import concurrent.futures
import fnmatch
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.request

OSV_BATCH = 'https://api.osv.dev/v1/querybatch'
OSV_VULN = 'https://api.osv.dev/v1/vulns/'
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', 'vendor',
             '.next', '.tox', '.terraform', 'site-packages', '.gradle'}
PUBLIC_NPM = ('https://registry.npmjs.org/', 'https://registry.yarnpkg.com/')
SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MODERATE': 2, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
UNSUPPORTED = {'pom.xml': 'Maven', 'build.gradle': 'Gradle', 'build.gradle.kts': 'Gradle', 'Package.swift': 'SwiftPM',
               'pubspec.yaml': 'Dart/Flutter', 'mix.exs': 'Elixir'}


def pkg(ecosystem, name, version, private=False):
    return {'ecosystem': ecosystem, 'name': name, 'version': version, 'private': private}


def parse_package_lock(text):
    data, out = json.loads(text), []
    if isinstance(data.get('packages'), dict):
        for key, meta in data['packages'].items():
            if 'node_modules/' not in key or meta.get('link') or not meta.get('version'):
                continue  # root project, workspace member or symlink
            name = meta.get('name') or key.rsplit('node_modules/', 1)[1]
            resolved = meta.get('resolved', '')
            out.append(pkg('npm', name, meta['version'], bool(resolved) and not resolved.startswith(PUBLIC_NPM)))
        return out

    def walk(deps):
        for name, meta in (deps or {}).items():
            version, resolved = str(meta.get('version', '')), meta.get('resolved', '')
            if re.match(r'\d', version):
                out.append(pkg('npm', name, version, bool(resolved) and not resolved.startswith(PUBLIC_NPM)))
            walk(meta.get('dependencies'))
    walk(data.get('dependencies'))
    return out


def parse_yarn_lock(text):
    out, entry = [], None

    def flush():
        if entry and entry.get('version') and not entry['local']:
            out.append(pkg('npm', entry['name'], entry['version'], entry['private']))
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(':') and not line.startswith('#'):
            flush()
            m = re.match(r'(@?[^@]+)@(.*)', line.split(',')[0].strip().strip('":'))
            entry = None
            if m and m.group(1) != '__metadata':
                local = m.group(2).startswith(('workspace:', 'link:', 'portal:', 'file:', 'git'))
                entry = {'name': m.group(1), 'local': local, 'private': False}
        elif entry:
            m = re.match(r'\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                entry['version'] = m.group(1)
            m = re.match(r'\s+resolved:?\s+"?(https?://[^"\s]+)', line)
            if m and not m.group(1).startswith(PUBLIC_NPM):
                entry['private'] = True
    flush()
    return out


def parse_pnpm_lock(text):
    out, section, current = [], None, None
    for line in text.splitlines():
        top = re.match(r'(\w+):\s*$', line)
        if top:
            section, current = top.group(1), None
            continue
        if section not in ('packages', 'snapshots'):
            continue
        m = re.match(r"  (['\"]?)(/?[^\s'\"]+)\1:\s*$", line)
        if not m:
            tarball = re.search(r'tarball:\s*["\']?(https?://[^\s,}"\']+)', line)
            if current and tarball and not tarball.group(1).startswith(PUBLIC_NPM):
                current['private'] = True  # resolved from a registry other than the public one
            continue
        current = None
        key = re.sub(r'\(.*$', '', m.group(2).lstrip('/'))
        legacy = re.match(r'(.+)/(\d[^/@_]*)(?:_.*)?$', key)  # lockfile v5: /name/1.2.3_peer@4
        if legacy:
            name, version = legacy.groups()
        elif '@' in key[1:]:
            name, version = key.rsplit('@', 1)
        else:
            continue
        if re.match(r'\d', version):
            current = pkg('npm', name, version)
            out.append(current)
    return out


def pep503(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def parse_requirements(text):
    out = []
    for raw in text.replace('\\\n', ' ').splitlines():
        line = raw.split(' #')[0].strip()
        m = re.match(r'([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.!+*_-]*)', line)
        if m and '*' not in m.group(2):
            out.append(pkg('PyPI', pep503(m.group(1)), m.group(2)))
    return out


def unpinned_requirements(text):
    names = []
    for raw in text.replace('\\\n', ' ').splitlines():
        line = raw.split(' #')[0].strip()
        if not line or line.startswith(('#', '-')) or '://' in line or line.startswith(('.', '/')):
            continue
        m = re.match(r'([A-Za-z0-9][A-Za-z0-9._-]*)', line)
        if m and not re.search(r'===?\s*[A-Za-z0-9][A-Za-z0-9.!+_-]*(\s|;|$)', line):
            names.append(m.group(1))
    return names


def toml_packages(text):
    """Yield (name, version, block) for each [[package]] table without needing a TOML parser."""
    for block in re.split(r'(?m)^\[\[package\]\]\s*$', text)[1:]:
        block = re.split(r'(?m)^\[(?!\[?package\.)', block)[0]
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        version = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        if name and version:
            yield name.group(1), version.group(1), block


def parse_poetry_lock(text):
    out = []
    for name, version, block in toml_packages(text):
        src = re.search(r'(?ms)^\[package\.source\]\s*$(.*?)(?=^\[|\Z)', block)
        private = bool(src) and 'pypi.org' not in src.group(1)
        out.append(pkg('PyPI', pep503(name), version, private))
    return out


def parse_uv_lock(text):
    out = []
    for name, version, block in toml_packages(text):
        src = re.search(r'(?m)^source\s*=\s*\{(.*)\}', block)
        if src and re.search(r'\b(virtual|editable|path|directory)\s*=', src.group(1)):
            continue  # the project itself or a local path
        private = bool(src) and 'pypi.org' not in src.group(1)
        out.append(pkg('PyPI', pep503(name), version, private))
    return out


def parse_cargo_lock(text):
    out = []
    for name, version, block in toml_packages(text):
        src = re.search(r'(?m)^source\s*=\s*"([^"]+)"', block)
        if not src:
            continue  # workspace member
        out.append(pkg('crates.io', name, version, 'crates.io-index' not in src.group(1)))
    return out


def parse_pipfile_lock(text):
    data, out = json.loads(text), []
    for group in ('default', 'develop'):
        for name, meta in (data.get(group) or {}).items():
            version = str((meta or {}).get('version', ''))
            if version.startswith('=='):
                out.append(pkg('PyPI', pep503(name), version[2:]))
    return out


def parse_go_mod(text):
    out, block = [], None

    def add(spec):
        m = re.match(r'(\S+)\s+v(\d\S*)$', spec.strip())
        if m:
            out.append(pkg('Go', m.group(1), m.group(2).replace('+incompatible', '')))
    for raw in text.splitlines():
        line = raw.split('//')[0].strip()
        if block:
            if line == ')':
                block = None
            elif block == 'require':
                add(line)
            continue
        m = re.match(r'(\w+)\s*\($', line)
        if m:
            block = m.group(1)
        elif line.startswith('require '):
            add(line[8:])
    return out


def parse_gemfile_lock(text):
    out, in_specs = [], False
    for line in text.splitlines():
        if not line.startswith(' '):
            in_specs = False
        if line.strip() == 'specs:':
            in_specs = True
            continue
        m = re.match(r'    (\S+) \(([^)]+)\)$', line)
        if in_specs and m:
            out.append(pkg('RubyGems', m.group(1), re.split(r'-(?=[a-z])', m.group(2))[0]))
    return out


def parse_composer_lock(text):
    data, out = json.loads(text), []
    for group in ('packages', 'packages-dev'):
        for meta in data.get(group) or []:
            if meta.get('name') and meta.get('version'):
                out.append(pkg('Packagist', meta['name'], str(meta['version']).lstrip('v')))
    return out


def parse_nuget_lock(text):
    data, out = json.loads(text), []
    for framework in (data.get('dependencies') or {}).values():
        for name, meta in (framework or {}).items():
            if (meta or {}).get('resolved') and meta.get('type') != 'Project':
                out.append(pkg('NuGet', name, meta['resolved']))
    return out


PARSERS = {
    'package-lock.json': parse_package_lock, 'npm-shrinkwrap.json': parse_package_lock,
    'yarn.lock': parse_yarn_lock, 'pnpm-lock.yaml': parse_pnpm_lock,
    'poetry.lock': parse_poetry_lock, 'uv.lock': parse_uv_lock, 'Pipfile.lock': parse_pipfile_lock,
    'go.mod': parse_go_mod, 'Cargo.lock': parse_cargo_lock, 'Gemfile.lock': parse_gemfile_lock,
    'composer.lock': parse_composer_lock, 'packages.lock.json': parse_nuget_lock,
}
NODE_LOCKS = ('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb')


def is_requirements(name):
    return bool(re.fullmatch(r'(?:[\w.-]*requirements[\w.-]*\.txt|constraints[\w.-]*\.txt)', name))


def list_files(root):
    try:
        out = subprocess.run(['git', '-C', str(root), 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
                             check=True, capture_output=True, text=True).stdout
        files = [f for f in out.split('\0') if f]
        return [f for f in files if not SKIP_DIRS & set(pathlib.PurePath(f).parts)]
    except (subprocess.CalledProcessError, FileNotFoundError):
        files = []
        for base, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            files.extend(os.path.relpath(os.path.join(base, n), root) for n in names)
        return files


def collect(root):
    """Return (packages, hygiene, lockfiles, uncovered)."""
    files = sorted(list_files(root))
    by_dir = {}
    for rel in files:
        by_dir.setdefault(os.path.dirname(rel), set()).add(os.path.basename(rel))
    packages, hygiene, lockfiles, uncovered = {}, [], [], []

    def add(found, rel):
        for p in found:
            key = (p['ecosystem'], p['name'], p['version'])
            entry = packages.setdefault(key, dict(p, sources=[]))
            entry['private'] = entry['private'] or p['private']
            if rel not in entry['sources']:
                entry['sources'].append(rel)

    for rel in files:
        name, path = os.path.basename(rel), pathlib.Path(root, rel)
        parser = PARSERS.get(name) or (parse_requirements if is_requirements(name) else None)
        if name in UNSUPPORTED:
            uncovered.append(f'{rel} ({UNSUPPORTED[name]}: resolve and scan with the ecosystem tool)')
        if not parser:
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
            found = parser(text)
        except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
            hygiene.append({'id': 'unparsed-lockfile', 'file': rel, 'detail': f'could not parse ({type(exc).__name__})'})
            continue
        lockfiles.append(rel)
        add(found, rel)
        if is_requirements(name):
            loose = unpinned_requirements(text)
            if loose:
                shown = ', '.join(loose[:6]) + (f' (+{len(loose) - 6} more)' if len(loose) > 6 else '')
                hygiene.append({'id': 'unpinned-requirement', 'file': rel,
                                'detail': f'{len(loose)} requirement(s) not pinned with ==, so not audited: {shown}'})
        if name in ('package-lock.json', 'npm-shrinkwrap.json') and re.search(r'"resolved":\s*"http://', text):
            hygiene.append({'id': 'insecure-source', 'file': rel, 'detail': 'package resolved over plain http://'})

    for directory, names in sorted(by_dir.items()):
        where = lambda n: os.path.join(directory, n) if directory else n
        if 'package.json' in names and not names & set(NODE_LOCKS):
            try:
                manifest = json.loads(pathlib.Path(root, where('package.json')).read_text(errors='replace'))
            except (OSError, ValueError):
                manifest = {}
            parent_has_lock = any(set(NODE_LOCKS) & by_dir.get(d, set()) for d in ancestors(directory))
            if (manifest.get('dependencies') or manifest.get('devDependencies')) and not parent_has_lock:
                hygiene.append({'id': 'missing-lockfile', 'file': where('package.json'),
                                'detail': 'dependencies declared but no lockfile committed: installs are not reproducible'})
        if 'Gemfile' in names and 'Gemfile.lock' not in names:
            hygiene.append({'id': 'missing-lockfile', 'file': where('Gemfile'), 'detail': 'no Gemfile.lock committed'})
        if 'go.mod' in names and 'go.sum' not in names and parse_go_mod(
                pathlib.Path(root, where('go.mod')).read_text(errors='replace')):
            hygiene.append({'id': 'missing-lockfile', 'file': where('go.mod'), 'detail': 'no go.sum committed'})
        if 'Pipfile' in names and 'Pipfile.lock' not in names:
            hygiene.append({'id': 'missing-lockfile', 'file': where('Pipfile'), 'detail': 'no Pipfile.lock committed'})
    return list(packages.values()), hygiene, lockfiles, uncovered


def ancestors(directory):
    while directory:
        directory = os.path.dirname(directory)
        yield directory


def http_json(url, payload=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json',
                                                           'User-Agent': 'seckits-dependency-audit'})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return json.load(res)


def query_osv(packages, fetch=http_json):
    """Return {index: [vuln ids]} for the given packages. Raises on any failed or malformed response."""
    hits = {}
    pending = [(i, None) for i in range(len(packages))]
    while pending:
        chunk, pending = pending[:1000], pending[1000:]
        queries = []
        for i, token in chunk:
            p = packages[i]
            q = {'package': {'ecosystem': p['ecosystem'], 'name': p['name']}, 'version': p['version']}
            if token:
                q['page_token'] = token
            queries.append(q)
        body = fetch(OSV_BATCH, {'queries': queries})
        results = body.get('results') if isinstance(body, dict) else None
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ValueError('unexpected OSV response')
        for (i, _), result in zip(chunk, results):
            result = result or {}
            hits.setdefault(i, []).extend(v['id'] for v in result.get('vulns', []))
            if result.get('next_page_token'):
                pending.append((i, result['next_page_token']))
    return {i: ids for i, ids in hits.items() if ids}


def describe(vuln, package):
    """Reduce an OSV record to what a developer needs to act."""
    severity = str((vuln.get('database_specific') or {}).get('severity') or '').upper()
    fixed = []
    for affected in vuln.get('affected') or []:
        ap = affected.get('package') or {}
        if ap.get('ecosystem') != package['ecosystem'] or pep503(ap.get('name', '')) != pep503(package['name']):
            continue
        severity = severity or str((affected.get('ecosystem_specific') or {}).get('severity') or '').upper()
        for rng in affected.get('ranges') or []:
            for event in rng.get('events') or []:
                if event.get('fixed') and event['fixed'] not in fixed and rng.get('type') != 'GIT':
                    fixed.append(event['fixed'])
    cves = sorted(a for a in vuln.get('aliases') or [] if a.startswith('CVE-'))
    summary = (vuln.get('summary') or (vuln.get('details') or '').strip().split('\n')[0])[:140]
    return {'id': vuln.get('id'), 'aliases': cves[:2], 'severity': severity if severity in SEVERITY_ORDER else 'UNKNOWN',
            'summary': summary, 'fixed': fixed[:4], 'url': f"https://osv.dev/vulnerability/{vuln.get('id')}"}


def audit(packages, fetch=http_json, max_details=300):
    public = [p for p in packages if not p['private']]
    hits = query_osv(public, fetch)
    ids = sorted({i for found in hits.values() for i in found})
    details = {}

    def load(vuln_id):
        try:
            return vuln_id, fetch(OSV_VULN + vuln_id)
        except Exception:  # the ID is still reported, just without metadata
            return vuln_id, {'id': vuln_id}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for vuln_id, record in pool.map(load, ids[:max_details]):
            details[vuln_id] = record
    findings = []
    for i, found in hits.items():
        p = public[i]
        unique = {}  # the same CVE is often published by several databases: keep the best-described record
        for vuln_id in found:
            d = describe(details.get(vuln_id, {'id': vuln_id}), p)
            key = d['aliases'][0] if d['aliases'] else d['id']
            best = unique.get(key)
            if best is None or (SEVERITY_ORDER[d['severity']], not d['fixed']) < (SEVERITY_ORDER[best['severity']], not best['fixed']):
                unique[key] = d
        for d in unique.values():
            findings.append(dict(d, ecosystem=p['ecosystem'], package=p['name'], version=p['version'],
                                 sources=p['sources']))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f['severity']], f['ecosystem'], f['package'], f['id']))
    return findings


def version_key(version):
    return [(0, int(part)) if part.isdigit() else (1, part) for part in re.split(r'[.+_-]', version) if part]


def released(fixed):
    return [f for f in fixed if not re.search(r'\d{14}-[0-9a-f]{12}$', f)]  # drop Go pseudo-versions (untagged commits)


def suggested_upgrade(version, advisories):
    """Lowest released version that clears every advisory listing a fix, by loose version ordering."""
    needed = []
    for adv in advisories:
        later = [f for f in released(adv['fixed']) if version_key(f) > version_key(version)]
        if later:
            needed.append(min(later, key=version_key))
    return max(needed, key=version_key) if needed else None


def print_findings(findings, show_all):
    groups = {}
    for f in findings:
        groups.setdefault((f['ecosystem'], f['package'], f['version']), []).append(f)
    for (ecosystem, name, version), advisories in groups.items():
        counts = {}
        for adv in advisories:
            counts[adv['severity']] = counts.get(adv['severity'], 0) + 1
        breakdown = ', '.join(f'{n} {sev.lower()}' for sev, n in sorted(counts.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))
        print(f"{advisories[0]['severity']:<9}{ecosystem:<10}{name} {version}  {len(advisories)} advisor"
              f"{'y' if len(advisories) == 1 else 'ies'} ({breakdown})  [{', '.join(advisories[0]['sources'])}]")
        upgrade = suggested_upgrade(version, advisories)
        unfixed = sum(1 for adv in advisories if not released(adv['fixed']))
        print('         ' + (f'upgrade to >= {upgrade}' if upgrade else 'no fixed release listed')
              + (f'; {unfixed} advisor{"y has" if unfixed == 1 else "ies have"} no fixed release yet' if upgrade and unfixed else ''))
        for adv in advisories if show_all else advisories[:3]:
            alias = f" ({', '.join(adv['aliases'])})" if adv['aliases'] else ''
            print(f"         - {adv['id']}{alias}: {adv['summary']}")
        if not show_all and len(advisories) > 3:
            print(f'         - … {len(advisories) - 3} more (--all or --json for the full list)')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('path', nargs='?', default='.', help='project directory (default: current directory)')
    p.add_argument('--offline', action='store_true', help='inventory and hygiene checks only; send nothing')
    p.add_argument('--exclude', action='append', default=[], metavar='GLOB',
                   help='never send packages whose name matches, e.g. "@acme/*" (repeatable)')
    p.add_argument('--all', action='store_true', help='list every advisory instead of the top three per package')
    p.add_argument('--strict', action='store_true', help='exit 1 on hygiene issues too')
    p.add_argument('--json', action='store_true', help='machine-readable output')
    args = p.parse_args(argv)
    root = pathlib.Path(args.path).resolve()
    if not root.is_dir():
        print(f'Not a directory: {root}', file=sys.stderr)
        return 2
    packages, hygiene, lockfiles, uncovered = collect(root)
    for entry in packages:
        if any(fnmatch.fnmatch(entry['name'], pattern) for pattern in args.exclude):
            entry['private'] = True
    withheld = sum(1 for e in packages if e['private'])
    findings, error = [], None
    if not args.offline and packages:
        try:
            findings = audit(packages)
        except Exception as exc:
            error = f'OSV query failed ({type(exc).__name__}): vulnerability status is UNKNOWN, not clean'
    result = {'lockfiles': lockfiles, 'packages': len(packages), 'withheld': withheld, 'checked_osv': not args.offline
              and not error and bool(packages), 'findings': findings, 'hygiene': hygiene, 'uncovered': uncovered,
              'error': error}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_findings(findings, args.all)
        for h in hygiene:
            print(f"HYGIENE  {h['id']:<22}{h['file']}: {h['detail']}")
        for u in uncovered:
            print(f'NOT COVERED  {u}')
        affected = len({(f['ecosystem'], f['package'], f['version']) for f in findings})
        status = 'OSV not queried (--offline)' if args.offline else (error or f'{len(findings)} known '
                                                                     f'vulnerabilit(ies) in {affected} package(s)')
        print(f"\n{len(packages)} package(s) from {len(lockfiles)} lockfile(s); {status}."
              + (f' {withheld} private package(s) withheld from OSV.' if withheld else ''))
        if not lockfiles:
            print('No supported lockfile found: nothing was audited.')
    if error:
        if args.json:
            print(error, file=sys.stderr)
        return 2
    return 1 if findings or (args.strict and hygiene) else 0


if __name__ == '__main__':
    sys.exit(main())
