#!/usr/bin/env python3
"""Run every SecKits scanner over a project and print one combined summary.

Runs the sibling skills' scripts (secrets, dependencies, infrastructure, code
hotspots) and merges their JSON. A scanner that is not installed or fails is
reported as NOT ASSESSED, never as clean.

Exit codes: 0 nothing actionable, 1 findings, 2 at least one scanner could not run.
"""
import argparse
import json
import pathlib
import subprocess
import sys

SKILLS = pathlib.Path(__file__).resolve().parents[2]
SCANNERS = {
    'secrets': ('secrets-scan/scripts/scan_secrets.py', []),
    'dependencies': ('dependency-audit/scripts/audit_deps.py', []),
    'infrastructure': ('infra-hardening/scripts/lint_infra.py', ['--fail-on', 'never']),
    'hotspots': ('secure-code-review/scripts/find_hotspots.py', []),
}
ORDER = ['critical', 'high', 'moderate', 'medium', 'low', 'unknown']


def run_scanner(name, root, extra=()):
    rel, args = SCANNERS[name]
    script = SKILLS / rel
    if not script.is_file():
        return {'status': 'not-installed', 'error': f'{rel} not found next to this skill'}
    try:
        proc = subprocess.run([sys.executable, str(script), str(root), '--json', *args, *extra],
                              capture_output=True, text=True, timeout=900)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {'status': 'error', 'error': f'{type(exc).__name__} while running {rel}'}
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {'status': 'error', 'error': (proc.stderr or proc.stdout).strip()[-300:] or f'exit {proc.returncode}'}
    if proc.returncode == 2 or data.get('error'):
        return {'status': 'error', 'error': data.get('error') or proc.stderr.strip()[-300:], 'data': data}
    return {'status': 'ok', 'data': data}


def tally(items, key='severity'):
    counts = {}
    for item in items:
        counts[str(item[key]).lower()] = counts.get(str(item[key]).lower(), 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: ORDER.index(kv[0]) if kv[0] in ORDER else len(ORDER))
    return ', '.join(f'{n} {sev}' for sev, n in ordered)


def summarize(results, limit):
    lines, actionable = [], False

    def section(title, result, body):
        nonlocal actionable
        if result['status'] != 'ok':
            lines.append(f"\n## {title}: NOT ASSESSED ({result['status']}: {result.get('error', '')})")
            return
        shown, headline, is_actionable = body(result['data'])
        actionable = actionable or is_actionable
        lines.append(f'\n## {title}: {headline}')
        lines.extend(f'  {row}' for row in shown[:limit])
        if len(shown) > limit:
            lines.append(f'  … {len(shown) - limit} more: run the individual scanner for the full list')

    def secrets(data):
        f = data['findings']
        rows = [f"{x['severity'].upper():<9}{x['rule']:<26}{x['file']}:{x['line']}  {x['match']}" for x in f]
        return rows, (f'{len(f)} potential secret(s) ({tally(f)})' if f else f"none found in {data['scanned']} {data['unit']}"), bool(f)

    def dependencies(data):
        f, packages = data['findings'], {}
        for x in f:
            packages.setdefault((x['ecosystem'], x['package'], x['version']), []).append(x)
        rows = [f"{items[0]['severity']:<9}{eco} {name} {version}: {len(items)} advisor{'y' if len(items) == 1 else 'ies'} ({tally(items)})"
                for (eco, name, version), items in packages.items()]
        rows += [f"HYGIENE  {h['id']} {h['file']}: {h['detail']}" for h in data['hygiene']]
        rows += [f'NOT COVERED  {u}' for u in data['uncovered']]
        if not data['lockfiles']:
            head = 'no supported lockfile found, nothing audited'
        elif not data['checked_osv']:
            head = f"{data['packages']} package(s) inventoried, OSV not queried"
        else:
            head = (f"{len(f)} advisor{'y' if len(f) == 1 else 'ies'} in {len(packages)} of {data['packages']} package(s)"
                    + (f' ({tally(f)})' if f else ''))
        return rows, head, bool(f)

    def infrastructure(data):
        f = data['findings']
        rows = [f"{x['severity'].upper():<9}{x['id']:<8}{x['file']}:{x['line']}  {x['title']}" for x in f]
        scanned = ', '.join(f'{n} {kind}' for kind, n in sorted(data['files'].items())) or 'no infrastructure files'
        actionable_here = any(x['severity'] in ('critical', 'high', 'medium') for x in f)
        return rows, (f'{len(f)} finding(s) ({tally(f)}) in {scanned}' if f else f'none found in {scanned}'), actionable_here

    def hotspots(data):
        leads, categories = data['leads'], {}
        for x in leads:
            categories.setdefault((x['category'], x['cwe']), []).append(x)
        rows = [f"{cat} ({cwe}): {len(items)}, e.g. {items[0]['file']}:{items[0]['line']}"
                for (cat, cwe), items in sorted(categories.items(), key=lambda kv: -len(kv[1]))]
        return rows, f"{len(leads)} lead(s) in {data['scanned_files']} source file(s) to triage (leads, not confirmed issues)", False

    section('Secrets', results['secrets'], secrets)
    section('Dependencies', results['dependencies'], dependencies)
    section('Infrastructure and CI', results['infrastructure'], infrastructure)
    section('Code hotspots', results['hotspots'], hotspots)
    return lines, actionable


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('path', nargs='?', default='.', help='project directory (default: current directory)')
    p.add_argument('--offline', action='store_true', help='do not query OSV; dependency status stays unknown')
    p.add_argument('--exclude', action='append', default=[], metavar='GLOB', help='package names never sent to OSV (repeatable)')
    p.add_argument('--limit', type=int, default=15, help='rows shown per section in text output (default: 15)')
    p.add_argument('--json', action='store_true', help='full merged scanner output')
    args = p.parse_args(argv)
    root = pathlib.Path(args.path).resolve()
    if not root.is_dir():
        print(f'Not a directory: {root}', file=sys.stderr)
        return 2
    dep_args = (['--offline'] if args.offline else []) + [a for g in args.exclude for a in ('--exclude', g)]
    results = {name: run_scanner(name, root, dep_args if name == 'dependencies' else ()) for name in SCANNERS}
    lines, actionable = summarize(results, args.limit)
    incomplete = [name for name, r in results.items() if r['status'] != 'ok']
    if args.offline:
        incomplete.append('dependencies (offline)')
    if args.json:
        print(json.dumps({'path': str(root), 'results': results, 'not_assessed': incomplete}, indent=2))
    else:
        print(f'# SecKits audit: {root}')
        print('\n'.join(lines))
        print('\nNot assessed: ' + (', '.join(incomplete) if incomplete else 'nothing skipped')
              + '. Scanners find known patterns only; authorization and business-logic flaws need a manual review.')
    if any(r['status'] != 'ok' for r in results.values()):
        return 2
    return 1 if actionable else 0


if __name__ == '__main__':
    sys.exit(main())
