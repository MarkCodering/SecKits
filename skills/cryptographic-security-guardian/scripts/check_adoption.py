#!/usr/bin/env python3
"""Conservative evidence gate. Not a source scanner or cryptographic certification."""
import argparse
import datetime as dt
import json
import pathlib
import re
import subprocess
import sys
import urllib.request
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / 'references/policy.json').read_text())


def nonempty(v):
    return isinstance(v, str) and bool(v.strip()) and v.strip().lower() not in {'todo', 'pending', 'unknown', 'n/a', 'replace-me'}


def utc(value):
    t = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if t.tzinfo is None:
        raise ValueError('timezone required')
    return t.astimezone(dt.timezone.utc)


def fresh(value, now):
    try:
        age = (now - utc(value)).total_seconds()
        return 0 <= age <= POLICY['max_evidence_age_hours'] * 3600
    except (ValueError, TypeError, AttributeError):
        return False


def https_url(v):
    return isinstance(v, str) and urlparse(v).scheme == 'https' and bool(urlparse(v).hostname)


def git_state(repo):
    def git(*args):
        return subprocess.check_output(['git', '-C', str(repo), *args], text=True).strip()
    return git('rev-parse', 'HEAD'), not git('status', '--porcelain', '--untracked-files=all')


def osv(package):
    payload = {'package': {'ecosystem': package['ecosystem'], 'name': package['name']}, 'version': package['version']}
    req = urllib.request.Request('https://api.osv.dev/v1/query', data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'}, method='POST')
    with urllib.request.urlopen(req, timeout=20) as res:
        body = json.load(res)
    if not isinstance(body, dict) or set(body) - {'vulns'} or not isinstance(body.get('vulns', []), list):
        raise ValueError('unexpected OSV response')
    return [v['id'] for v in body.get('vulns', [])]


def validate(record, revision, clean, now, query=osv):
    errors = []
    def require(condition, message):
        if not condition:
            errors.append(message)
    require(record.get('policy_version') == POLICY['version'], 'policy version mismatch')
    require(clean and record.get('revision') == revision and bool(re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', revision)), 'reviewed commit mismatch or dirty checkout')
    require(fresh(record.get('reviewed_at'), now), 'review timestamp stale, future, or invalid')
    for k in ('author', 'scope', 'threat_model', 'residual_risk', 'migration_rollback'):
        require(nonempty(record.get(k)), f'missing {k}')
    profile = POLICY['profiles'].get(record.get('profile'), {})
    require(bool(profile), 'unknown profile')
    uses = record.get('uses', [])
    require(isinstance(uses, list) and bool(uses), 'no cryptographic uses declared')
    for i, use in enumerate(uses):
        require(use.get('algorithm') in profile.get(use.get('purpose'), []), f'use {i}: unapproved algorithm/purpose/profile')
        for k in ('location', 'provider', 'provider_version', 'parameters', 'protocol_context'):
            require(nonempty(use.get(k)), f'use {i}: missing {k}')
    if any(u.get('purpose') in ('transport', 'tls_group', 'tls_cipher') for u in uses):
        purposes = {u.get('purpose') for u in uses}
        require({'transport', 'tls_group', 'tls_cipher'} <= purposes, 'TLS must declare protocol, group and cipher')
        require(record.get('peer_authentication') == 'post-quantum-verified', 'strict TLS gate requires verified PQ authentication; compatibility needs separate policy')
    reviews = record.get('reviews', {})
    for key in POLICY['required_reviews']:
        entry = reviews.get(key, {})
        require(entry.get('status') == 'clear' and fresh(entry.get('checked_at'), now) and nonempty(entry.get('finding')) and isinstance(entry.get('urls'), list) and bool(entry['urls']) and all(https_url(u) for u in entry['urls']), f'review {key}: missing/stale/unresolved evidence')
    controls = record.get('controls', {})
    for key in POLICY['required_controls']:
        entry = controls.get(key, {})
        require(entry.get('status') == 'pass' and nonempty(entry.get('evidence')), f'control {key}: no passing evidence')
    approval = record.get('approval', {})
    require(nonempty(approval.get('reviewer')) and approval.get('reviewer', '').strip().casefold() != str(record.get('author', '')).strip().casefold() and approval.get('revision') == revision and approval.get('status') == 'approved' and nonempty(approval.get('reference')) and fresh(approval.get('approved_at'), now), 'independent approval missing, stale or revision mismatch')
    if fresh(record.get('reviewed_at'), now) and fresh(approval.get('approved_at'), now):
        require(utc(approval['approved_at']) >= utc(record['reviewed_at']), 'approval predates review')
    packages = record.get('packages', [])
    require(isinstance(packages, list), 'packages must be a list')
    require(bool(packages) or nonempty(record.get('no_packages_rationale')), 'empty package inventory needs native-provider rationale')
    for i, pkg in enumerate(packages):
        require(all(nonempty(pkg.get(k)) for k in ('ecosystem', 'name', 'version')) and not re.search(r'[*~^<>=\s]', str(pkg.get('version', ''))) and str(pkg.get('version', '')).lower() not in ('latest', 'stable', 'main', 'master', 'dev'), f'package {i}: exact version required')
    if errors:
        return errors
    for pkg in packages:
        try:
            hits = query(pkg)
            require(not hits, f"OSV: {pkg['name']} {pkg['version']}: {', '.join(hits)}")
        except Exception as exc:
            errors.append(f"OSV check failed for {pkg['name']}: {type(exc).__name__}")
    return errors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('record', type=pathlib.Path)
    p.add_argument('--repo', required=True, type=pathlib.Path)
    args = p.parse_args()
    try:
        record = json.loads(args.record.read_text())
        revision, clean = git_state(args.repo)
        errors = validate(record, revision, clean, dt.datetime.now(dt.timezone.utc))
    except Exception as exc:
        errors = [f'Invalid evidence or execution error: {type(exc).__name__}']
    if errors:
        print(json.dumps({'decision': 'BLOCKED', 'errors': errors}, indent=2))
        return 1
    print(json.dumps({'decision': 'ELIGIBLE FOR PROTECTED RELEASE APPROVAL', 'revision': revision, 'warning': 'Evidence attestations are not independently authenticated by this script; protected CI must verify provenance, scope and approval.'}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
