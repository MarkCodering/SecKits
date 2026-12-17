#!/usr/bin/env python3
"""Find hardcoded secrets in a working tree, staged changes or git history.

Standard library only. Matches are always redacted in the output. A clean run
means "no known pattern matched", not "no secrets exist".

Exit codes: 0 no findings, 1 findings, 2 usage or execution error.
"""
import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys

BASELINE_NAME = '.seckits-secrets-baseline.json'
ALLOW_MARKERS = ('seckits:allow', 'gitleaks:allow', 'pragma: allowlist secret')
MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', 'vendor',
             '.next', '.tox', '.mypy_cache', '.pytest_cache', '.terraform', 'coverage', '.idea', '.gradle'}
SKIP_EXT = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.bmp', '.pdf', '.zip', '.gz', '.tgz', '.bz2', '.xz',
            '.7z', '.jar', '.war', '.class', '.so', '.dll', '.dylib', '.exe', '.bin', '.woff', '.woff2', '.ttf',
            '.eot', '.otf', '.mp3', '.mp4', '.mov', '.avi', '.wasm', '.pyc', '.map', '.svg', '.lockb'}
# Lockfiles are full of integrity hashes: keep the precise rules, drop the heuristic ones.
LOCKFILES = {'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'uv.lock',
             'Pipfile.lock', 'Cargo.lock', 'Gemfile.lock', 'composer.lock', 'go.sum', 'flake.lock'}

# (id, severity, description, regex). The secret is group 1 when present, else the whole match.
RULES = [
    ('private-key', 'critical', 'Private key block', r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'),
    ('aws-access-key-id', 'high', 'AWS access key ID', r'\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b'),
    ('aws-secret-access-key', 'critical', 'AWS secret access key',
     r'(?i)aws[\w.-]{0,24}secret[\w.-]{0,24}["\']?\s*[:=]\s*["\']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])'),
    ('github-token', 'critical', 'GitHub token', r'\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b'),
    ('github-fine-grained-token', 'critical', 'GitHub fine-grained token', r'\b(github_pat_[A-Za-z0-9_]{60,255})\b'),
    ('gitlab-token', 'critical', 'GitLab token', r'\b(gl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_-]{20,})'),
    ('slack-token', 'critical', 'Slack token', r'\b(xox[abeoprs]-[A-Za-z0-9-]{10,})'),
    ('slack-webhook', 'high', 'Slack incoming webhook',
     r'(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{20,})'),
    ('discord-webhook', 'high', 'Discord webhook',
     r'(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,})'),
    ('stripe-secret-key', 'critical', 'Stripe live secret key', r'\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b'),
    ('stripe-webhook-secret', 'high', 'Stripe webhook signing secret', r'\b(whsec_[A-Za-z0-9]{24,})\b'),
    ('google-api-key', 'high', 'Google API key', r'\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])'),
    ('gcp-service-account', 'critical', 'GCP service account key file', r'"type"\s*:\s*"(service_account)"'),
    ('anthropic-api-key', 'critical', 'Anthropic API key', r'\b(sk-ant-[A-Za-z0-9_-]{24,})'),
    ('openai-api-key', 'critical', 'OpenAI API key',
     r'\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,}|sk-[A-Za-z0-9]{48})(?![A-Za-z0-9_-])'),
    ('huggingface-token', 'high', 'Hugging Face token', r'\b(hf_[A-Za-z0-9]{30,})\b'),
    ('npm-token', 'critical', 'npm access token', r'\b(npm_[A-Za-z0-9]{36})\b'),
    ('pypi-token', 'critical', 'PyPI upload token', r'\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})'),
    ('sendgrid-api-key', 'critical', 'SendGrid API key', r'\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])'),
    ('twilio-api-key', 'high', 'Twilio API key', r'\b(SK[0-9a-f]{32})\b'),
    ('telegram-bot-token', 'high', 'Telegram bot token', r'\b(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])'),
    ('azure-storage-key', 'critical', 'Azure storage account key', r'AccountKey=([A-Za-z0-9+/]{86}==)'),
    ('digitalocean-token', 'critical', 'DigitalOcean token', r'\b(do[por]_v1_[a-f0-9]{64})\b'),
    ('database-url-password', 'high', 'Password embedded in a database URL',
     r'\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|clickhouse)://[^\s:/@"\']+:([^\s@/"\']{3,})@'),
    ('basic-auth-url', 'medium', 'Credentials embedded in a URL', r'\bhttps?://[^\s:/@"\'<>]+:([^\s@/"\'<>]{6,})@[\w.-]+'),
    ('jwt', 'medium', 'JSON Web Token',
     r'\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])'),
    ('bearer-token', 'medium', 'Hardcoded bearer token', r'(?i)\bbearer\s+([A-Za-z0-9_\-.=+/]{24,})'),
    ('generic-secret', 'medium', 'Hardcoded credential assignment',
     r'(?i)([a-z0-9_.-]*(?:passw(?:or)?d|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9_.-]*)'
     r'["\']?\s*(?:[:=]|:=|=>)\s*["\']([^"\'\s]{8,})["\']'),
]
COMPILED = [(i, sev, desc, re.compile(rx)) for i, sev, desc, rx in RULES]
HEURISTIC = {'generic-secret', 'bearer-token', 'jwt', 'basic-auth-url'}
SEVERITY_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}

PLACEHOLDER = re.compile(
    r'(?i)example|sample|placeholder|change[_-]?me|replace|redacted|dummy|fake|your[_-]|yourkey|x{4,}|0{6,}|'
    r'1234567|abcdefg|\.\.\.|\*{3,}|<[^>]*>|\$\{|\{\{|%\(|\$\(|^\$|process\.env|os\.environ|getenv|^env[.:]|'
    r'^vault:|^secrets?\.|^ref\+|^arn:aws:|todo|insert|^none$|^null$|^true$|^false$|^\{[^{}]*\}$|^%\(?\w+\)?[sd]$')
WEAK_DEV_PASSWORDS = {'password', 'passwd', 'pass', 'postgres', 'root', 'admin', 'secret', 'test', 'user', 'guest',
                      'mysql', 'redis', 'mongo', 'localdev', 'devpassword'}
NON_SECRET_KEY = re.compile(
    r'(?i)(?:_|-|\.)(?:name|id|ids|url|uri|path|file|dir|type|header|field|param|env|var|prefix|suffix|endpoint|'
    r'expiry|expires|ttl|length|len|regex|pattern|format|label|title|hint|help|message|msg|error|count|limit)$|'
    r'^(?:max|min|num|total)[_-]?tokens?$')


def entropy(value):
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def redact(secret):
    if len(secret) < 12:
        return '*' * 4 + f' ({len(secret)} chars)'
    return f'{secret[:4]}… ({len(secret)} chars)'


def fingerprint(rule, path, secret):
    return hashlib.sha256(f'{rule}\0{path}\0{secret}'.encode()).hexdigest()[:20]


def is_false_positive(rule, match, secret):
    if PLACEHOLDER.search(secret) or len(set(secret)) <= 3:
        return True
    if rule == 'generic-secret':
        key = match.group(1)
        if NON_SECRET_KEY.search(key) or secret.startswith(('http://', 'https://', '/', './', '~/')):
            return True
        if secret.lower() in WEAK_DEV_PASSWORDS and 'prod' not in key.lower():
            return True
        return entropy(secret) < 2.8
    if rule in ('database-url-password', 'basic-auth-url'):
        return secret.lower() in WEAK_DEV_PASSWORDS
    if rule == 'bearer-token':
        return entropy(secret) < 3.5
    return False


def scan_line(line, path, lineno, heuristics=True):
    """Yield finding dicts for one line. Each span is reported once, by the most specific rule."""
    if any(marker in line for marker in ALLOW_MARKERS):
        return
    seen = []
    for rule, severity, desc, rx in COMPILED:
        if rule in HEURISTIC and not heuristics:
            continue
        for m in rx.finditer(line):
            secret = m.group(m.lastindex) if m.lastindex else m.group(0)
            if is_false_positive(rule, m, secret):
                continue
            if any(secret in other or other in secret for other in seen):
                continue
            seen.append(secret)
            yield {'rule': rule, 'severity': severity, 'description': desc, 'file': path, 'line': lineno,
                   'match': redact(secret), 'fingerprint': fingerprint(rule, path, secret)}


def scan_text(text, path):
    heuristics = pathlib.PurePath(path).name not in LOCKFILES
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:  # minified or generated: too noisy for heuristics, still check precise rules
            yield from scan_line(line[:20000], path, lineno, heuristics=False)
        else:
            yield from scan_line(line, path, lineno, heuristics)


def git(root, *args, text=True):
    return subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True, text=text).stdout


def is_git_repo(root):
    try:
        return git(root, 'rev-parse', '--is-inside-work-tree').strip() == 'true'
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def skip_name(rel):
    p = pathlib.PurePath(rel)
    return p.suffix.lower() in SKIP_EXT or p.name == BASELINE_NAME or p.name.endswith(('.min.js', '.min.css'))


def working_tree_files(root):
    if is_git_repo(root):
        out = git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard')
        return sorted({f for f in out.split('\0') if f and not skip_name(f)})
    files = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            rel = os.path.relpath(os.path.join(base, name), root)
            if not skip_name(rel):
                files.append(rel)
    return sorted(files)


def decode(data):
    if b'\0' in data[:8192]:
        return None
    return data.decode('utf-8', errors='replace')


def scan_working_tree(root):
    findings, scanned = [], 0
    for rel in working_tree_files(root):
        path = pathlib.Path(root, rel)
        try:
            if not path.is_file() or path.stat().st_size > MAX_BYTES:
                continue
            text = decode(path.read_bytes())
        except OSError:
            continue
        if text is None:
            continue
        scanned += 1
        findings.extend(scan_text(text, rel))
    return findings, scanned


def scan_staged(root):
    findings, scanned = [], 0
    names = git(root, 'diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR').split('\0')
    for rel in filter(None, names):
        if skip_name(rel):
            continue
        try:
            data = git(root, 'show', f':{rel}', text=False)
        except subprocess.CalledProcessError:
            continue
        text = decode(data) if len(data) <= MAX_BYTES else None
        if text is None:
            continue
        scanned += 1
        findings.extend(scan_text(text, rel))
    return findings, scanned


def scan_history(root, max_commits):
    """Scan lines added by any commit on any ref. Finds secrets that were later deleted."""
    args = ['log', '--all', '-p', '-U0', '--no-color', '--no-ext-diff', '--format=commit %H']
    if max_commits:
        args.append(f'--max-count={max_commits}')
    out = subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True).stdout
    findings, commits, seen = [], 0, set()
    commit = path = None
    lineno = 0
    for raw in out.decode('utf-8', errors='replace').splitlines():
        if raw.startswith('commit ') and len(raw) >= 47:
            commit, path, commits = raw[7:19], None, commits + 1
        elif raw.startswith('+++ '):
            path = raw[6:] if raw.startswith('+++ b/') else None
            if path and skip_name(path):
                path = None
        elif raw.startswith('@@'):
            m = re.match(r'@@ -\S+ \+(\d+)', raw)
            lineno = int(m.group(1)) if m else 0
        elif raw.startswith('+') and path:
            heuristics = pathlib.PurePath(path).name not in LOCKFILES and len(raw) <= 4000
            for f in scan_line(raw[1:20000], path, lineno, heuristics):
                if f['fingerprint'] not in seen:
                    seen.add(f['fingerprint'])
                    f['commit'] = commit
                    findings.append(f)
            lineno += 1
    return findings, commits


def load_baseline(path):
    try:
        data = json.loads(pathlib.Path(path).read_text())
        return set(data.get('fingerprints', []))
    except FileNotFoundError:
        return set()


HOOK_MARKER = '# seckits secrets-scan pre-commit hook'


def install_hook(root):
    hooks = pathlib.Path(git(root, 'rev-parse', '--git-path', 'hooks').strip())
    if not hooks.is_absolute():
        hooks = pathlib.Path(root, hooks)
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / 'pre-commit'
    if hook.exists() and HOOK_MARKER not in hook.read_text(errors='replace'):
        print(f'Refusing to overwrite existing hook: {hook}\n'
              f'Add this line to it instead:\n  python3 "{hooks / "seckits_scan_secrets.py"}" --staged || exit 1',
              file=sys.stderr)
        shutil.copyfile(__file__, hooks / 'seckits_scan_secrets.py')
        return 2
    shutil.copyfile(__file__, hooks / 'seckits_scan_secrets.py')
    hook.write_text(f'#!/bin/sh\n{HOOK_MARKER}\n'
                    'exec python3 "$(dirname "$0")/seckits_scan_secrets.py" --staged\n')
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f'Installed {hook} (scanner copied next to it). Bypass once with: git commit --no-verify')
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('path', nargs='?', default='.', help='directory to scan (default: current directory)')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--staged', action='store_true', help='scan only the staged version of staged files')
    mode.add_argument('--history', action='store_true', help='scan lines added by every commit on every ref')
    mode.add_argument('--install-hook', action='store_true', help='install a git pre-commit hook that runs --staged')
    p.add_argument('--max-commits', type=int, default=0, help='with --history, limit to the newest N commits')
    p.add_argument('--baseline', help=f'baseline file of accepted fingerprints (default: <path>/{BASELINE_NAME})')
    p.add_argument('--write-baseline', action='store_true', help='record current findings as accepted, then exit 0')
    p.add_argument('--json', action='store_true', help='machine-readable output')
    args = p.parse_args(argv)
    root = pathlib.Path(args.path).resolve()
    if not root.is_dir():
        print(f'Not a directory: {root}', file=sys.stderr)
        return 2
    try:
        if args.install_hook:
            return install_hook(root)
        if args.staged:
            findings, scanned = scan_staged(root)
            unit = 'staged files'
        elif args.history:
            findings, scanned = scan_history(root, args.max_commits)
            unit = 'commits'
        else:
            findings, scanned = scan_working_tree(root)
            unit = 'files'
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f'git failed ({type(exc).__name__}): --staged, --history and --install-hook need a git repository',
              file=sys.stderr)
        return 2

    baseline_path = pathlib.Path(args.baseline) if args.baseline else root / BASELINE_NAME
    if args.write_baseline:
        prints = sorted({f['fingerprint'] for f in findings} | load_baseline(baseline_path))
        baseline_path.write_text(json.dumps({'version': 1, 'fingerprints': prints}, indent=2) + '\n')
        print(f'Wrote {len(prints)} accepted fingerprint(s) to {baseline_path}')
        return 0
    accepted = load_baseline(baseline_path)
    suppressed = sum(1 for f in findings if f['fingerprint'] in accepted)
    findings = [f for f in findings if f['fingerprint'] not in accepted]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f['severity']], f['file'], f['line']))

    if args.json:
        print(json.dumps({'findings': findings, 'scanned': scanned, 'unit': unit, 'suppressed': suppressed}, indent=2))
    else:
        for f in findings:
            where = f"{f['file']}:{f['line']}" + (f" @ {f['commit']}" if f.get('commit') else '')
            print(f"{f['severity'].upper():<8} {f['rule']:<26} {where}  {f['match']}")
        note = f', {suppressed} suppressed by baseline' if suppressed else ''
        print(f"\n{len(findings)} potential secret(s) in {scanned} {unit}{note}.")
        if findings:
            print('Treat each confirmed secret as compromised: rotate it first, then remove it. '
                  'Mark a verified false positive with a trailing "seckits:allow" comment.')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
