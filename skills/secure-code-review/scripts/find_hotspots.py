#!/usr/bin/env python3
"""Map security-sensitive code locations (dangerous sinks) so a reviewer knows where to look first.

Standard library only. Every hit is a LEAD, not a vulnerability: the reviewer must
trace whether attacker-controlled data reaches it. No hits does not mean the code
is safe; logic flaws and missing authorization are invisible to pattern matching.

Exit codes: 0 scan completed (with or without leads), 2 error.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', 'vendor', '.next',
             '.tox', '.terraform', 'site-packages', 'coverage', '.gradle', 'third_party', 'bower_components'}
MAX_BYTES = 1024 * 1024

PY, JS, GO, JAVA, PHP, RB, C, SH, CS = 'python', 'javascript', 'go', 'java', 'php', 'ruby', 'c', 'shell', 'csharp'
LANG_BY_EXT = {
    '.py': PY, '.js': JS, '.jsx': JS, '.ts': JS, '.tsx': JS, '.mjs': JS, '.cjs': JS, '.vue': JS, '.svelte': JS,
    '.go': GO, '.java': JAVA, '.kt': JAVA, '.kts': JAVA, '.scala': JAVA, '.php': PHP, '.rb': RB, '.erb': RB,
    '.c': C, '.h': C, '.cc': C, '.cpp': C, '.hpp': C, '.sh': SH, '.bash': SH, '.zsh': SH, '.cs': CS,
}

# (category, CWE, languages or None for all, regex, what to verify)
RULES = [
    ('command-injection', 'CWE-78', {PY},
     r'\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bcommands\.getoutput\(',
     'Is any part of the command built from input? Pass an argument list and no shell.'),
    ('command-injection', 'CWE-78', {JS},
     r'\b(?:child_process\.)?(?:exec|execSync)\s*\(|\bspawn(?:Sync)?\([^)]*shell\s*:\s*true',
     'Use execFile/spawn with an argument array; never interpolate input into a shell string.'),
    ('command-injection', 'CWE-78', {GO}, r'exec\.Command(?:Context)?\(\s*(?:[^)]*,\s*)?"(?:sh|bash|cmd|powershell)"',
     'Shell invoked: confirm no input reaches the command string.'),
    ('command-injection', 'CWE-78', {JAVA}, r'Runtime\.getRuntime\(\)\.exec\(|new\s+ProcessBuilder\(',
     'Confirm arguments are a fixed list and input cannot add shell metacharacters.'),
    ('command-injection', 'CWE-78', {PHP}, r'\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`[^`]*\$',
     'Escape with escapeshellarg or avoid the shell entirely.'),
    ('command-injection', 'CWE-78', {RB}, r'\b(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*[\( ]["\'][^"\']*#\{|`[^`]*#\{',
     'Interpolated shell command: pass separate arguments instead.'),
    ('command-injection', 'CWE-78', {C}, r'\b(?:system|popen)\s*\(', 'Confirm the command is constant.'),
    ('command-injection', 'CWE-78', {CS}, r'Process\.Start\(', 'Confirm the file name and arguments are not input.'),
    ('code-injection', 'CWE-95', {PY}, r'(?<![\w.\'"])(?:eval|exec)\(|\b__import__\s*\(|\bcompile\s*\([^)]*,\s*["\']exec',
     'Dynamic evaluation: is the evaluated text ever influenced by input?'),
    ('code-injection', 'CWE-95', {JS}, r'(?<![\w.\'"])eval\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["\'`]|\bvm\.run\w*\(',
     'Dynamic evaluation: is the evaluated text ever influenced by input?'),
    ('code-injection', 'CWE-95', {PHP, RB}, r'(?<![\w.])(?:eval|assert|create_function|instance_eval|class_eval)\s*[\( ]|\.constantize\b|\bsend\s*\(\s*params',
     'Dynamic evaluation or dispatch on input.'),
    ('sql-injection', 'CWE-89', {PY},
     r'\.(?:execute|executemany|raw|extra)\s*\(\s*(?:f["\']|["\'][^"\']*["\']\s*(?:%|\+|\.format\())|\btext\s*\(\s*f["\']',
     'Query built with string formatting: use bound parameters.'),
    ('sql-injection', 'CWE-89', {JS},
     r'\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|["\'][^"\']*["\']\s*\+)',
     'Query built with interpolation or concatenation: use placeholders.'),
    ('sql-injection', 'CWE-89', {GO}, r'(?:Query|QueryRow|Exec)(?:Context)?\([^)]*fmt\.Sprintf|fmt\.Sprintf\(\s*"(?i:select|insert|update|delete)\b',
     'SQL assembled with Sprintf: use query arguments.'),
    ('sql-injection', 'CWE-89', {JAVA, CS, PHP, RB},
     r'(?i)(?:createStatement\(|executeQuery\(\s*"[^"]*"\s*\+|"\s*(?:select|insert|update|delete)\b[^"]*"\s*(?:\+|\.\s*\$)|'
     r'(?:mysqli?_query|pg_query)\s*\(|\.where\(\s*"[^"]*#\{|SqlCommand\(\s*\$?"[^"]*(?:\{|"\s*\+))',
     'Concatenated SQL: use prepared statements.'),
    ('xss', 'CWE-79', {JS},
     r'\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\bv-html\s*=|\{@html\s|\.insertAdjacentHTML\s*\(|bypassSecurityTrust\w+\(',
     'Raw HTML sink: is the value sanitized (e.g. DOMPurify) or attacker-influenced?'),
    ('xss', 'CWE-79', {PY, RB, PHP, JAVA},
     r'\bmark_safe\s*\(|\bMarkup\s*\(|\|\s*safe\b|\.html_safe\b|(?<![\w.])raw\s*\(|<%==|\becho\s+\$_(?:GET|POST|REQUEST|COOKIE)|autoescape\s*=\s*False|\{%\s*autoescape\s+(?:off|false)',
     'Output escaping disabled: confirm the value can never contain user input.'),
    ('template-injection', 'CWE-1336', {PY, JS}, r'\brender_template_string\s*\(|\bTemplate\s*\([^)]*(?:request|input|req\.)|\bfrom_string\s*\(',
     'Template source built at runtime: user input must be data, never template text.'),
    ('unsafe-deserialization', 'CWE-502', {PY},
     r'\b(?:c?[pP]ickle|dill|shelve|marshal|jsonpickle)\.(?:loads?|open|decode|Unpickler)\s*\(|\byaml\.(?:unsafe_)?load\s*\((?![^)]*Safe)|\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)|\bjoblib\.load\s*\(',
     'Deserializing untrusted bytes executes code: use JSON or a safe loader.'),
    ('unsafe-deserialization', 'CWE-502', {JAVA, CS, PHP, RB, JS},
     r'\bObjectInputStream\b|\breadObject\s*\(|\bXMLDecoder\b|\bBinaryFormatter\b|TypeNameHandling\.(?:All|Auto|Objects)|(?<![\w.])unserialize\s*\(|\bMarshal\.load\b|\bYAML\.load\s*\((?![^)]*safe)|node-serialize|\bserialize-javascript\b',
     'Native deserialization of input can execute code.'),
    ('path-traversal', 'CWE-22', {PY},
     r'\b(?:tarfile|zipfile)\b.*\.extractall\s*\(|\.extractall\s*\(|\bsend_file\s*\(|\bopen\s*\([^)]*(?:request\.|flask\.request|\.args|\.form|\.GET|\.POST)',
     'File path or archive member names from input: resolve and confirm it stays inside the base directory.'),
    ('path-traversal', 'CWE-22', {JS},
     r'\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|sendFile|unlink|unlinkSync|readdir)\s*\([^)]*\breq(?:uest)?\.(?:query|params|body)|path\.join\s*\([^)]*\breq(?:uest)?\.',
     'Path built from request data: normalize and confirm it stays inside the base directory.'),
    ('path-traversal', 'CWE-22', {PHP, RB, GO, JAVA},
     r'\b(?:include|require)(?:_once)?\s*\(?\s*\$_|\bfile_get_contents\s*\(\s*\$_|\bsend_file\s+params|\bFile\.(?:read|open)\s*\(\s*params|filepath\.Join\([^)]*r\.(?:URL|Form)|new\s+File\s*\([^)]*getParameter',
     'Path built from request data.'),
    ('ssrf', 'CWE-918', {PY, JS, GO, RB, PHP, JAVA},
     r'\b(?:requests|httpx|aiohttp|urllib\.request)\.\w+\s*\([^)]*(?:request\.|\.args|\.form|\.GET|\.POST|params\[)|\b(?:fetch|axios(?:\.\w+)?|got|needle)\s*\([^)]*\breq(?:uest)?\.(?:query|params|body)|http\.Get\(\s*r\.(?:URL|Form)|\bcurl_setopt\([^)]*CURLOPT_URL[^)]*\$_|URI\.open\s*\(\s*params',
     'Server-side request to an input-derived URL: allowlist hosts and block internal ranges.'),
    ('open-redirect', 'CWE-601', {PY, JS, RB, PHP, JAVA, GO},
     r'\bredirect(?:_to)?\s*\(?\s*(?:request\.|params\[|req(?:uest)?\.(?:query|params|body)|\$_(?:GET|REQUEST))|res\.redirect\s*\([^)]*\breq\.|sendRedirect\s*\([^)]*getParameter|header\s*\(\s*["\']Location:\s*["\']?\s*\.\s*\$_',
     'Redirect target from input: allow only relative paths or allowlisted hosts.'),
    ('tls-verification-disabled', 'CWE-295', None,
     r'verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true|CERT_NONE|check_hostname\s*=\s*False|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAll|ServerCertificateValidationCallback\s*=|VERIFY_NONE|curl\s[^|\n]*(?:\s-k\b|--insecure)|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)',
     'Certificate validation is off: any network attacker can read and modify this traffic.'),
    ('weak-crypto', 'CWE-327', None,
     r'(?i)\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\b|createHash\(\s*["\'](?:md5|sha1)["\']|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\b(?:md5|sha1)\.(?:New|Sum)\b|\b(?:DES|RC4|Blowfish|ARC4)\b[.(]|\b(?:AES/)?ECB\b|MODE_ECB|createCipher\(',
     'Broken or unauthenticated primitive: fine for checksums, never for passwords, signatures or encryption.'),
    ('insecure-randomness', 'CWE-338', None,
     r'(?i)(?:token|secret|password|passwd|nonce|salt|otp|session|api_?key|reset|csrf|verif\w*)\w*\s*[:=].*(?:\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\b|Math\.random\(\)|\bmt_rand\(|\brand\(\)|\bnew\s+Random\(|rand\.(?:Int|Intn|Read)\b)|(?:\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\b|Math\.random\(\)|\bmt_rand\().*(?:token|secret|password|otp|session|nonce)',
     'Non-cryptographic RNG near a security value: use the OS CSPRNG (secrets, crypto.randomBytes, crypto/rand).'),
    ('jwt-verification', 'CWE-347', None,
     r'(?i)verify_signature["\']?\s*:\s*False|algorithms?\s*[:=]\s*\[?\s*["\']none["\']|jwt\.decode\s*\([^)]*verify\s*=\s*False|\bjwt[-_]?decode\s*\(|jwt\.decode\s*\((?![^)]*(?:key|secret|algorithms))|ignoreExpiration\s*:\s*true|ParseUnverified\(',
     'Token may be accepted without signature, algorithm or expiry checks.'),
    ('xxe', 'CWE-611', {PY, JAVA, CS, PHP},
     r'\bxml\.(?:etree|dom|sax)\b|\blxml\.etree\.(?:parse|fromstring|XMLParser)\b|\bDocumentBuilderFactory\b|\bSAXParserFactory\b|\bXMLInputFactory\b|\bXmlReader\.Create\b|LIBXML_NOENT|\bsimplexml_load_\w+\(',
     'XML parser: confirm external entities and DTDs are disabled before parsing untrusted XML.'),
    ('permissive-cors', 'CWE-942', None,
     r'(?i)Access-Control-Allow-Origin["\']?\s*[,:=]\s*["\']\*|origin\s*:\s*(?:true|["\']\*["\'])|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*["\']\*|AllowAllOrigins\s*:\s*true|\.AllowAnyOrigin\(\)',
     'Wildcard or reflected origin: never combine with credentials; allowlist exact origins.'),
    ('csrf-disabled', 'CWE-352', None,
     r'(?i)@csrf_exempt|csrf\(\)\.disable\(\)|csrf\.disable\b|skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false',
     'CSRF protection is off: confirm this endpoint is not cookie-authenticated.'),
    ('debug-enabled', 'CWE-489', None,
     r'\bDEBUG\s*=\s*True\b|\.run\([^)]*debug\s*=\s*True|\bdisplay_errors\s*=\s*(?:On|1)\b|app\.use\(\s*errorhandler\(|FLASK_DEBUG\s*=\s*1|\bpdb\.set_trace\(|\bbinding\.pry\b',
     'Debug mode leaks internals and can allow code execution: must be off in production.'),
    ('mass-assignment', 'CWE-915', {PY, JS, RB, PHP},
     r'\.(?:create|update|findOneAndUpdate|updateOne|insertOne|build|new|assign_attributes|update_attributes)\s*\(\s*(?:req(?:uest)?\.body|params(?:\[|\.permit!)|request\.(?:json|data|POST)|\$request->all\(\))|\*\*request\.(?:json|data|POST|form)|Object\.assign\s*\([^,]+,\s*req\.body|\bextract\s*\(\s*\$_',
     'Whole request body written to a model: allowlist fields so callers cannot set role, owner or price.'),
    ('prototype-pollution', 'CWE-1321', {JS}, r'\b(?:_\.)?(?:merge|defaultsDeep|extend|set)\s*\([^)]*\breq\.(?:body|query)|\[\s*req\.(?:body|query|params)\.[\w.]+\s*\]\s*=',
     'Deep merge or dynamic key from request data: block __proto__ and constructor keys.'),
    ('memory-safety', 'CWE-120', {C}, r'\b(?:strcpy|strcat|sprintf|vsprintf|gets|scanf)\s*\(|\bmemcpy\s*\([^)]*(?:strlen|argv|len\b)',
     'Unbounded copy: use the length-bounded variant and check the destination size.'),
    ('unsafe-shell', 'CWE-78', {SH}, r'\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|(?<![\w.])eval\s+["$]|chmod\s+(?:-R\s+)?(?:777|a\+rwx)|\brm\s+-rf\s+"?\$\{?\w+\}?/?"?\s*$',
     'Pipes a download into a shell, evals a variable, or opens permissions to everyone.'),
    ('insecure-temp-file', 'CWE-377', {PY, C, PHP, RB}, r'\btempfile\.mktemp\s*\(|\b(?:mktemp|tmpnam|tempnam)\s*\(|["\']/tmp/[\w.-]+["\']',
     'Predictable temp path: use mkstemp/NamedTemporaryFile so another user cannot pre-create it.'),
    ('auth-bypass-marker', 'CWE-287', None,
     r'(?i)(?:#|//|/\*)\s*(?:todo|fixme|hack|xxx)\b.*\b(?:auth\w*|security|permission|password|csrf|sanitiz\w*|validat\w*|escape)\b|\b(?:skip|disable|bypass|no)_?auth\w*\s*[:=]\s*(?:true|1)\b|@PermitAll|permit_all|AllowAnonymous|\bpermission_classes\s*=\s*\[\s*AllowAny',
     'Deferred or disabled security control.'),
    ('sensitive-logging', 'CWE-532', None,
     r'(?i)\b(?:log(?:ger|ging)?|console|print|puts|fmt|System\.out)\.?\w*\s*[\.(][^)\n]*\b(?:password|passwd|secret|api_?key|access_?token|authorization|credit_?card|ssn)\b',
     'Sensitive value may reach logs: log an identifier, never the secret.'),
    ('webview-or-postmessage', 'CWE-346', {JS}, r'postMessage\s*\([^)]*,\s*["\']\*["\']|addEventListener\s*\(\s*["\']message["\']|nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false',
     'Cross-origin messaging or relaxed Electron isolation: check event.origin and keep isolation on.'),
]
COMPILED = [(cat, cwe, langs, re.compile(rx), hint) for cat, cwe, langs, rx, hint in RULES]
COMMENT = re.compile(r'^\s*(?:#|//|\*|/\*|<!--|--\s)')
TEST_PATH = re.compile(r'(?i)(?:^|/)(?:tests?|__tests__|spec|specs|testdata|fixtures|e2e|mocks?)(?:/|$)|(?:[._-]test|[._-]spec|_test)\.\w+$|(?:^|/)test_[\w.-]+$|(?:^|/)conftest\.py$')


def list_files(root):
    try:
        out = subprocess.run(['git', '-C', str(root), 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
                             check=True, capture_output=True, text=True).stdout
        files = [f for f in out.split('\0') if f]
    except (subprocess.CalledProcessError, FileNotFoundError):
        files = []
        for base, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            files.extend(os.path.relpath(os.path.join(base, n), root) for n in names)
    return sorted(f for f in files if not SKIP_DIRS & set(pathlib.PurePath(f).parts))


def scan_text(text, rel, lang):
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 1000:
            continue  # minified or generated
        commented = bool(COMMENT.match(line))
        for category, cwe, langs, rx, hint in COMPILED:
            if langs is not None and lang not in langs:
                continue
            if commented and category != 'auth-bypass-marker':
                continue
            if rx.search(line):
                yield {'category': category, 'cwe': cwe, 'file': rel, 'line': lineno,
                       'code': line.strip()[:160], 'verify': hint}


def scan(root, include_tests=False, only=None):
    leads, scanned = [], 0
    for rel in list_files(root):
        lang = LANG_BY_EXT.get(pathlib.PurePath(rel).suffix.lower())
        if not lang or rel.endswith(('.min.js', '.d.ts')):
            continue
        if not include_tests and TEST_PATH.search(rel.replace(os.sep, '/')):
            continue
        path = pathlib.Path(root, rel)
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        scanned += 1
        for lead in scan_text(text, rel, lang):
            if only is None or lead['category'] in only:
                leads.append(lead)
    return leads, scanned


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('path', nargs='?', default='.', help='directory to scan (default: current directory)')
    p.add_argument('--include-tests', action='store_true', help='also scan test, spec and fixture files')
    p.add_argument('--only', action='append', metavar='CATEGORY', help='limit to a category (repeatable)')
    p.add_argument('--list-categories', action='store_true', help='print the categories and exit')
    p.add_argument('--json', action='store_true', help='machine-readable output')
    args = p.parse_args(argv)
    if args.list_categories:
        for category, cwe in sorted({(c, w) for c, w, *_ in RULES}):
            print(f'{category:<28}{cwe}')
        return 0
    root = pathlib.Path(args.path).resolve()
    if not root.is_dir():
        print(f'Not a directory: {root}', file=sys.stderr)
        return 2
    leads, scanned = scan(root, args.include_tests, set(args.only) if args.only else None)
    if args.json:
        print(json.dumps({'leads': leads, 'scanned_files': scanned}, indent=2))
        return 0
    groups = {}
    for lead in leads:
        groups.setdefault((lead['category'], lead['cwe'], lead['verify']), []).append(lead)
    for (category, cwe, hint), items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print(f'\n{category} ({cwe}): {len(items)} lead(s)\n  verify: {hint}')
        for lead in items:
            print(f"  {lead['file']}:{lead['line']}  {lead['code']}")
    print(f'\n{len(leads)} lead(s) in {scanned} source file(s). Leads are places to review, not confirmed vulnerabilities.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
