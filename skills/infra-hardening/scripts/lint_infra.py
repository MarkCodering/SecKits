#!/usr/bin/env python3
"""Lint Dockerfiles, GitHub Actions workflows, Kubernetes manifests, Compose files and Terraform
for common security misconfigurations.

Standard library only: line and block heuristics, not a full parser or policy engine.
It catches the frequent, high-impact mistakes; pair it with hadolint, zizmor,
trivy config or checkov when those are available.

Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 error.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', 'vendor', '.next',
             '.tox', '.terraform', 'site-packages'}
SEVERITY = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
SECRET_NAME = r'\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)\w*'
PIPE_TO_SHELL = re.compile(r'\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b')
TLS_OFF = re.compile(r'--no-check-certificate|\bcurl\b[^|;&]*\s(?:-k|--insecure)\b|--allow-unauthenticated|'
                     r'--trusted-host|strict-ssl\s+false|GIT_SSL_NO_VERIFY|--force-yes')
DANGEROUS_CAPS = re.compile(r'\b(?:ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|NET_RAW)\b')
DATASTORE_PORTS = {'5432', '3306', '6379', '27017', '9200', '11211', '2375', '5984', '9042', '1433', '5672'}
UNTRUSTED_CONTEXT = re.compile(
    r'\$\{\{[^}]*\b(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|'
    r'commits|pages|workflow_run|release)[\w.\[\]\*\'"-]*\.(?:title|body|message|name|email|ref|label|head_branch|'
    r'head_ref|description|display_title|tag_name)|github\.head_ref|github\.event\.(?:ref|head_ref))\b[^}]*\}\}')

RULES = {
    'DF001': ('medium', 'Base image is not pinned to a version',
              'Pin a specific tag, ideally with an @sha256 digest, so builds are reproducible and reviewable.'),
    'DF002': ('medium', 'Container runs as root',
              'Add a non-root USER in the final stage (create one, or use the image\'s unprivileged user).'),
    'DF003': ('medium', 'ADD fetches a remote URL without verification',
              'Download in a RUN step and verify a checksum or signature, or COPY a vetted local file.'),
    'DF004': ('high', 'Remote script piped straight into a shell',
              'Download, verify a pinned checksum, then execute. Prefer a package from a signed repository.'),
    'DF005': ('high', 'Secret baked into the image via ENV or ARG',
              'Use BuildKit secrets (RUN --mount=type=secret) at build time and inject runtime secrets from the platform.'),
    'DF006': ('low', 'Build ARG with a secret-like name',
              'ARG values persist in image history. Use RUN --mount=type=secret instead.'),
    'DF007': ('low', 'World-writable permissions (chmod 777)', 'Grant the narrowest mode the process needs.'),
    'DF008': ('low', 'COPY of the whole build context without a .dockerignore',
              'Add a .dockerignore excluding .git, .env, credentials and local artifacts.'),
    'DF009': ('medium', 'TLS or package signature verification disabled during build',
              'Remove the insecure flag and fix the trust chain instead.'),
    'GA001': ('medium', 'Action not pinned to a full commit SHA',
              'Pin to the 40-character commit SHA (keep the version in a comment); tags can be moved by the publisher.'),
    'GA002': ('medium', 'Workflow does not restrict GITHUB_TOKEN permissions',
              'Add a top-level `permissions:` block with the minimum scopes, e.g. `contents: read`.'),
    'GA003': ('high', 'Attacker-controllable context interpolated into a script',
              'Pass the value through an `env:` variable and reference "$VAR" in the script; never expand ${{ }} inline.'),
    'GA004': ('critical', 'pull_request_target workflow checks out untrusted PR code',
              'Do not check out or execute PR head code with base-repo secrets. Use `pull_request`, or split into an unprivileged build and a privileged `workflow_run` step.'),
    'GA005': ('high', 'Workflow grants write-all permissions', 'List only the scopes the job needs.'),
    'GA006': ('low', 'pull_request_target trigger in use',
              'It runs with secrets and a write token on PRs from forks: confirm no PR-controlled code or data is executed.'),
    'GA007': ('medium', 'Insecure workflow commands or unverified download executed',
              'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and verify downloads before running them.'),
    'K8S001': ('high', 'Privileged container', 'Remove `privileged: true`; grant specific capabilities only if required.'),
    'K8S002': ('high', 'Pod shares a host namespace', 'Remove hostNetwork/hostPID/hostIPC unless this is a vetted system agent.'),
    'K8S003': ('medium', 'Privilege escalation allowed or container runs as UID 0',
               'Set allowPrivilegeEscalation: false, runAsNonRoot: true and a non-zero runAsUser.'),
    'K8S004': ('medium', 'hostPath volume mounts the node filesystem', 'Use a PVC, configMap, secret or emptyDir instead.'),
    'K8S005': ('medium', 'Container image is not pinned to a version', 'Use an immutable tag or @sha256 digest.'),
    'K8S006': ('medium', 'Workload does not enforce runAsNonRoot',
               'Add securityContext with runAsNonRoot: true (plus readOnlyRootFilesystem and dropped capabilities).'),
    'K8S007': ('low', 'Workload sets no resource limits', 'Set CPU and memory requests and limits to contain noisy or compromised pods.'),
    'K8S008': ('medium', 'Secret manifest committed to the repository',
               'Base64 is not encryption. Use SealedSecrets, SOPS or an external secret store.'),
    'K8S009': ('high', 'Overly broad RBAC grant', 'Replace wildcards and cluster-admin with the specific verbs and resources needed.'),
    'K8S010': ('high', 'Dangerous Linux capability added', 'Drop ALL capabilities and add back only what is proven necessary.'),
    'CMP001': ('high', 'Privileged container or dangerous capability', 'Remove privileged mode; add only narrowly needed capabilities.'),
    'CMP002': ('high', 'Docker socket mounted into a container',
               'The socket is root on the host. Use a scoped socket proxy or avoid the mount.'),
    'CMP003': ('medium', 'Container shares the host network or PID namespace', 'Use a user-defined network and published ports.'),
    'CMP004': ('medium', 'Datastore port published on all interfaces',
               'Bind to 127.0.0.1 (e.g. "127.0.0.1:5432:5432") or remove the port mapping and use the internal network.'),
    'CMP005': ('medium', 'Literal credential in a Compose file', 'Reference ${VAR} from an untracked env file or use Compose secrets.'),
    'TF001': ('high', 'Storage bucket or object is publicly accessible', 'Keep ACLs private and all public-access blocks enabled.'),
    'TF002': ('high', 'Network rule open to the whole internet', 'Restrict the source range; put admin ports behind a VPN or bastion.'),
    'TF003': ('high', 'Database or cluster is publicly accessible', 'Set publicly_accessible = false and reach it through private networking.'),
    'TF004': ('medium', 'Encryption at rest disabled', 'Enable encryption, preferably with a customer-managed key.'),
    'TF005': ('high', 'IAM policy allows every action', 'Grant only the specific actions and resources required.'),
    'TF006': ('high', 'Hardcoded credential in Terraform', 'Use a variable marked sensitive, or read it from a secret manager data source.'),
    'TF007': ('medium', 'Weak instance-metadata or TLS setting', 'Require IMDSv2 (http_tokens = "required") and TLS 1.2 or newer.'),
}


def finding(rule, rel, line, detail=''):
    severity, title, fix = RULES[rule]
    return {'id': rule, 'severity': severity, 'title': title, 'file': rel, 'line': line, 'detail': detail[:140], 'fix': fix}


def literal(value):
    value = value.strip().strip('"\'')
    return bool(value) and not re.match(r'\$|\{\{|<|var\.|local\.|data\.|module\.|null$|""$', value)


# ---------------------------------------------------------------- Dockerfile
def docker_instructions(text):
    out, buf, start = [], '', 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not buf and (not raw.strip() or raw.lstrip().startswith('#')):
            continue
        if not buf:
            start = lineno
        buf += raw.rstrip()
        if buf.endswith('\\'):
            buf = buf[:-1] + ' '
            continue
        parts = buf.strip().split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ''))
        buf = ''
    return out


def check_dockerfile(text, rel, root):
    stages, user, last_from, final_image = set(), None, 0, ''
    for line, instr, args in docker_instructions(text):
        if instr == 'FROM':
            tokens = [t for t in args.split() if not t.startswith('--')]
            image = tokens[0] if tokens else ''
            user, last_from, final_image = None, line, image
            if len(tokens) >= 3 and tokens[1].upper() == 'AS':
                stages.add(tokens[2])
            name = image.rsplit('/', 1)[-1]
            if image and image != 'scratch' and image not in stages and '$' not in image and '@sha256:' not in image \
                    and (':' not in name or name.endswith(':latest')):
                yield finding('DF001', rel, line, f'FROM {image}')
        elif instr == 'USER':
            user = args.split()[0] if args.split() else None
        elif instr == 'ADD' and re.search(r'https?://', args):
            yield finding('DF003', rel, line, f'ADD {args}')
        elif instr in ('ENV', 'ARG'):
            for m in re.finditer(rf'(?i)\b({SECRET_NAME})(?:=|\s+)("[^"]*"|\'[^\']*\'|\S+)', args):
                if literal(m.group(2)):
                    yield finding('DF005', rel, line, f'{instr} {m.group(1)}=<redacted>')
                    break
            else:
                m = re.fullmatch(rf'(?i)\s*({SECRET_NAME})\s*', args)
                if instr == 'ARG' and m:
                    yield finding('DF006', rel, line, f'ARG {m.group(1)}')
        elif instr == 'RUN':
            if PIPE_TO_SHELL.search(args):
                yield finding('DF004', rel, line, PIPE_TO_SHELL.search(args).group(0))
            if TLS_OFF.search(args):
                yield finding('DF009', rel, line, TLS_OFF.search(args).group(0).strip())
            if re.search(r'chmod\s+(?:-R\s+)?(?:0?777|a\+rwx)', args):
                yield finding('DF007', rel, line, 'chmod 777')
        elif instr == 'COPY' and re.match(r'(?:--\S+\s+)*\.\s+\S+', args):
            directory = pathlib.Path(root, rel).parent
            if not (directory / '.dockerignore').exists() and not pathlib.Path(root, '.dockerignore').exists():
                yield finding('DF008', rel, line, f'COPY {args}')
    if last_from and (user is None or user.split(':')[0] in ('root', '0')) and 'nonroot' not in final_image:
        yield finding('DF002', rel, last_from, 'no USER instruction in the final stage' if user is None else f'USER {user}')


# ------------------------------------------------------------ GitHub Actions
def script_blocks(lines):
    """Yield (lineno, text) for every line inside a `run:` or `script:` value."""
    block_indent = None
    for lineno, raw in enumerate(lines, 1):
        if block_indent is not None:
            if not raw.strip() or len(raw) - len(raw.lstrip()) > block_indent:
                yield lineno, raw
                continue
            block_indent = None
        m = re.match(r'(\s*(?:-\s+)?)(?:run|script):\s*(.*)$', raw)
        if m:
            if re.match(r'[|>][+-]?\d*\s*(#.*)?$', m.group(2)):
                block_indent = len(m.group(1))
            elif m.group(2):
                yield lineno, m.group(2)


def check_workflow(text, rel, is_workflow=True):
    lines = text.splitlines()
    has_prt = bool(re.search(r'(?m)^\s*(?:-\s*)?pull_request_target\b|\bon:\s*\[?[^\n#]*pull_request_target', text))
    for lineno, raw in enumerate(lines, 1):
        if raw.lstrip().startswith('#'):
            continue
        m = re.match(r'\s*(?:-\s+)?uses:\s*["\']?([^\s"\'#]+)', raw)
        if m:
            target = m.group(1)
            ref = target.rsplit('@', 1)[1] if '@' in target else ''
            pinned = bool(re.fullmatch(r'[0-9a-f]{40}', ref)) or '@sha256:' in target
            if not target.startswith(('./', '../')) and not pinned:
                f = finding('GA001', rel, lineno, target)
                if target.split('/')[0] in ('actions', 'github'):
                    f['severity'] = 'low'  # GitHub-owned: lower risk, still mutable
                yield f
        if re.match(r'\s*permissions:\s*write-all\b', raw):
            yield finding('GA005', rel, lineno, raw.strip())
        if 'ACTIONS_ALLOW_UNSECURE_COMMANDS' in raw:
            yield finding('GA007', rel, lineno, raw.strip())
        if has_prt and re.search(r'ref:.*(?:github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/)', raw):
            yield finding('GA004', rel, lineno, raw.strip())
    for lineno, script in script_blocks(lines):
        m = UNTRUSTED_CONTEXT.search(script)
        if m:
            yield finding('GA003', rel, lineno, m.group(0))
        if PIPE_TO_SHELL.search(script):
            yield finding('GA007', rel, lineno, PIPE_TO_SHELL.search(script).group(0))
    if is_workflow:
        if not re.search(r'(?m)^\s*permissions:', text):
            yield finding('GA002', rel, 1, 'no `permissions:` key in this workflow')
        if has_prt:
            lineno = next((i for i, raw in enumerate(lines, 1) if 'pull_request_target' in raw), 1)
            yield finding('GA006', rel, lineno, 'pull_request_target')


# --------------------------------------------------- Kubernetes and Compose
def capability_adds(lines, key):
    """Yield (lineno, text) for capabilities listed under `add:` (Kubernetes) or `cap_add:` (Compose)."""
    indent = None
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if indent is not None:
            if stripped.startswith('- ') and len(raw) - len(raw.lstrip()) >= indent:
                yield lineno, stripped
                continue
            indent = None
        m = re.match(rf'(\s*)(?:-\s+)?{key}:\s*(.*)$', raw)
        if m:
            if m.group(2).startswith('['):
                yield lineno, m.group(2)
            else:
                indent = len(m.group(1))


def unpinned_image(raw):
    m = re.match(r'\s*(?:-\s+)?image:\s*["\']?([^\s"\'#]+)', raw)
    if not m or '{{' in m.group(1) or '$' in m.group(1) or '@sha256:' in m.group(1):
        return None
    name = m.group(1).rsplit('/', 1)[-1]
    return m.group(1) if ':' not in name or name.endswith(':latest') else None


WORKLOADS = {'Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'Pod', 'ReplicaSet'}


def check_kubernetes(text, rel):
    offset = 0
    for doc in re.split(r'(?m)^---\s*$', text):
        lines = doc.splitlines()
        base, offset = offset, offset + len(lines)
        kind = re.search(r'(?m)^kind:\s*["\']?(\w+)', doc)
        if not kind or not re.search(r'(?m)^apiVersion:', doc):
            continue
        kind = kind.group(1)
        kind_line = base + next(i for i, raw in enumerate(lines, 1) if raw.startswith('kind:'))
        for i, raw in enumerate(lines, 1):
            line, stripped = base + i, raw.strip()
            if stripped.startswith('#'):
                continue
            if re.match(r'(?:-\s+)?privileged:\s*true\b', stripped):
                yield finding('K8S001', rel, line, stripped)
            if re.match(r'host(?:Network|PID|IPC):\s*true\b', stripped):
                yield finding('K8S002', rel, line, stripped)
            if re.match(r'allowPrivilegeEscalation:\s*true\b|runAsUser:\s*0\b|runAsNonRoot:\s*false\b', stripped):
                yield finding('K8S003', rel, line, stripped)
            if re.match(r'(?:-\s+)?hostPath:', stripped):
                yield finding('K8S004', rel, line, stripped)
            if unpinned_image(raw):
                yield finding('K8S005', rel, line, f'image: {unpinned_image(raw)}')
        for lineno, caps in capability_adds(lines, 'add'):
            if DANGEROUS_CAPS.search(caps):
                yield finding('K8S010', rel, base + lineno, f'add {caps}')
        if kind in WORKLOADS:
            if not re.search(r'runAsNonRoot:\s*true', doc):
                yield finding('K8S006', rel, kind_line, f'{kind} has no runAsNonRoot: true')
            if not re.search(r'(?m)^\s*limits:', doc):
                yield finding('K8S007', rel, kind_line, f'{kind} has no resources.limits')
        if kind == 'Secret' and re.search(r'(?m)^(?:data|stringData):\s*$', doc):
            yield finding('K8S008', rel, kind_line, 'kind: Secret with inline data')
        if kind in ('Role', 'ClusterRole') and re.search(r'verbs:\s*\[?\s*["\']?\*|verbs:\s*\n\s*-\s*["\']\*', doc) \
                and re.search(r'resources:\s*\[?\s*["\']?\*|resources:\s*\n\s*-\s*["\']\*', doc):
            yield finding('K8S009', rel, kind_line, f'{kind} grants all verbs on all resources')
        if kind in ('ClusterRoleBinding', 'RoleBinding') and re.search(r'name:\s*cluster-admin\b', doc):
            yield finding('K8S009', rel, kind_line, f'{kind} binds cluster-admin')


def check_compose(text, rel):
    lines = text.splitlines()
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith('#'):
            continue
        if re.match(r'privileged:\s*true\b', stripped):
            yield finding('CMP001', rel, lineno, stripped)
        if '/var/run/docker.sock' in stripped:
            yield finding('CMP002', rel, lineno, stripped)
        if re.match(r'(?:network_mode|pid|ipc):\s*["\']?host\b', stripped):
            yield finding('CMP003', rel, lineno, stripped)
        m = re.match(r'-\s*["\']?(?:(\d{1,3}(?:\.\d{1,3}){3}|\[[^\]]*\]):)?(\d+):(\d+)(?:/\w+)?["\']?\s*$', stripped)
        if m and m.group(3) in DATASTORE_PORTS and m.group(1) in (None, '0.0.0.0', '[::]'):
            yield finding('CMP004', rel, lineno, stripped)
        m = re.match(rf'(?i)(?:-\s*)?({SECRET_NAME})\s*[:=]\s*(.+)$', stripped)
        if m and literal(m.group(2)) and not m.group(1).lower().endswith(('_file', '_path')):
            yield finding('CMP005', rel, lineno, f'{m.group(1)}=<redacted>')
    for lineno, caps in capability_adds(lines, 'cap_add'):
        if DANGEROUS_CAPS.search(caps):
            yield finding('CMP001', rel, lineno, f'cap_add {caps}')


# ----------------------------------------------------------------- Terraform
OPEN_CIDR = re.compile(r'"(?:0\.0\.0\.0/0|::/0)"|source_address_prefix\s*=\s*"(?:\*|Internet|0\.0\.0\.0/0)"')
INGRESS_RESOURCE = re.compile(r'aws_security_group_rule|aws_vpc_security_group_ingress_rule|google_compute_firewall|'
                              r'azurerm_network_security_rule|aws_network_acl_rule')


def check_open_ingress(header, body, start, rel):
    if not OPEN_CIDR.search(body) or re.search(r'type\s*=\s*"egress"|direction\s*=\s*"(?:EGRESS|Outbound)"|egress\s*=\s*true', body):
        return None
    ports = set(re.findall(r'(?:from_port|to_port|port|destination_port_range)\s*=\s*"?(\d+)', body))
    ports |= set(re.findall(r'"(\d+)"', ' '.join(re.findall(r'ports\s*=\s*\[([^\]]*)\]', body))))
    if ports and ports <= {'80', '443'}:
        return None  # a public web listener is expected
    f = finding('TF002', rel, start, f"{header.strip()[:60]} open to 0.0.0.0/0 on port(s) {', '.join(sorted(ports)) or 'unspecified'}")
    if ports and not ports & {'22', '3389', '0'} and not ports & DATASTORE_PORTS:
        f['severity'] = 'medium'
    return f


def check_terraform(text, rel):
    stack = []  # [header, start line, own lines]
    for lineno, raw in enumerate(text.splitlines(), 1):
        code = raw.split('#')[0].split('//')[0] if not re.search(r'["\'].*(?:#|//)', raw) else raw
        stripped = code.strip()
        for entry in stack:
            if not (stack and stack[-1] is not entry and re.match(r'egress\b', stack[-1][0].strip())):
                entry[2].append(code)
        opened = re.match(r'\s*((?:resource|data|module|dynamic)?\s*[\w"\s.-]*?)\s*=?\s*\{\s*$', code)
        if opened and stripped.endswith('{'):
            stack.append([opened.group(1), lineno, []])
        elif stripped.startswith('}') and stack:
            header, start, body = stack.pop()
            body = '\n'.join(body)
            name = header.strip()
            if re.match(r'(?:dynamic\s+")?ingress\b', name) or (name.startswith('resource') and INGRESS_RESOURCE.search(name)):
                hit = check_open_ingress(name, body, start, rel)
                if hit:
                    yield hit
        if re.search(r'\bacl\s*=\s*"public-read(?:-write)?"|block_public_(?:acls|policy)\s*=\s*false|'
                     r'(?:ignore_public_acls|restrict_public_buckets)\s*=\s*false|allow_blob_public_access\s*=\s*true|'
                     r'member\s*=\s*"allUsers"', stripped):
            yield finding('TF001', rel, lineno, stripped)
        if re.search(r'\bpublicly_accessible\s*=\s*true\b|public_network_access_enabled\s*=\s*true\b', stripped):
            yield finding('TF003', rel, lineno, stripped)
        if re.search(r'\b(?:storage_)?encrypted\s*=\s*false\b|\benable_(?:disk_)?encryption\s*=\s*false\b|'
                     r'encryption_at_rest_enabled\s*=\s*false\b', stripped):
            yield finding('TF004', rel, lineno, stripped)
        if re.search(r'\bactions?\s*=\s*\[\s*"\*"\s*\]|"Action"\s*:\s*(?:\[\s*)?"\*"', stripped):
            yield finding('TF005', rel, lineno, stripped)
        m = re.match(r'(?i)(\w*(?:password|secret|secret_key|access_key|token|private_key)\w*)\s*=\s*"([^"]{6,})"', stripped)
        if m and literal(m.group(2)) and '${' not in m.group(2) and not m.group(1).lower().endswith(('_name', '_id', '_arn', '_path', '_file')):
            yield finding('TF006', rel, lineno, f'{m.group(1)} = <redacted>')
        if re.search(r'\bhttp_tokens\s*=\s*"optional"|min(?:imum)?_tls_version\s*=\s*"(?:TLS1_0|TLS1_1|1\.0|1\.1|TLSv1)"|'
                     r'ssl_policy\s*=\s*"ELBSecurityPolicy-(?:2015|2016|TLS-1-0|TLS-1-1)', stripped):
            yield finding('TF007', rel, lineno, stripped)


# ---------------------------------------------------------------------- main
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


def classify(rel, read):
    posix = rel.replace(os.sep, '/')
    name = posix.rsplit('/', 1)[-1]
    if re.fullmatch(r'(?:Dockerfile|Containerfile)(?:\..+)?|.+\.[dD]ockerfile', name):
        return 'dockerfile'
    if name.endswith('.tf'):
        return 'terraform'
    if not name.endswith(('.yml', '.yaml')):
        return None
    if re.search(r'(?:^|/)\.github/workflows/[^/]+$', posix):
        return 'workflow'
    if name in ('action.yml', 'action.yaml'):
        return 'action'
    if re.fullmatch(r'(?:docker-)?compose(?:[.-].+)?\.ya?ml', name):
        return 'compose'
    head = read()[:20000]
    return 'kubernetes' if re.search(r'(?m)^apiVersion:', head) and re.search(r'(?m)^kind:', head) else None


def scan(root):
    findings, counts = [], {}
    for rel in list_files(root):
        path = pathlib.Path(root, rel)

        def read():
            try:
                return path.read_text(encoding='utf-8', errors='replace') if path.stat().st_size < 1024 * 1024 else ''
            except OSError:
                return ''
        kind = classify(rel, read)
        if not kind:
            continue
        counts[kind] = counts.get(kind, 0) + 1
        text = read()
        if kind == 'dockerfile':
            findings.extend(check_dockerfile(text, rel, root))
        elif kind in ('workflow', 'action'):
            findings.extend(check_workflow(text, rel, kind == 'workflow'))
        elif kind == 'kubernetes':
            findings.extend(check_kubernetes(text, rel))
        elif kind == 'compose':
            findings.extend(check_compose(text, rel))
        elif kind == 'terraform':
            findings.extend(check_terraform(text, rel))
    findings.sort(key=lambda f: (SEVERITY[f['severity']], f['id'], f['file'], f['line']))
    return findings, counts


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('path', nargs='?', default='.', help='directory to scan (default: current directory)')
    p.add_argument('--fail-on', choices=['low', 'medium', 'high', 'critical', 'never'], default='medium',
                   help='lowest severity that makes the exit code 1 (default: medium)')
    p.add_argument('--json', action='store_true', help='machine-readable output')
    args = p.parse_args(argv)
    root = pathlib.Path(args.path).resolve()
    if not root.is_dir():
        print(f'Not a directory: {root}', file=sys.stderr)
        return 2
    findings, counts = scan(root)
    if args.json:
        print(json.dumps({'findings': findings, 'files': counts}, indent=2))
    else:
        groups = {}
        for f in findings:
            groups.setdefault((f['severity'], f['id']), []).append(f)
        for (severity, rule), items in groups.items():
            print(f"\n{severity.upper():<9}{rule}  {RULES[rule][1]} ({len(items)})\n         fix: {RULES[rule][2]}")
            for f in items:
                print(f"         {f['file']}:{f['line']}  {f['detail']}")
        scanned = ', '.join(f'{n} {kind}' for kind, n in sorted(counts.items())) or 'no infrastructure files'
        print(f'\n{len(findings)} finding(s). Scanned: {scanned}.')
    if args.fail_on == 'never':
        return 0
    return 1 if any(SEVERITY[f['severity']] <= SEVERITY[args.fail_on] for f in findings) else 0


if __name__ == '__main__':
    sys.exit(main())
