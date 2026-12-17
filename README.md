<div align="center">

# 🛡️ SecKits

**Security skills for coding agents.**

Ask Claude Code to audit your repo, catch leaked secrets, check dependencies for CVEs,<br>
review code, model threats and harden your infrastructure. It already knows how.

![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-D97757)
![Agent Skills](https://img.shields.io/badge/format-Agent%20Skills-4B5563)
![9 skills](https://img.shields.io/badge/skills-9-2563EB)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB)
![No dependencies](https://img.shields.io/badge/dependencies-none-16A34A)

[Quick start](#-quick-start) · [Skills](#-skills) · [Recipes](#-recipes) · [Scanners](#-use-the-scanners-on-their-own) · [How it works](#-how-it-works)

</div>

---

## 🚀 Quick start

Inside Claude Code, run:

```text
/plugin marketplace add MarkCodering/SecKits
/plugin install seckits@seckits
```

Then ask for what you want:

```text
Run a security audit of this repo
```

That's it. Claude picks the right skill, runs the bundled scanners, checks each result against your code and
reports what is real, with fixes. You can also call any skill by name, for example `/seckits:security-audit`.

<details>
<summary><b>Prefer the terminal, a team install, or a cloud session?</b></summary>

**From your shell**

```bash
claude plugin marketplace add MarkCodering/SecKits
```

```bash
claude plugin install seckits@seckits
```

**For everyone on a repository.** Install at project scope and commit `.claude/settings.json`. Each
teammate runs the same two commands once per clone:

```bash
claude plugin install seckits@seckits --scope project
```

**Claude Code on the web.** Add the marketplace at
[claude.ai/customize/plugins](https://claude.ai/customize/plugins), then start a new session.

**Try it without installing**

```bash
git clone https://github.com/MarkCodering/SecKits
```

```bash
claude --plugin-dir ./SecKits
```

**Update later**

```bash
claude plugin update seckits@seckits
```

</details>

<details>
<summary><b>Not using plugins, or using another agent?</b></summary>

Every folder under `skills/` is a standalone [Agent Skill](https://code.claude.com/docs/en/skills). Copy the
ones you want into a skills directory:

```bash
git clone https://github.com/MarkCodering/SecKits
```

```bash
cp -r SecKits/skills/* ~/.claude/skills/
```

Use `~/.claude/skills/` for all your projects, `.claude/skills/` for one repository, or your agent's own
skills directory (for example `.agents/skills/`). Installed this way the skills are invoked without the
prefix: `/security-audit`, `/secrets-scan` and so on. Copy them all if you want `security-audit`, which runs
the other skills' scanners.

</details>

**Requirements:** Python 3.9+ and git. Nothing to `pip install`: every script uses only the standard library.

---

## 🧰 Skills

| Skill | What it does | Try saying |
|---|---|---|
| 🔎 **`security-audit`** | One pass over the whole repo: secrets, dependencies, infrastructure, risky code. Triage, then a prioritized report. | *"Audit this repo before we release"* |
| 🔑 **`secrets-scan`** | Finds API keys, tokens, private keys and passwords in files, staged changes or the full git history. Guides rotation. Installs a pre-commit hook. | *"Did I commit any secrets?"* |
| 📦 **`dependency-audit`** | Checks lockfiles against OSV.dev for known CVEs, suggests the minimum safe upgrade, flags unpinned and missing lockfiles. | *"Are any of our dependencies vulnerable?"* |
| 🧪 **`secure-code-review`** | Traces untrusted input to dangerous sinks: injection, XSS, SSRF, path traversal, deserialization, broken authorization. | *"Review this PR for security issues"* |
| 🗺️ **`threat-model`** | Assets, actors, data-flow diagram, STRIDE threats, risk ranking and mitigations, written up as a document. | *"Threat model the new upload feature"* |
| 🏗️ **`infra-hardening`** | Lints Dockerfiles, GitHub Actions, Kubernetes, Compose and Terraform for misconfigurations, with hardened baselines to copy. | *"Harden our CI workflows and Dockerfile"* |
| 🌐 **`web-app-security`** | Auth, sessions, JWT, OAuth, CSRF, CORS, cookies, rate limiting. Grades a running site's security headers. | *"Check the security headers on localhost:3000"* |
| 🤖 **`ai-app-security`** | Prompt injection, tool permissions, output handling, RAG and MCP trust, mapped to the OWASP Top 10 for LLM Applications. | *"Is our agent safe against prompt injection?"* |
| 🔐 **`cryptographic-security-guardian`** | Fail-closed review gate for encryption, signatures, hashing, TLS and key management, with a post-quantum allow-list. | *"Review how we encrypt user data"* |

You do not have to remember the names. Describe the job and Claude loads the matching skill.

### What a run looks like

```text
> Run a security audit of this repo

# SecKits audit: ~/code/shop-api

## Secrets: 7 potential secret(s) (4 critical, 2 high, 1 medium)
  CRITICAL aws-secret-access-key     src/config.py:2  wJal… (40 chars)
  CRITICAL github-token              src/config.py:3  ghp_… (40 chars)
  HIGH     database-url-password     src/config.py:4  S3cu… (15 chars)
  …

## Dependencies: 7 advisories in 2 of 3 package(s) (1 critical, 3 high, 3 moderate)
  CRITICAL npm minimist 1.2.0: 2 advisories (1 critical, 1 moderate)
  HIGH     npm lodash 4.17.15: 5 advisories (3 high, 2 moderate)

## Infrastructure and CI: 22 finding(s) (1 critical, 7 high, 9 medium, 5 low) in 1 compose, 1 dockerfile, 1 workflow
  CRITICAL GA004   .github/workflows/ci.yml:11  pull_request_target workflow checks out untrusted PR code
  HIGH     CMP002  docker-compose.yml:20  Docker socket mounted into a container
  HIGH     DF004   Dockerfile:4  Remote script piped straight into a shell
  …

## Code hotspots: 30 lead(s) in 5 source file(s) to triage (leads, not confirmed issues)
  command-injection (CWE-78): 4, e.g. src/app.py:5
  sql-injection (CWE-89): 4, e.g. src/app.py:11
  …
```

Claude then opens each location, drops what is not exploitable, traces what is, and writes up the findings
with severity, impact and a concrete fix. Secret values are always redacted.

---

## 📖 Recipes

| When | Ask Claude |
|---|---|
| Before every commit | *"Scan my staged changes for secrets"* or install the hook once: *"Set up the secrets pre-commit hook"* |
| Reviewing a pull request | *"Do a secure code review of this branch against main"* |
| After `npm install some-package` | *"Audit our dependencies"* |
| Before a release | *"Run a full security audit and write the report to docs/security/audit.md"* |
| Before open-sourcing a repo | *"Scan the entire git history for secrets"* |
| Designing a feature | *"Threat model the payment webhook flow"* |
| Setting up CI/CD or a deploy | *"Harden the GitHub Actions workflows and Kubernetes manifests"* |
| Shipping a web app | *"Check our auth and session handling, then grade the headers on staging"* |
| Building an agent or MCP server | *"Review our tool permissions and prompt-injection exposure"* |
| Touching encryption or passwords | *"Review this change with the cryptographic security guardian"* |

---

## 🔧 Use the scanners on their own

The scripts work without any agent: locally, in a pre-commit hook or in CI. From a clone of this repo:

| Scanner | Command |
|---|---|
| Everything at once | `python3 skills/security-audit/scripts/run_audit.py <path>` |
| Secrets | `python3 skills/secrets-scan/scripts/scan_secrets.py <path> [--staged \| --history]` |
| Dependencies | `python3 skills/dependency-audit/scripts/audit_deps.py <path> [--offline]` |
| Infrastructure and CI | `python3 skills/infra-hardening/scripts/lint_infra.py <path> [--fail-on high]` |
| Code hotspots | `python3 skills/secure-code-review/scripts/find_hotspots.py <path>` |
| HTTP security headers | `python3 skills/web-app-security/scripts/check_headers.py <url>` |

Every scanner supports `--json` and `--help`, and uses the same exit codes:

| Exit code | Meaning |
|---|---|
| `0` | Ran successfully, nothing found at the failure threshold |
| `1` | Findings |
| `2` | Could not complete. Treat as **unknown**, never as clean |

**Block secrets at commit time** (run inside the repository you want to protect):

```bash
python3 /path/to/SecKits/skills/secrets-scan/scripts/scan_secrets.py . --install-hook
```

**What each scanner covers**

- **Secrets:** 28 rules for AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, Hugging Face,
  npm, PyPI, SendGrid, Twilio, Azure, DigitalOcean, private keys, JWTs, credentials in URLs and generic
  assignments. Inline `seckits:allow` and a hash-only baseline file handle false positives.
- **Dependencies:** `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`, `poetry.lock`,
  `uv.lock`, `Pipfile.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `packages.lock.json`.
- **Infrastructure:** 38 rules across Dockerfile, GitHub Actions, Kubernetes, Docker Compose and Terraform.
- **Code hotspots:** 25 categories across Python, JavaScript/TypeScript, Go, Java/Kotlin, PHP, Ruby, C/C++,
  C# and shell.
- **Headers:** HTTPS and HSTS, Content-Security-Policy, framing, MIME sniffing, referrer and permissions
  policies, cookie flags, CORS origin reflection, version disclosure.

---

## 🧠 How it works

```mermaid
flowchart LR
  ask([Your request]) --> skill[Skill instructions<br/>SKILL.md]
  skill --> scan[Bundled scanner<br/>deterministic, stdlib-only]
  scan --> triage[Claude reads the code<br/>and verifies each result]
  triage --> out([Findings, fixes<br/>and a report])
  skill -. loads when needed .-> refs[(References<br/>checklists, baselines)]
  refs -.-> triage
```

- **Scanners find, Claude judges.** Pattern matching is fast and repeatable but cannot tell a test fixture
  from a production key, or a constant from user input. The skills tell Claude how to verify each result,
  and to look for what scanners cannot see, such as missing authorization checks.
- **Unknown is never reported as clean.** A scanner that cannot run, a failed network call or an unsupported
  ecosystem is surfaced as *not assessed*.
- **Secrets stay secret.** Matches are redacted to four characters in every output, so nothing sensitive
  lands in your transcript, logs or CI output.
- **Little leaves your machine.** The dependency audit sends public package names and versions to
  [OSV.dev](https://osv.dev); packages your lockfile resolves from a private registry are withheld,
  `--exclude` withholds any others, and `--offline` sends nothing. The header check makes one request to the URL you give it. Nothing else touches the network.
- **No install step, no surprises.** Standard-library Python only, no hooks or background processes added
  to your session, and the plugin costs about 1,500 tokens of context until a skill is used.

### Limitations

SecKits helps you find and fix common problems early. It is not a penetration test, a compliance
certification or a guarantee. Heuristic scanners miss things and flag things that are fine; known-CVE
databases only cover disclosed issues; and no tool can confirm that your authorization logic matches your
intent. For systems that handle money, health data or credentials at scale, use it alongside a professional
security review.

---

## 🗂️ Repository layout

```text
SecKits/
├── .claude-plugin/          plugin.json and marketplace.json (what makes /plugin install work)
├── skills/
│   ├── security-audit/      SKILL.md · scripts/run_audit.py · assets/report.template.md
│   ├── secrets-scan/        SKILL.md · scripts/scan_secrets.py · references/remediation.md
│   ├── dependency-audit/    SKILL.md · scripts/audit_deps.py · references/supply-chain.md
│   ├── secure-code-review/  SKILL.md · scripts/find_hotspots.py · references/vulnerability-classes.md
│   ├── threat-model/        SKILL.md · references/stride.md · assets/threat-model.template.md
│   ├── infra-hardening/     SKILL.md · scripts/lint_infra.py · references/hardening.md
│   ├── web-app-security/    SKILL.md · scripts/check_headers.py · references/checklist.md, headers.md
│   ├── ai-app-security/     SKILL.md · references/llm-threats.md
│   └── cryptographic-security-guardian/   SKILL.md · scripts/check_adoption.py · references/ · assets/
└── tests/                   unit tests for every scanner
```

The cryptography skill has stricter operating rules than the rest (protected CI gate, independent approval,
24-hour evidence freshness). Its
[README](skills/cryptographic-security-guardian/README.md) explains how to enforce it.

## 🤝 Contributing

```bash
python3 -m unittest discover -s tests -b
```

```bash
claude plugin validate .
```

Both should pass before you open a pull request. To add a skill, create `skills/<name>/SKILL.md` with a
`name` and a `description` that says when to use it, keep the body short, and move detail into
`references/`. Scripts stay standard-library only, redact anything sensitive and exit `2` when they cannot
complete. Bump `version` in `.claude-plugin/plugin.json` when you release, since installed copies stay on
their version until it changes.
