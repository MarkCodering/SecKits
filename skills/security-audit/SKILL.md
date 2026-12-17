---
name: security-audit
description: Full security audit of a repository in one pass - hardcoded secrets, vulnerable dependencies, Dockerfile / GitHub Actions / Kubernetes / Compose / Terraform misconfigurations and risky code patterns - followed by triage and a prioritized fix list. Use when asked to audit, security-check, harden or assess a project, before a release or before open-sourcing, or when taking over an unfamiliar codebase.
argument-hint: "[path]"
compatibility: Python 3.9+ and git. Network access to api.osv.dev for the dependency check (optional, see --offline).
metadata:
  version: "2.0.0"
---

# Security audit

Scanners find candidates; you decide what is real. Run the tools, verify each result against the code, and
report only what you can stand behind. `${CLAUDE_SKILL_DIR}` is this skill's directory (the folder holding this
file) if your host does not substitute it.

## 1. Scope

Target: the path the user named (arguments: `$ARGUMENTS`), otherwise the repository root. Note what the project is (web app, API, CLI,
library, infrastructure) and what it exposes: that decides which findings matter.

The dependency check sends public package names and versions to OSV.dev. Packages whose lockfile entry
points at a private registry are withheld automatically, but not every lockfile records the registry. If the
project uses internal packages (check `.npmrc`, `.yarnrc.yml`, `pip.conf`, `GOPRIVATE`), pass
`--exclude '<glob>'` for their names. If the user has asked for no outbound
requests, pass `--offline` and report dependencies as not assessed.

## 2. Run the scanners

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/run_audit.py" <path>
```

Add `--json` for every finding with file and line, `--limit N` to show more rows per section. Exit code 1
means findings, 2 means a scanner could not run. Any section marked NOT ASSESSED stays not assessed in your
report: never describe it as clean.

## 3. Triage, in this order

1. **Secrets.** Open each location. A real credential is compromised the moment it was committed: tell the
   user to revoke and rotate it now, before any cleanup. Then run the history scan, because deleting a line
   does not remove it from git: `python3 "${CLAUDE_SKILL_DIR}/../secrets-scan/scripts/scan_secrets.py" <path> --history`.
2. **Dependencies.** For each vulnerable package: is it a runtime or dev-only dependency, is the vulnerable
   functionality used, is there a fixed release? Critical and high advisories in runtime dependencies with a
   fix available go to the top.
3. **Infrastructure and CI.** Confirm each misconfiguration is in something that is deployed or that runs on
   untrusted input (public PRs, public endpoints). CI findings that expose secrets to fork PRs are critical.
4. **Code hotspots.** These are leads. For each category, read the code and trace whether attacker-controlled
   input reaches the sink without validation. Drop the ones that are constants or internal-only. Promote the
   ones you can trace to findings with the data flow written out.

Then cover what scanners cannot see. Spend real effort here; most serious bugs live in this list:
missing or inconsistent authorization (can user A read user B's object by changing an ID?), authentication
and session handling, trust in client-supplied values (price, role, tenant), unsafe defaults, and secrets or
personal data in logs.

## 4. Go deeper where the project calls for it

| The project has | Use |
|---|---|
| Hotspot leads worth tracing, or a diff to review | `secure-code-review` |
| A web app or HTTP API | `web-app-security` |
| LLM calls, agents, tools, RAG or MCP servers | `ai-app-security` |
| Containers, CI pipelines, Kubernetes, Terraform | `infra-hardening` |
| Encryption, signatures, password hashing, TLS, key management | `cryptographic-security-guardian` |
| A new feature or architecture to reason about | `threat-model` |

## 5. Report

Fill in [assets/report.template.md](assets/report.template.md). Rules:

- Lead with the count by severity and the three things to fix first.
- Every finding has: severity, location (`file:line`), what an attacker can do, evidence, and a concrete fix.
- Severity reflects exploitability in this project, not the scanner's label. Say when you downgraded and why.
- Separate **confirmed** findings from **needs verification**. List what was not assessed.
- Never print a secret value, even partially beyond what the scanner already redacted.
- Do not call the project "secure". State what was checked and what was found.

## 6. Fix

Offer to fix what is safe to fix in code: dependency bumps, pinning, config hardening, parameterized queries.
Make each fix a small, reviewable change and run the project's tests. Do not rotate credentials, rewrite git
history or change production infrastructure yourself: explain the steps and let the user do them.
