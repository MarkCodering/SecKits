---
name: dependency-audit
description: Audit third-party dependencies for known vulnerabilities and supply-chain risks using lockfiles and the OSV.dev database - npm, Yarn, pnpm, pip, Poetry, uv, Pipenv, Go, Cargo, Bundler, Composer and NuGet. Use when asked to check dependencies or CVEs, before a release, after adding or upgrading a package, when reviewing a lockfile change, or when deciding whether a package is safe to adopt.
argument-hint: "[path]"
compatibility: Python 3.9+. Network access to api.osv.dev unless --offline.
metadata:
  version: "2.0.0"
---

# Dependency audit

`${CLAUDE_SKILL_DIR}` is this skill's directory if your host does not substitute it.

## Run

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/audit_deps.py" <path>
```

| Flag | Effect |
|---|---|
| `--all` | List every advisory instead of the top three per package |
| `--json` | Full detail: IDs, CVE aliases, fixed versions, source lockfile, OSV links |
| `--exclude '@acme/*'` | Never send matching package names to OSV (repeatable) |
| `--offline` | Inventory and hygiene checks only; nothing is sent |
| `--strict` | Exit 1 on hygiene issues too |

Exit 0 = no known vulnerabilities, 1 = vulnerabilities, 2 = the check could not complete. **Exit 2 means
unknown, not clean**: report it that way and do not retry in a way that hides the failure.

What leaves the machine: public package names and exact versions, to `api.osv.dev`. Packages whose lockfile entry
points at a non-public registry are withheld automatically, but not every lockfile format records the
registry (Yarn Berry, Go, Bundler, Composer and plain requirements files do not). Before the first run in a
repository, look for private registries (`.npmrc`, `.yarnrc.yml`, `pip.conf`, `[[tool.poetry.source]]`,
`GOPRIVATE`) and pass `--exclude` for internal package names.

## Read the output

- **Vulnerable packages**, worst first, each with a suggested minimum upgrade and its advisories.
- **HYGIENE**: `missing-lockfile`, `unpinned-requirement`, `insecure-source`, `unparsed-lockfile`. Unpinned
  requirements are *not audited*, because there is no exact version to check.
- **NOT COVERED**: manifests for ecosystems this script does not resolve (Maven, Gradle, SwiftPM, ...). Use
  the ecosystem's own tool and say in your report that they were not checked here.

## Triage

An advisory is a reason to look, not automatically a vulnerability in this project. For each package:

1. **Runtime or dev-only?** A flaw in a test runner or bundler plugin rarely reaches production. Lower the
   priority, but do not ignore build-time code execution: CI holds secrets.
2. **Direct or transitive?** Find who pulls it in (`npm ls <pkg>`, `pip show`, `cargo tree -i`, `go mod why`).
   Transitive fixes usually mean upgrading the direct parent.
3. **Is the vulnerable code reachable?** Read the advisory summary, then search the codebase for the affected
   function or feature. Say explicitly when you could not determine reachability.
4. **Is there a fix?** If yes, upgrading is almost always cheaper than arguing about reachability.

Rank: reachable and exploitable remotely > runtime with a fix available > dev-only > no fix available
(mitigate or replace).

## Fix

- Prefer the smallest upgrade that clears the advisories; the tool prints it. A major-version jump needs the
  changelog read and the tests run, so flag it instead of applying it silently.
- Change the manifest, regenerate the lockfile with the package manager (never hand-edit a lockfile), run the
  test suite, then re-run this audit to confirm.
- For a transitive dependency with no parent release yet, use the ecosystem's override mechanism (`overrides`
  in npm, `resolutions` in Yarn, `pnpm.overrides`, constraints files for pip) and leave a comment saying why
  and when to remove it.
- No fix exists: look for a maintained alternative, disable the affected feature, or add a compensating
  control, and record the accepted risk.

## Adopting a new package

Before adding a dependency, check what the audit cannot. See
[references/supply-chain.md](references/supply-chain.md) for the checklist: name confusion and typosquats,
maintenance and ownership, install scripts, and how to pin and verify what you install.

## Limits

Known-vulnerability databases only describe disclosed issues in published versions. This does not detect
malicious packages that have no advisory yet, vulnerabilities in vendored or copy-pasted code, system
packages in container base images, or the language runtime itself.
