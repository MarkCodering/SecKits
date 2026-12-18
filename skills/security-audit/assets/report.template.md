# Security audit: <project>

- **Date:** <YYYY-MM-DD>   **Commit:** <short sha>   **Scope:** <paths, services, what was excluded>
- **Method:** SecKits scanners (secrets, dependencies, infrastructure, code hotspots) plus manual review of <areas>

## Summary

| Severity | Confirmed | Needs verification |
|---|---|---|
| Critical | 0 | 0 |
| High | 0 | 0 |
| Medium | 0 | 0 |
| Low | 0 | 0 |

**Fix first:**

1. <the single most urgent action, e.g. rotate the leaked production database password>
2. <...>
3. <...>

## Findings

### [S-1] <short title> (Critical | High | Medium | Low) (Confirmed | Needs verification)

- **Where:** `path/to/file.ext:123`
- **Category:** <secret | dependency | infrastructure | code: CWE-xx>
- **Impact:** <what an attacker can do, and what they need to do it>
- **Evidence:** <the data flow, the advisory ID, or the misconfigured line; never a secret value>
- **Fix:** <specific change; version to upgrade to; code pattern to use>

<repeat per finding, most severe first>

## Not assessed

- <scanner sections that could not run, ecosystems without lockfiles, areas outside scope>
- <manual review not performed: e.g. authorization model, business logic, deployed configuration>

## Hardening suggestions

- <improvements that are not vulnerabilities: pre-commit secret scanning, dependency update automation, ...>
