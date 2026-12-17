---
name: secure-code-review
description: Security-focused code review that traces untrusted input to dangerous operations - injection (SQL, command, template), XSS, SSRF, path traversal, unsafe deserialization, broken authentication and authorization (IDOR), mass assignment, weak randomness and missing validation - across Python, JavaScript/TypeScript, Go, Java/Kotlin, PHP, Ruby, C/C++, C# and shell. Use when asked to review code or a diff for security, find vulnerabilities, check whether a change is safe, or after writing code that handles user input, files, auth, payments or external requests.
argument-hint: "[path or diff range]"
compatibility: Python 3.9+ and git.
metadata:
  version: "2.0.0"
---

# Secure code review

`${CLAUDE_SKILL_DIR}` is this skill's directory if your host does not substitute it.

Report vulnerabilities you can explain end to end: where attacker-controlled data enters, how it reaches
the dangerous operation, and what the attacker gains. A pattern match alone is not a finding.

## 1. Scope and entry points

- Reviewing a change: read the diff (`git diff <base>...HEAD`) and the callers of what changed.
- Reviewing a codebase: list the entry points first - HTTP routes, RPC handlers, queue consumers, CLI
  arguments, file parsers, webhooks, scheduled jobs reading external data. Everything arriving there is
  untrusted, including headers, cookies, uploaded file names, and data read back from the database that a
  user originally supplied.
- Identify the trust boundaries: unauthenticated vs authenticated, user vs admin, tenant vs tenant,
  service vs service.

## 2. Map the sinks

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/find_hotspots.py" <path>
```

`--only <category>` narrows it, `--include-tests` adds test code, `--list-categories` shows what it looks
for, `--json` is machine-readable. The output is a list of **leads**: places where something dangerous is
done. Zero leads does not mean safe code.

## 3. Trace each lead

For every lead, read the surrounding function and its callers and answer:

1. Can a value from an entry point reach this line? Follow it backwards through variables and calls.
2. Is it validated, parameterized, encoded or allow-listed on the way, by something that actually constrains
   it (an allow-list or type conversion, not a deny-list or a length check)?
3. Is the endpoint reachable by the attacker you care about (unauthenticated, any user, another tenant)?

Discard leads that fail (1). Report the rest with the trace. When you cannot tell, report it as
"needs verification" and say what you could not resolve.

## 4. Review what pattern matching cannot find

These need reading, not grepping, and they are where most severe bugs are. Use
[references/vulnerability-classes.md](references/vulnerability-classes.md) as the checklist.

- **Authorization on every object access.** For each handler that takes an ID, does the query also constrain
  by the caller's user or tenant? Compare sibling endpoints: the one that forgot the check is the bug.
- **Authentication.** Password storage, session creation and invalidation, token verification, reset and
  invite flows, rate limiting on anything guessable.
- **Trusting the client.** Prices, quantities, roles, user IDs, feature flags or "isAdmin" taken from the
  request body, a JWT that is decoded but not verified, hidden form fields.
- **State and concurrency.** Check-then-act on balances, coupons, inventory or single-use tokens without a
  transaction or atomic update.
- **Failure paths.** Exceptions that skip a check, default-allow on error, verbose errors returned to clients.
- **Data exposure.** Whole objects serialized to the client, secrets or personal data in logs, IDs that
  enumerate.

## 5. Report

For each finding:

```
[High] SQL injection in order search  (CWE-89, confirmed)
Where:  api/orders.py:88, reached from GET /orders?sort=
Flow:   request.args["sort"] -> build_query(sort) -> cursor.execute(f"... ORDER BY {sort}")
Impact: any authenticated user can read or modify every table the app role can access
Fix:    allow-list sortable columns; map the parameter to a fixed identifier
```

- Severity = impact x how easily the attacker reaches it. Unauthenticated remote code execution or
  cross-tenant data access is critical; a self-XSS is low.
- State confidence: **confirmed** (full trace), **likely** (one hop unverified), **needs verification**.
- Order by severity. Do not pad the report with style issues or theoretical concerns you could not connect
  to an attacker.
- End with what you reviewed and what you did not.

## 6. Fix

Fix at the sink with the structural defense (parameterized query, argument array, safe loader, output
encoding, object-level permission check), not by filtering input for bad characters. Add a regression test
that sends the attack input. Then search for the same pattern elsewhere: the same mistake is rarely made once.
