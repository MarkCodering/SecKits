---
name: secrets-scan
description: Find hardcoded credentials - API keys, cloud keys, tokens, private keys, passwords in connection strings - in the working tree, staged changes or the full git history, then guide rotation and cleanup. Use before committing or pushing, before making a repository public, when a secret may have leaked, or when asked to scan for secrets or set up a pre-commit secret check.
argument-hint: "[path] [--staged | --history]"
compatibility: Python 3.9+ and git.
metadata:
  version: "2.0.0"
---

# Secrets scan

`${CLAUDE_SKILL_DIR}` is this skill's directory if your host does not substitute it.

## Scan

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan_secrets.py" <path>              # tracked + untracked files (respects .gitignore)
python3 "${CLAUDE_SKILL_DIR}/scripts/scan_secrets.py" <path> --staged     # exactly what the next commit contains
python3 "${CLAUDE_SKILL_DIR}/scripts/scan_secrets.py" <path> --history    # every line ever added, on every ref
```

Exit 0 = nothing matched, 1 = findings, 2 = error. `--json` gives machine-readable output. Matches are
redacted to the first four characters. Keep it that way: never echo, quote or paste a secret value into
the conversation, a commit message, an issue or a log, and do not `cat` a file just to display one.

Pick the mode by the question:

- "Is it safe to commit?" → `--staged`.
- "Is this repo clean?" → working tree, then `--history`. A deleted secret is still in git.
- "Can we open-source this?" → `--history` is mandatory, plus a look at `.env*`, CI configs and docs.

## Triage each finding

Open the file at the reported line and decide:

- **Real secret:** a live credential, or one you cannot prove is dead. Go to *Respond*.
- **Test fixture or documented example:** confirm it is not valid anywhere, then mark the line with a trailing
  `seckits:allow` comment, or record it with `--write-baseline` (writes `.seckits-secrets-baseline.json`,
  safe to commit: it stores hashes only).
- **False positive:** same suppression. If a pattern misfires repeatedly, say so in your report.

`generic-secret`, `jwt` and `bearer-token` are heuristic rules and the noisiest. Provider-specific rules
(`github-token`, `aws-*`, `stripe-*`, `private-key`, ...) are precise: treat them as real until disproven.

## Respond to a real secret

Order matters. Read [references/remediation.md](references/remediation.md) for per-provider details.

1. **Revoke and rotate first.** Assume it is compromised from the moment it was pushed, or shared in any way.
   Removing it from the code does not un-leak it. You cannot do this for the user: tell them exactly which
   credential, where it is issued, and that this step is urgent.
2. **Check for abuse.** Point them at the provider's access logs for the exposure window.
3. **Remove it from the code.** Load it from the environment or a secret manager; add a `.env.example` with
   placeholder values; make sure the real file is in `.gitignore`.
4. **Decide about history.** After rotation, rewriting history is optional cleanup, not a fix. It is
   disruptive (every clone must re-sync, open PRs break). Recommend it only when the user wants it, and never
   run a history rewrite or force-push yourself without an explicit request.
5. **Prevent the next one.** Offer the pre-commit hook below.

## Prevent

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan_secrets.py" <path> --install-hook
```

Copies the scanner into `.git/hooks/` and adds a `pre-commit` hook that blocks commits containing secrets.
It refuses to overwrite an existing hook and prints the one line to add instead. Hooks are per-clone, so
for a team also add the scan to CI: `python3 scan_secrets.py .` exits 1 on findings and fails the job.

## Limits

Pattern matching finds known formats and obvious assignments. It will miss secrets that are encoded,
split across lines, stored in binary files, or that simply look like ordinary strings. A clean scan is
evidence, not proof: say "no known secret patterns found", not "no secrets".
