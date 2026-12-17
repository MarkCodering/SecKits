# Secret leak remediation

## First hour

1. **Identify the credential precisely.** Which account, key ID or token name, and what it can access. The
   redacted prefix and the file context are usually enough; do not print the full value to find out.
2. **Revoke or rotate at the issuer.** Create the replacement, deploy it, then delete the leaked one. If
   availability matters less than exposure (production admin keys, payment keys), revoke first.
3. **Establish the exposure window.** When was it first committed (`--history` shows the commit), when was it
   pushed, was the repository public or shared with third parties, was it in CI logs or build artifacts.
4. **Review access logs** for that window at the provider. Look for unfamiliar IPs, regions, user agents and
   new resources (compute instances, access keys, OAuth apps, webhooks, forwarding rules).
5. **Rotate anything reachable with it.** A leaked CI token or cloud key often grants access to further
   secrets. Rotate those too.

## Where rotation happens

| Finding | Rotate at | Also check |
|---|---|---|
| `aws-access-key-id`, `aws-secret-access-key` | IAM: deactivate then delete the access key | CloudTrail for the key ID; new IAM users, roles and keys; running instances in unused regions |
| `github-token`, `github-fine-grained-token` | GitHub settings: tokens, OAuth apps or the GitHub App that issued it | Organization audit log; deploy keys, webhooks and Actions secrets changed in the window |
| `gitlab-token` | The user, group or project access token page | Audit events; CI/CD variables |
| `slack-token`, `slack-webhook`, `discord-webhook` | The app's token page, or delete and recreate the webhook | Messages posted by the app; a webhook cannot be scoped, only replaced |
| `stripe-secret-key`, `stripe-webhook-secret` | Stripe dashboard: roll the key (set a short expiry on the old one) | Recent API requests, payouts and connected accounts |
| `google-api-key`, `gcp-service-account` | Cloud console: delete the key, create a new one, add API and referrer restrictions | Billing spikes; IAM policy changes |
| `openai-api-key`, `anthropic-api-key`, `huggingface-token` | The provider console's API keys page | Usage dashboard for unexpected spend |
| `npm-token`, `pypi-token` | Registry account token settings | Recently published versions of every package the token could publish |
| `private-key` (SSH) | Remove the public key from every `authorized_keys`, host and Git service | Login history on those hosts |
| `private-key` (TLS) | Revoke the certificate with the CA and reissue with a new key | Certificate transparency logs for unexpected issuance |
| `database-url-password`, `basic-auth-url` | `ALTER USER ... PASSWORD` or the managed-database console | Connection logs; whether the database was reachable from the internet |
| `jwt` | If it is a signing secret: rotate the secret (invalidates all sessions). If a single token: revoke the session or wait for expiry if short | Whether tokens have an expiry at all |
| `generic-secret` | Wherever that value is checked | Reuse of the same password elsewhere |

## Remove from code

- Read secrets from environment variables or a secret manager at runtime. Fail fast with a clear error when
  one is missing; never fall back to a hardcoded default.
- Commit a `.env.example` with placeholder values. Keep `.env`, `*.pem`, `*.key`, service-account JSON and
  editor or tool credential files in `.gitignore`.
- In CI, use the platform's secret store, scoped to the environment and job that need it, never plain
  variables in the workflow file.
- In containers, use build secrets (`RUN --mount=type=secret`) and runtime injection, never `ENV` or `ARG`.

## Rewriting history (optional, after rotation)

Rotation is the fix. Rewriting history only reduces the chance of someone noticing an already-dead
credential, and it costs every collaborator a re-clone. If the user still wants it:

1. Make sure the credential is already revoked and everyone has pushed their work.
2. Use `git filter-repo` (preferred over `filter-branch`) on a fresh clone to replace the value or remove
   the file across all refs.
3. Force-push all branches and tags, then have every collaborator re-clone. Old commits may persist in forks,
   pull-request refs and the host's caches: ask the hosting provider's support to purge them.

Never do this without the user's explicit instruction, and never on a branch other people are working on
without their agreement.

## Prevent recurrence

- Pre-commit hook: `scan_secrets.py --install-hook` in each clone.
- CI gate: run `scan_secrets.py .` on every push and pull request.
- Turn on the hosting provider's own secret scanning and push protection where available.
- Prefer short-lived credentials (OIDC federation from CI to cloud, workload identity) so there is nothing
  long-lived to leak.
