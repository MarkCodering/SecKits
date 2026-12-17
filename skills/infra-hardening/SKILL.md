---
name: infra-hardening
description: Review and harden infrastructure-as-code and CI/CD - Dockerfiles, Docker Compose, GitHub Actions workflows, Kubernetes manifests and Helm templates, Terraform - for misconfigurations such as containers running as root, unpinned images and actions, script injection and pull_request_target abuse in workflows, over-broad token and IAM permissions, public buckets and databases, open security groups and secrets in config. Use when writing or reviewing any of those files, setting up a pipeline or deployment, or when asked to harden, lock down or security-check infrastructure.
argument-hint: "[path]"
compatibility: Python 3.9+ and git.
metadata:
  version: "2.0.0"
---

# Infrastructure hardening

`${CLAUDE_SKILL_DIR}` is this skill's directory if your host does not substitute it.

## Run

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/lint_infra.py" <path>
```

`--json` for machine-readable output; `--fail-on low|medium|high|critical|never` sets the exit threshold
(default `medium`). Each finding has a rule ID, location and a fix. Rule prefixes: `DF` Dockerfile,
`GA` GitHub Actions, `K8S` Kubernetes, `CMP` Compose, `TF` Terraform.

This is a zero-dependency heuristic linter that catches the frequent, high-impact mistakes. If the machine
has dedicated tools, run them too and merge the results: `hadolint` (Dockerfile), `zizmor` or `actionlint`
(workflows), `trivy config` or `checkov` (Kubernetes, Terraform, Compose), `kube-score` or `kubeconform`.
Do not install tools without asking.

## Triage

Read each flagged file. Severity depends on context you must establish:

- **Is it deployed, and where?** A `privileged: true` in a local-dev Compose file is not the same as in a
  production manifest. Say which it is.
- **Who can trigger it?** Workflow findings are critical when the trigger accepts input from outside the
  team: `pull_request_target`, `issue_comment`, `issues`, `workflow_run` after a fork PR, or public
  `pull_request` runs on self-hosted runners.
- **What does it expose?** An open security group on 22 to the internet is high; the same rule on a load
  balancer's 443 is expected and is not reported.

Highest-value findings, in order: CI workflows that leak secrets or grant write access to untrusted code
(`GA003`, `GA004`, `GA005`); publicly reachable data stores (`TF001`, `TF003`, `CMP004`); credentials in
config (`DF005`, `TF006`, `CMP005`, `K8S008`); host-level access from a container (`K8S001`, `K8S002`,
`K8S010`, `CMP001`, `CMP002`); wildcard IAM or RBAC (`TF005`, `K8S009`).

## Fix

Apply the fix shown with each finding; [references/hardening.md](references/hardening.md) has a hardened
baseline for each file type to copy from. Rules of thumb:

- **Pin by digest or SHA, and keep the human-readable version in a comment** so update bots can still bump it.
  To pin a GitHub Action, resolve the tag to its commit SHA from the action's repository (for example
  `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag>`); never invent a SHA.
- **Workflows:** start from `permissions: contents: read` at the top and add scopes per job. Move every
  `${{ github.event.* }}` used in a `run:` block into `env:` and reference it as a quoted shell variable.
- **Containers:** multi-stage build, minimal runtime image, non-root `USER`, no secrets in layers.
- **Kubernetes:** `runAsNonRoot`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, drop all
  capabilities, set resource limits, no host namespaces.
- **Cloud:** private by default, encryption on, least-privilege IAM, secrets from a secret manager.

After changing a pipeline or deployment file, validate it the way the project does (build the image, run
`terraform validate`/`plan`, `kubectl apply --dry-run=server`, let CI run on a branch). A hardening change
that breaks the deploy will be reverted. Do not apply infrastructure changes to live environments yourself.

## Limits

Line-based heuristics do not resolve variables, Helm values, Terraform modules or Kustomize overlays, and
do not know your cloud account's actual state. A clean run means none of the known patterns appear in these
files, not that the deployed environment is hardened.
