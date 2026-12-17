# Hardened baselines

Copy, then adapt. Placeholders in angle brackets must be replaced with real, verified values.

## Dockerfile

```dockerfile
# syntax=docker/dockerfile:1
FROM node:22-slim@sha256:<digest> AS build
WORKDIR /app
COPY package.json package-lock.json ./
# Build-time secret: never ARG or ENV
RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci
COPY src/ src/
RUN npm run build && npm prune --omit=dev

FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:<digest>
WORKDIR /app
COPY --from=build --chown=nonroot:nonroot /app/dist dist/
COPY --from=build --chown=nonroot:nonroot /app/node_modules node_modules/
USER nonroot
CMD ["dist/server.js"]
```

- Pin base images by digest; let an update bot bump them.
- Multi-stage: compilers, package managers and credentials stay in the build stage.
- Run as a non-root user; make the app directory read-only to it where possible.
- `COPY` specific paths and keep a `.dockerignore` (`.git`, `.env*`, `node_modules`, keys, local data).
- No `curl | sh`. Download, verify a pinned checksum, then run.
- Runtime secrets come from the orchestrator, never from the image.
- Scan the built image for OS-package vulnerabilities (the dependency audit does not cover those).

## GitHub Actions

```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read            # default for every job; widen per job only

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@<40-char-sha>   # v4.x.y
        with:
          persist-credentials: false
      - name: Use untrusted values safely
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "Title is: $PR_TITLE"
```

- **Least-privilege token.** Top-level `permissions:` read-only; grant `pull-requests: write`,
  `id-token: write`, `packages: write` only in the job that needs it.
- **Pin third-party actions to a full commit SHA.** Tags and branches can be moved. Review what an action
  does before adopting it.
- **Never interpolate untrusted context into scripts.** Titles, bodies, branch names, commit messages and
  author names are attacker-controlled. Pass them through `env:`.
- **`pull_request_target` and `workflow_run` run with secrets.** Do not check out or execute the PR's code in
  them. For "comment on fork PRs" use two workflows: an unprivileged `pull_request` job that uploads an
  artifact, and a privileged `workflow_run` job that only reads it as data.
- **Secrets:** environment-scoped with required reviewers for production; prefer OIDC federation to the
  cloud over long-lived keys; never echo them; avoid passing them to steps that run third-party code.
- **Self-hosted runners** must not run workflows from public forks; use ephemeral runners.
- **Releases:** build once, attest provenance, deploy the same artifact; protect the release branch and tags.

## Kubernetes workload

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: web
          image: registry.example.com/web@sha256:<digest>
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests: { cpu: 100m, memory: 128Mi }
            limits: { memory: 256Mi }
          volumeMounts:
            - { name: tmp, mountPath: /tmp }
      volumes:
        - { name: tmp, emptyDir: {} }
```

- Enforce the Pod Security Standards `restricted` profile on namespaces.
- Default-deny NetworkPolicies, then allow the flows you need.
- One service account per workload; RBAC with specific verbs and resources; no `cluster-admin` bindings
  for applications.
- Secrets from an external store or sealed/encrypted in git, never plain `Secret` manifests.
- No `hostPath`, host namespaces or privileged containers outside vetted system components.

## Docker Compose

- Publish ports on `127.0.0.1` unless the service must be reachable from other machines; datastores
  usually need no published port at all.
- Credentials through `${VAR}` from an untracked `.env`, or Compose `secrets:`.
- No `privileged`, no Docker socket mount, no `network_mode: host`. If a tool needs the socket, put a
  read-only, filtered socket proxy in between.
- `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]` and a non-root `user:`
  where the image allows.

## Terraform and cloud

- **Network:** no `0.0.0.0/0` on administrative or datastore ports; reach them through a bastion, VPN or
  the provider's session manager. Private subnets for everything that is not an edge.
- **Storage:** public-access blocks on; encryption at rest on; versioning and access logging for buckets
  holding anything that matters.
- **Databases:** not publicly accessible; encrypted; TLS required; automated backups; deletion protection.
- **IAM:** no `*` actions on `*` resources; one role per workload; short-lived credentials through
  federation; MFA and no access keys on human admin accounts.
- **Compute:** IMDSv2 required; no public IPs unless needed; patched base images.
- **Secrets:** never literal in `.tf` or `.tfvars`; mark variables `sensitive`; remember that state files
  contain secrets in plain text, so keep remote state encrypted and access-controlled.
- **Process:** `terraform plan` reviewed before apply; state locking; policy checks (OPA, Sentinel,
  checkov, trivy) in CI.
