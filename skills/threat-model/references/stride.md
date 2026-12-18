# STRIDE reference

| Letter | Threat | Property violated | Typical question |
|---|---|---|---|
| **S** | Spoofing | Authenticity | Can someone pretend to be another user, service or device? |
| **T** | Tampering | Integrity | Can data or code be modified in transit, at rest or in the pipeline? |
| **R** | Repudiation | Accountability | Could someone deny an action because we cannot prove who did it? |
| **I** | Information disclosure | Confidentiality | Can someone read data they should not? |
| **D** | Denial of service | Availability | Can someone make it unavailable or too expensive to run? |
| **E** | Elevation of privilege | Authorization | Can someone do more than they are allowed to? |

Which categories apply to which diagram element:

| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| External entity (user, third party) | x | | x | | | |
| Process (service, function, job) | x | x | x | x | x | x |
| Data store (database, bucket, cache, log) | | x | (logs) | x | x | |
| Data flow (request, message, file transfer) | | x | | x | x | |

## Questions and usual mitigations

### Spoofing

- How does each caller prove its identity: user to app, service to service, webhook sender to receiver,
  CI to cloud?
- Can credentials be guessed, phished, replayed or stolen from the client? Is there any endpoint that skips
  authentication?
- Are webhook signatures, JWT signatures and audience claims, and TLS certificates actually verified?

*Mitigations:* strong authentication with MFA for people; mutual TLS or signed short-lived tokens for
services; signature verification with timestamp checks on webhooks; workload identity instead of static keys.

### Tampering

- Can a request be altered in transit or replayed? Are parameters that should be server-side (price, role,
  tenant) accepted from the client?
- Who can write to each data store, queue, config file, container image and deployment pipeline?
- Can a dependency, build step or artifact be swapped (see supply chain)?

*Mitigations:* TLS everywhere; server-side validation and recomputation; least-privilege write access;
integrity checks (signatures, digests, checksums); immutable artifacts; code review and branch protection.

### Repudiation

- Are security-relevant actions logged with who, what, when and from where: logins, permission changes,
  data exports, money movement, admin actions?
- Can the actor edit or delete those logs? Are clocks consistent?

*Mitigations:* append-only audit logs shipped off the host; log integrity protection; unique identities
(no shared accounts); retention that matches the investigation window. Never log secrets or full personal
data.

### Information disclosure

- What sensitive data exists, where does it flow, where is it stored, cached, logged, backed up, sent to
  analytics or to a third-party API (including LLM providers)?
- Can one user or tenant read another's data by changing an identifier? Do errors, timing or response sizes
  leak anything?
- Is data encrypted in transit and at rest, and who holds the keys?

*Mitigations:* object-level authorization; data minimization; field-level filtering in responses;
encryption with managed keys; generic error messages; secret management; scrubbing logs and telemetry.

### Denial of service

- Which operations are expensive (CPU, memory, storage, money per call) and can an unauthenticated or
  low-privilege caller trigger them repeatedly?
- Are there unbounded inputs: upload size, page size, regex on user input, recursive structures, fan-out?
- What happens when a dependency is slow or down?

*Mitigations:* rate limits and quotas per identity; input size limits; pagination; timeouts, circuit
breakers and backpressure; cost caps and alerts on metered services; autoscaling with limits.

### Elevation of privilege

- Is authorization checked on every request at the server, for the specific object and action?
- Can input reach an interpreter (SQL, shell, template, deserializer, LLM with tools) and run with the
  service's privileges?
- If one component is compromised, what else can it reach: which credentials, networks and data?

*Mitigations:* deny by default; central policy checks; parameterized interfaces; sandboxing and least
privilege for each process; network segmentation; separate credentials per service and environment.

## Boundary-specific prompts

- **Browser to server:** XSS, CSRF, clickjacking, session theft, open redirects, CORS.
- **Server to database:** injection, over-privileged database role, missing tenant scoping, backups.
- **Server to third-party API:** SSRF, credential leakage, trusting responses, what data you send them.
- **Inbound webhooks:** unauthenticated sender, replay, event ordering, oversized payloads.
- **File uploads and parsers:** malicious content, path traversal, decompression bombs, parser exploits.
- **Queues and background jobs:** poisoned messages, privilege of the consumer, retries causing duplicates.
- **CI/CD:** secrets exposed to untrusted PRs, mutable third-party actions, who can deploy, artifact integrity.
- **Multi-tenant boundary:** shared caches, shared encryption keys, noisy neighbours, cross-tenant IDs.
- **LLM and agent components:** prompt injection through any text the model reads, tool permissions,
  data exfiltration through model output (see `ai-app-security`).
- **Admin and support tooling:** broad access, weak authentication, impersonation features, audit trail.
