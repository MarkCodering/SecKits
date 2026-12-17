# Threat model: <system or feature>

- **Date:** <YYYY-MM-DD>   **Version / commit:** <ref>   **Author:** <name>   **Reviewers:** <names>
- **Status:** Draft | Reviewed | Accepted

## 1. Scope

**In scope:** <components, flows, environments>
**Out of scope:** <what was deliberately not analysed, and why>

## 2. System overview

<Two or three sentences: what it does, who uses it, what it handles.>

```mermaid
flowchart LR
  user([User]) -->|HTTPS| app
  subgraph zone[Trust zone: private network]
    app[Application] --> db[(Database)]
  end
```

### Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| <e.g. customer personal data> | <confidentiality, regulatory> | <database table, backups, logs> |

### Actors

| Actor | Trust level | Capabilities |
|---|---|---|
| <Anonymous internet user> | <untrusted> | <can call public endpoints> |

### Entry points and trust boundaries

| # | Entry point | Boundary crossed | Authentication |
|---|---|---|---|
| E1 | <POST /api/login> | <internet -> app> | <none> |

## 3. Threats

| ID | Component / flow | STRIDE | Scenario (actor, action, consequence) | Likelihood | Impact | Risk | Existing controls |
|---|---|---|---|---|---|---|---|
| T1 | <E1> | <S> | <...> | <M> | <H> | <High> | <rate limit in gateway (`infra/gateway.yaml`)> |

## 4. Mitigations

| Threat | Decision | Control | Owner | Status |
|---|---|---|---|---|
| T1 | Mitigate \| Eliminate \| Transfer \| Accept | <what, where> | <who> | Existing \| Planned \| Open |

## 5. Assumptions

- <e.g. the cloud provider's network isolation holds; TLS terminates at the load balancer>

## 6. Open questions

- <what needs an answer from the team before this model can be trusted>

## 7. Review triggers

Revisit when: <new entry point, new data category, new third party, change in exposure or tenancy model>.
