---
name: threat-model
description: Build a threat model for a system, feature or design - assets, actors, data flows, trust boundaries, STRIDE threats per component, risk ranking and mitigations - and write it up as a document with a data-flow diagram. Use when designing or reviewing an architecture, adding a feature that handles sensitive data, auth, payments or third-party integrations, preparing for a security review, or when asked "what could go wrong" or "how would someone attack this".
argument-hint: "[system or feature]"
metadata:
  version: "2.0.0"
---

# Threat model

A threat model answers four questions: what are we building, what can go wrong, what are we doing about it,
and did we do a good job. Keep it proportional: a feature needs a page, not a book.

## 1. Understand what is being built

Read the code, configuration and docs before asking questions. Establish:

- **Assets:** what an attacker wants (credentials, personal data, money movement, model weights, the ability
  to run code, availability of the service).
- **Actors:** anonymous internet user, authenticated user, another tenant, administrator, partner
  integration, insider, compromised dependency or CI job.
- **Components and data stores:** services, databases, queues, object storage, third-party APIs, clients.
- **Entry points:** every interface that accepts input, including webhooks, file uploads, admin tools,
  message consumers and scheduled jobs.

Ask the user only what the repository cannot tell you: data sensitivity, who the users are, compliance
obligations, what is already deployed in front of the app (WAF, gateway, SSO).

## 2. Draw the data flows and trust boundaries

Produce a Mermaid diagram: external entities, processes, data stores, the flows between them, and a subgraph
per trust zone. A trust boundary is anywhere the level of privilege or control changes: internet to edge,
edge to app, app to database, your service to a third party, user space to admin, tenant to tenant.

```mermaid
flowchart LR
  user([User browser]) -->|HTTPS| api
  subgraph trusted[Private network]
    api[API service] -->|SQL| db[(Postgres)]
    api -->|enqueue| q[[Job queue]]
    worker[Worker] --> q
  end
  api -->|HTTPS| pay([Payment provider])
```

Every arrow that crosses a boundary is where to look hardest.

## 3. Enumerate threats with STRIDE

Walk each element and each boundary-crossing flow through the six categories. Use
[references/stride.md](references/stride.md) for the questions to ask per element type and the usual
mitigations. Write each threat as a concrete scenario:

> *An authenticated user changes `invoice_id` in `GET /invoices/{id}` and downloads another tenant's invoice,
> because the handler loads by ID without checking ownership.*

Not: "Information disclosure is possible." If you cannot name the actor, the action and the consequence, it
is not a threat yet. Check the code for whether each threat is already mitigated, and cite the file.

## 4. Rank

Score likelihood (how easy, how exposed, how much skill) and impact (what is lost, how many users, is it
recoverable) as Low / Medium / High, and combine:

| | Impact Low | Impact Medium | Impact High |
|---|---|---|---|
| **Likelihood High** | Medium | High | Critical |
| **Likelihood Medium** | Low | Medium | High |
| **Likelihood Low** | Low | Low | Medium |

Be honest about uncertainty. A guess labelled as a guess is more useful than false precision.

## 5. Decide

For each threat choose one: **mitigate** (name the control and where it goes), **eliminate** (remove the
feature or data), **transfer** (a provider or contract handles it), or **accept** (with a named owner and a
reason). Prefer controls that remove a class of problem over ones that patch an instance. Mark which
mitigations already exist in the code and which are new work.

## 6. Write it up

Fill in [assets/threat-model.template.md](assets/threat-model.template.md) and save it where the user asks
(a common home is `docs/security/threat-model.md`). Finish by listing the assumptions you made and the open
questions. Those are what the user needs to check.

Revisit the model when the architecture, the data it handles, or its exposure changes.
