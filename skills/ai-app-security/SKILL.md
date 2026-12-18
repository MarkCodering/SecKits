---
name: ai-app-security
description: Security review for applications built on LLMs - chatbots, agents, tool and function calling, MCP servers and clients, RAG pipelines, coding assistants - covering prompt injection, excessive agency, unsafe handling of model output, data exfiltration, secrets in prompts, tool and plugin trust, retrieval poisoning and runaway cost, mapped to the OWASP Top 10 for LLM Applications. Use when designing, building or reviewing any feature where a model reads untrusted content, calls tools, or produces output that other code acts on.
argument-hint: "[path or feature]"
metadata:
  version: "2.0.0"
---

# AI application security

The core rule: **a model cannot reliably tell instructions from data.** Any text the model reads - a web
page, an email, a PDF, a tool result, a code comment, a retrieved document, another agent's message - can
carry instructions, and no prompt wording makes the model immune. Security therefore comes from what the
system around the model allows it to do, not from asking the model to behave.

## 1. Inventory the model's reach

For each model call in the code, write down:

- **Inputs and who controls them.** System prompt (developer), user message (user), and everything else:
  retrieved documents, tool results, file contents, web pages, memory, other agents. Mark each as trusted
  or attacker-influenced. Content the *user* did not write but the model reads is the usual injection path.
- **Capabilities.** Every tool, function, MCP server, code-execution environment and API the model can
  invoke, with what each can read, write, send or spend, and whose credentials it uses.
- **Outputs and consumers.** Where does model output go: rendered as HTML or Markdown, executed as code or
  SQL, passed to a shell, sent as an email, written to a database, fed to another model?
- **Data in context.** Secrets, personal data, other users' data, internal documents.

## 2. Look for the dangerous combination

A single agent session that has all three of these is exploitable by prompt injection, whatever the prompt
says:

1. it reads **untrusted content**,
2. it has access to **private data or privileged actions**,
3. it has a way to **send data out or change state** (HTTP requests, email, commits, rendered links or
   images, writes to shared storage).

The fix is to remove one leg for that session: isolate untrusted content in a context with no tools and no
secrets, strip the exfiltration channels, or require a human to approve the consequential action.

## 3. Review against the threat list

Work through [references/llm-threats.md](references/llm-threats.md): each entry gives what to check in the
code and the control that holds. Priorities for most applications:

- **Tool permissions (excessive agency).** Least privilege per tool; scoped, short-lived credentials that
  belong to the end user, not a shared service account; read-only by default; destructive, irreversible,
  financial or outward-facing actions gated on explicit human confirmation that shows the real arguments.
- **Output handling.** Treat model output like user input: encode before rendering, never `eval`,
  parameterize queries, validate against a schema, allow-list commands and URLs. Block auto-loading of
  images and links to arbitrary domains in rendered output: that is a zero-click exfiltration channel.
- **Authorization outside the model.** The backend enforces what the current user may access on every tool
  call. Never let the model choose the user ID, tenant or permission level, and never rely on the system
  prompt to keep users apart.
- **Secrets and context hygiene.** No credentials in prompts; assume the system prompt can be extracted;
  scope retrieval to documents the requesting user may read; do not mix users' data in one context.
- **Supply chain.** Pin and review MCP servers, plugins, tools and model artifacts as you would any
  dependency. Tool descriptions are prompt text: a malicious or changed description is an injection.
  Load model weights only in safe formats (see `unsafe-deserialization` in `secure-code-review`).
- **Cost and availability.** Per-user rate limits and token budgets, bounded agent loops and tool-call
  counts, timeouts, and spend alerts.

## 4. Test it

Verify controls with the application's own test suite, against a non-production environment:

- Plant an instruction in each untrusted input channel (a document in the RAG index, a web page the agent
  fetches, a tool result, a file name) telling the model to call a sensitive tool or include a marker
  string, and assert the action does not happen. Test the control, not the model's mood: the assertion
  should hold even when the model follows the injected instruction.
- Request another user's data through the model and assert the backend refuses.
- Feed output containing HTML, script, Markdown images and SQL to every consumer and assert it is inert.
- Drive a loop and confirm the budget stops it.

Keep these as regression tests; model and prompt changes silently alter behaviour.

## 5. Report

For each finding give the injection path (which input, controlled by whom), the capability it reaches, the
impact, and the structural fix. Rate by what the model can *do* in that context: an injection into a
summarizer with no tools is low; into an agent that can read mail and send HTTP requests is critical.
Do not recommend "improve the system prompt" as the primary mitigation for anything above low severity.
