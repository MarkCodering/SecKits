# LLM application threats and controls

Organized by the OWASP Top 10 for LLM Applications (2025 edition), followed by agent- and MCP-specific
concerns. For each: what it is, what to check in the code, and controls that do not depend on the model
behaving.

## LLM01 Prompt injection

**What:** attacker-supplied text changes the model's behaviour. *Direct:* the user types it. *Indirect:* it
arrives in content the model reads - web pages, documents, emails, issue comments, code, tool results,
image text, file names, metadata.

**Check:** every place untrusted text enters a prompt; whether that same context has tools or sensitive
data; whether injected text could persist (memory, summaries, a shared index).

**Controls:**
- Treat every model output and tool-call request from a context containing untrusted text as untrusted.
- Privilege separation: process untrusted content in a quarantined call with no tools and no secrets, and
  pass only structured, validated results (an enum, a number, a schema-checked object) to the privileged
  agent.
- Human approval for consequential actions, showing exact arguments.
- Delimiting or labelling untrusted content and adding instructions helps against accidents; it is not a
  security boundary. Input and output classifiers reduce volume; they do not make injection impossible.

## LLM02 Sensitive information disclosure

**What:** the model reveals secrets, personal data or other users' content, from its context, its tools,
or its training or fine-tuning data.

**Check:** what is placed in context and logs; whether retrieval and tools filter by the requesting user;
prompt and completion logging, analytics and third-party observability; what is sent to external model
providers and under which data terms.

**Controls:** data minimization in prompts; per-user access checks in retrieval and tools; redaction of
secrets and identifiers before the model and before logs; retention limits; never fine-tune on data the
model's users are not all allowed to see.

## LLM03 Supply chain

**What:** compromised or vulnerable models, datasets, adapters, plugins, MCP servers, agent frameworks and
their dependencies.

**Check:** where model weights come from and their format (pickle-based checkpoints execute code when
loaded); unpinned tool servers and plugins; third-party prompts or agent configurations pulled at runtime.

**Controls:** pin versions and digests; prefer safe weight formats (safetensors) and
`weights_only`-style loaders; verify publisher and provenance; run the `dependency-audit` skill; review
tool servers' code and permissions before enabling them; re-review on update.

## LLM04 Data and model poisoning

**What:** manipulated training, fine-tuning, feedback or retrieval data that introduces backdoors, bias or
planted instructions.

**Check:** who can write to the corpora the model learns from or retrieves from (public wikis, user
uploads, scraped pages, feedback loops); whether ingested content is attributed and reviewable.

**Controls:** provenance and access control on data sources; validation and anomaly checks at ingestion;
separate indexes by trust level; the ability to trace an answer to its sources and to remove a poisoned
document.

## LLM05 Improper output handling

**What:** model output is passed to another component without validation: rendered as HTML, executed as
code, used in SQL or shell, used as a URL or file path.

**Check:** every consumer of model output. `innerHTML`, Markdown renderers that allow raw HTML or
auto-load images, `eval`/`exec`, query strings, subprocess calls, redirects, file writes.

**Controls:** the same as for user input - contextual output encoding, sanitized Markdown, parameterized
queries, argument arrays, schema validation with strict parsing, allow-lists for commands, domains and
paths. Render links and images only for allow-listed domains, or proxy and strip query strings. Run
generated code only in a sandbox with no network and no credentials.

## LLM06 Excessive agency

**What:** the model has more functionality, permission or autonomy than the task needs, so one bad
decision or one injection causes real damage.

**Check:** the tool list per agent; the credentials each tool uses; which tools write, delete, pay, send
or deploy; whether tool arguments are validated server-side; whether anything requires confirmation.

**Controls:** minimal tool set per task; narrow tools (`get_invoice(id)` over `run_sql(query)`); user-scoped
short-lived credentials; server-side validation and authorization on every call; confirmation gates and
dry-run modes for irreversible actions; rate limits per tool; full audit log of tool calls.

## LLM07 System prompt leakage

**What:** the system prompt is extracted, revealing whatever it contains.

**Check:** secrets, API keys, internal URLs, business rules or permission logic in prompts.

**Controls:** treat the system prompt as public. Keep credentials and authorization logic out of it;
enforce rules in code. Leakage is only a vulnerability when the prompt held something that mattered.

## LLM08 Vector and embedding weaknesses

**What:** weaknesses in retrieval: cross-tenant leakage from a shared index, poisoned or adversarial
documents ranked into context, embedding inversion, stale permissions.

**Check:** whether the vector query filters by tenant and by the user's document permissions at query time;
who can add documents; whether deletions and permission changes propagate to the index.

**Controls:** metadata filters enforced server-side on every query; per-tenant indexes or namespaces for
strong isolation; ingestion review for shared corpora; treat retrieved chunks as untrusted input (LLM01).

## LLM09 Misinformation

**What:** confident wrong output - fabricated facts, citations, APIs or package names - that people or
code then rely on.

**Check:** whether output drives decisions or actions without verification; whether generated dependency
names are installed unchecked (attackers register hallucinated package names).

**Controls:** grounding with citations users can open; verification steps for consequential output;
human review for high-stakes domains; confirm that suggested packages exist and are the intended ones
(see `dependency-audit`); UI that conveys uncertainty.

## LLM10 Unbounded consumption

**What:** resource and cost exhaustion: denial of wallet, context-window stuffing, runaway agent loops,
model extraction through high-volume querying.

**Check:** per-user and global limits; maximum input size, output tokens, tool calls and loop iterations;
retries that multiply cost; unauthenticated access to model endpoints.

**Controls:** authentication; rate limits and token budgets per identity; hard caps on steps, time and
spend per task; timeouts; billing alerts; queueing and backpressure.

## Agents

- **Plan and act separation.** Let a planning step with no untrusted input decide the tool sequence; do not
  let content read later add new tools or goals.
- **Memory is an injection store.** Anything written to long-term memory or a shared scratchpad from an
  untrusted context can steer future sessions. Validate before persisting; scope memory per user.
- **Multi-agent trust.** Messages between agents are data, not commands. An orchestrator must not grant a
  sub-agent's request for more permissions without the policy that would apply to a user asking.
- **Confused deputy.** An agent acting for user A with a service account that can also reach user B's data
  will eventually be talked into it. Use the end user's delegated credentials.
- **Approval fatigue.** Confirmation prompts work only when they are rare, specific and show the true
  effect. Batch low-risk actions; never auto-approve on timeout.
- **Sandbox code execution.** No host filesystem, no ambient credentials, restricted egress, resource
  limits, and a fresh environment per task.

## MCP servers and tool integrations

- **Tool metadata is prompt content.** Names, descriptions and parameter docs are read by the model. A
  server can embed instructions there, or change them after you approved it. Pin versions, diff
  descriptions on update, and review them like code.
- **Tool results are untrusted input**, even from a server you trust, when they relay third-party content
  (web pages, tickets, emails, repository files).
- **Local servers run with your privileges.** A stdio MCP server is a program on your machine: audit it,
  pin it, and give it only the environment variables it needs.
- **Remote servers:** authenticate with OAuth scoped to the minimum; validate the token audience on the
  server so tokens for one service are not accepted by another; never pass through user tokens to
  downstream APIs unchecked.
- **Cross-server exfiltration.** With several servers connected, content from one (a web fetcher) can
  instruct the model to call another (a file reader, then a sender). Do not combine untrusted-content
  tools with sensitive-data tools in an unattended session.
- **Building a server:** validate every argument as hostile input (paths, URLs, SQL, shell); enforce
  authorization per call; return minimal data; make destructive tools explicit and separately grantable;
  log calls; apply the web and API guidance in `web-app-security` to HTTP transports.

## Quick review checklist

- [ ] Each untrusted input channel is identified and labelled in the code.
- [ ] No session combines untrusted content, sensitive access and an outbound channel without a gate.
- [ ] Tools are least-privilege and authorized server-side with the end user's identity.
- [ ] Irreversible or outward-facing actions need explicit human approval.
- [ ] Model output is encoded, validated or sandboxed before any consumer uses it.
- [ ] Rendered output cannot auto-load arbitrary remote resources.
- [ ] No secrets or authorization logic in prompts; retrieval is permission-filtered.
- [ ] Tool servers, plugins and model artifacts are pinned and reviewed.
- [ ] Budgets and limits bound loops, tokens and spend.
- [ ] Injection and cross-user tests run in CI.
