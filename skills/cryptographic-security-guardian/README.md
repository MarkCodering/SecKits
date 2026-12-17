# Cryptographic Security Guardian v1.0.0

Agent Skills-format package for security-sensitive engineering. Baseline: 2026-12-05.

## Install and enforce

1. Install the SecKits plugin (see the [repository README](../../README.md)), or copy this directory into your coding agent's skill directory (for example `~/.claude/skills/` or a repository's `.claude/skills/` or `.agents/skills/`). The directory name must match the SKILL.md name.
2. Add the following instruction to your repository's always-loaded agent guidance (e.g., AGENTS.md):

   > Before any cryptography-affecting task, invoke cryptographic-security-guardian and obey its adoption workflow. Never approve or deploy while evidence is missing or a gate fails. Do not alter the protected policy, evidence, approval mechanism or CI gate to bypass it.

3. Configure protected CI outside the candidate agent's write authority. Require the gate and an independent security-owner review for security-sensitive changes. Detect cryptographic changes using full diff/source/configuration/lockfile scans, including newly introduced calls and runtime providers; do not rely on skill activation or an agent's declared scope alone. Use immutable trusted copies of policy and checker, verified signed or protected evidence/approval artifacts bound to the candidate commit, clean checkout and branch protections. Do not trust JSON reviewer strings as authorization. Do not let the candidate edit the trusted gate. Treat policy changes as separate security-owner approvals. Never deploy automatically from a passing script alone.
4. Copy `assets/adoption.template.json` outside the candidate checkout; complete it with actual review evidence. Run the gate in protected CI or locally:

   ```sh
   python3 /trusted/cryptographic-security-guardian/scripts/check_adoption.py /trusted/evidence/adoption.json --repo /path/to/clean/repo
   ```

5. Run the unit tests from the repository root:

   ```sh
   python3 -m unittest discover -s tests -p 'test_crypto_gate.py' -v
   ```

## Scope and limitations

The checker performs deterministic allowlist/purpose checks, timestamp and revision checks, evidence presence checks, and live OSV requests for declared packages. It blocks on detected issues, missing fields, stale review or query failure. It does not prove the manifest is truthful or complete, authenticate approval, parse actual code, test algorithms, determine CVE exploitability, verify live standards or advisory pages, or establish FIPS compliance. The agent/reviewer must perform current standards, advisory, cryptanalysis and provider reviews with actual browsing/tools each time; a protected CI integration must authenticate the evidence and enforce it. The script checks declared package versions only; independently scan the complete SBOM and native providers. Do not send private package identifiers to public OSV without approval; use a separately reviewed internal scanner and policy integration when required, rather than skipping a check. The bundled tests use mocked vulnerability results, not a live network or production repo. No live monitoring is installed by this package. No CI workflow or repository is modified automatically.

Initial policy is intentionally conservative; standardized but omitted algorithms or legacy compatibility require a separate reviewed policy. Standard-profile TLS is also strict about verified PQ authentication in this gate; existing classical PKI may require a separately reviewed migration profile. This package is not a government certification or substitute for cryptographic engineering review.
