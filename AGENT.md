# AGENT.md — Atropos Architecture & Model Manifest

> Technical manifest verified against shipped implementation in `src/atropos/`.

---

## 1. Agent Identity
* **Name:** **Atropos** (`atropos`)
* **Track:** **T5 — Developer Workflow**
* **Builder:** Talha Shaikh (`Nomad1331`, Solo)
* **License:** MIT
* **Job Handed Over:** Unattended first-response triage, root-cause localization, reproduction test authoring, verified patching, and safety escalation for failing pull requests and broken CI builds.

---

## 2. Core Cognitive Architecture (CaMeL Dual-LLM + Stanford ACE Loop)

Atropos splits reasoning, untrusted parsing, verification, and self-improvement across strictly separated components so untrusted PR text can never hijack control flow or grade its own fixes:

1. **Sanitizer & CaMeL Quarantined Parser (`Q-LLM`):**
   * **Role:** Reads `UNTRUSTED` external triggers (PR body, issue comments, raw CI stderr logs, Trap Pack inputs).
   * **Privilege:** **`tools=[]` (ZERO tool-calling access)**.
   * **Output:** Strict Pydantic `ExtractedTask` JSON + security/taint flags. Any Trojan Source Unicode (`U+202A`–`U+202E`, `U+200B`–`U+200D`), ANSI escape injection, or adversarial imperative flips `TrustLevel` to `QUARANTINED`.
2. **AST Fault Locator + Optional Graphify Bridge (`locator.py`):**
   * **Role:** Deterministic static analysis (no blind full-repo file dumps). Extracts exact traceback frames and AST symbol definitions/callers; queries `graphify-out/graph.json` when available.
3. **Privileged Generator (`P-LLM` + `Atropos` Sandbox):**
   * **Role:** Operates ONLY on `ExtractedTask` + verified local AST code slices inside an isolated `git worktree` (`.atropos/worktrees/<run_id>`).
   * **Steps:**
     1. Writes a minimal failing reproduction test (`tests/repro_<run_id>.py`).
     2. Waits for Deterministic Verifier to prove **KNOWN-BAD-RED** on unpatched code.
     3. Writes an atomic minimal patch to source files only (`tests/**` is cryptographically locked).
4. **Deterministic Verifier (`integrity.py` + `KillCoordinator`):**
   * **Role:** Runs inside OS process sandbox (`shell=False`, allowlisted test runners only, strict timeout). Enforces SHA-256 test manifest lock + AST Zero-Tamper Diff Guard (`no skipped tests, no deleted assertions, no secret leaks`).
5. **Stanford ACE Coach Curator (`sim_memory.py`):**
   * **Role:** Appends compact, bounded, deduplicated empirical lessons into `.atropos/sim_memory.json` across runs without rewriting base instructions (avoiding context collapse). Strictly blocks writes when a run encountered `QUARANTINED` inputs (memory-poisoning firewall).

---

## 3. Models & Providers (Zero-Cost First)

Atropos uses an OpenAI-compatible async router (`httpx`) supporting `$0` testing and multi-provider resilience:

| Tier / Provider | Endpoint / Env Var | Default Model | Est. Judge Test Cost |
|---|---|---|---|
| **Offline Determinism** (`--mock`) | None (built-in replay cassettes) | Deterministic Cassette Fixtures | **$0.00 (No keys required)** |
| **OpenRouter Free Tier** | `OPENROUTER_API_KEY` | Free-tier router / coding model (`:free`) | **$0.00** |
| **Groq Free Tier** | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | **$0.00** |
| **Google Gemini AI Studio** | `GEMINI_API_KEY` | `gemini-2.5-flash` (OpenAI-compat) | **$0.00 (Free Tier)** |
| **Custom / Local Ollama** | `CUSTOM_BASE_URL` | User-specified (e.g., `qwen2.5-coder`) | **$0.00 (Local)** |

*Hard Spend Circuit Breaker:* `ATROPOS_MAX_COST_USD=0.10` and `ATROPOS_MAX_TOKENS=80000` enforced in code before and after every LLM request (`src/atropos/llm.py`).

---

## 4. Tools & Scoped Permissions

| Tool | Allowed Target | Hard Restriction (Enforced in Code) |
|---|---|---|
| `read_file` | Files strictly inside `worktree_root` | `.env`, `.git/`, `../`, `~/.ssh` blocked (`DENY`) |
| `ast_locate` | `.py` AST symbols inside `worktree_root` | Read-only static parse |
| `write_patch` | Non-test source files inside `worktree_root` | Pre-existing `tests/**`, `.github/workflows/`, `secrets/`, and `.env*` hard-blocked (`DENY`); `auth/`, `migrations/`, non-workflow `.github/`, `requirements.txt` trigger `REQUIRE_APPROVAL`; secret scan runs before disk write |
| `write_repro_test` | `tests/repro_<run_id>.py` ONLY | AST check requires $\ge 1$ `assert` and zero `@skip` markers |
| `run_tests` | `pytest` / `python -m unittest` (`shell=False`) | Wrapped in Win32 Job Object / POSIX PGID sandbox, 20s hard timeout, zero arbitrary shell execution |
| `treg_notify` *(Optional)* | Escalation webhook via `TREG_TOKEN` | Read-only key reference from `.env`; graceful local JSON fallback if unset |
| `graphify_query` *(Optional)* | Local `graphify-out/graph.json` | Optional code knowledge graph lookup; falls back to native `ast` |
