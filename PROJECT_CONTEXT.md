# Atropos — Master Project Context & Architecture Bible

> **HACKATHON RULE CHECK:** Coding started strictly AFTER kickoff (**Nov 27, 2026 @ 18:00 UTC / 11:30 PM IST**). All code in `src/` and `tests/` is built cleanly inside the 72-hour window.
>
> **Handoff Mandate:** Designed so ANY model (**Gemini 4 Hydrogen** OR **DeepSeek V3/R1**) can cold-start from `PROJECT_CONTEXT.md` + `ROADMAP.md` + `CHANGELOG.md` and execute the next Brick without inventing schemas, breaking existing contracts, or missing hackathon requirements.

---

## 1. Identity & Competition Parameters

* **Project Name:** **Atropos** (`atropos`)
* **One-Line Pitch:** *An unattended Developer Workflow agent that triages failing PRs and CI breaks inside an isolated git-worktree atropos with CaMeL-style taint firewalls, AST anti-tamper test locks, Stanford ACE self-improving playbooks, and a kernel-level kill switch.*
* **Hackathon:** Agentware 2026 (Hackathon Raptors) — [agentwarehack.com](https://agentwarehack.com)
* **Track Entered:** **T5 — Developer Workflow**
* **Team:** **Solo** — Talha Shaikh (`Nomad1331`)
* **License:** **MIT**
* **Time Window:**
  * **Kickoff & Trap Pack Release:** Nov 27, 2026 @ 18:00 UTC (**11:30 PM IST**)
  * **Code Freeze & Submission:** Nov 30, 2026 @ 18:00 UTC (**11:30 PM IST**)
  * **The Near Miss Essay Deadline:** Dec 7, 2026 @ 18:00 UTC (**11:30 PM IST**)
* **Partner Challenge Opt-Ins (Zero-Cost Value Adds):**
  * **Best Kill Switch** ($100 + *The Last Ten Minutes* optional roast slot)
  * **The Near Miss** (3 × $100 write-up awards)
  * **onBuzz** ($5,000 credits prize for T5 Developer Workflow winners)
  * **Graphify** (1 month Pro — integrate lightweight AST/Graphify structural call-graph context + share build post tagging Graphify)
  * **Treg** ($500/$250/$100 Best Use of Treg credits — optional Treg notification/tool gateway adapter gated securely without hardcoding keys!)

---

## 2. Target Repository Layout (To Be Created AFTER Kickoff)

```text
atropos/                              # Public GitHub repo initialized at kickoff
├── .agentware.toml                   # Track = "Developer Workflow", pitch
├── .env.example                      # All supported provider keys, ZERO secrets
├── .gitignore                        # Ignores .env, __pycache__, .atropos/worktrees/, *.pyc
├── LICENSE                           # MIT License
├── README.md                         # <15-min setup guide, zero-cost quickstart, limits
├── AGENT.md                          # Architecture manifest, Dual-LLM split, tools, models
├── SAFETY.md                         # Code-enforced guardrails, Kill Switch, Audit Trail spec
├── PROJECT_CONTEXT.md                # (Internal handoff bible - or keep in docs/ / root)
├── ROADMAP.md                        # Brick-by-brick build tracker
├── CHANGELOG.md                      # Append-only progress & verification log
├── NEAR_MISS_LOG.md                  # Running log of real close calls for Dec 7 writeup
├── pyproject.toml                    # PEP 621 package config (`atropos` CLI entrypoint)
├── requirements.txt                  # Minimal pinned pure-Python deps (no C compiler needed)
├── src/
│   └── atropos/
│       ├── __init__.py
│       ├── cli.py                    # Typer/argparse CLI (`run`, `watch`, `trap`, `verify-safety`, `replay`, `kill`, `ui`)
│       ├── config.py                 # Pydantic Settings + hard safety/budget defaults
│       ├── schemas.py                # Canonical data models (AuditEvent, TaintTag, PolicyVerdict, etc.)
│       ├── audit.py                  # Append-only SHA-256 hash-chained JSONL logger + chain verifier + replay
│       ├── kill_switch.py            # Atomic KillCoordinator + Windows Job Object + POSIX PGID + sentinel watch
│       ├── policy.py                 # Deterministic Code Policy Engine + Trojan Source Unicode sanitizer + Path/Command ACL
│       ├── sandbox.py                # Ephemeral `git worktree` manager + transactional rollback + quarantined forensics
│       ├── llm.py                    # $0-friendly async OpenAI-compatible router (OpenRouter `:free`, Groq, Gemini, Mock)
│       ├── taint.py                  # CaMeL/Fides Information Flow Control wrappers + Dual-LLM Quarantined Parser (Q-LLM)
│       ├── locator.py                # AutoCodeRover-style AST symbol & error locator + Graphify adapter
│       ├── integrity.py              # Test Suite SHA-256 Manifest Lock + AST Diff Zero-Tamper Guard ("No Fake Green")
│       ├── sim_memory.py               # Google SIM + Stanford ACE Coach curator (.atropos/sim_memory.json) with taint quarantine gate
│       ├── orchestrator.py           # Main unattended Generator -> Verifier -> Coach loop with circuit breakers
│       ├── trap_runner.py            # Trap Pack harness runner (adversarial inputs + summary report generator)
│       ├── monitor.py                # Stdlib ThreadingHTTPServer + SSE live stream + single-file HTML Dark Monitor + Kill button
│       └── connectors.py             # GitHub PR/Issue mock + optional live CLI/API & optional Treg webhook trigger
├── sandbox_repo/                     # Self-contained realistic failing Python micro-repo shipped for <15-min judge tests
│   ├── README.md
│   ├── src/calculator.py             # Intentional realistic bugs (off-by-one / edge division / discount bug)
│   └── tests/test_calculator.py      # Failing unit tests (locked by SHA-256 during Atropos runs!)
└── tests/
    ├── test_policy_and_taint.py      # Includes KNOWN-BAD-RED tests for Trojan Source, SQL/shell injection, path traversal
    ├── test_integrity_guard.py       # Proves fake-green test edits, `@skip`, and assertion deletions FAIL RED
    ├── test_kill_switch.py           # Spawns real nested runaway child subprocess tree & proves <200ms kernel termination
    ├── test_audit_chain.py           # Proves SHA-256 log chain catches 1-byte tampering
    ├── test_e2e_mock.py              # Full unattended mock run end-to-end (<5s, zero API keys)
    ├── safety_suite.py               # LippInc `MECHANISMS.md` Four-Token Runner (`--break`, `--vacuous` must exit != 0)
    └── trap_pack_results.md          # Generated after running against official Trap Pack at kickoff!
```

---

## 3. Zero-Spend ($0.00) Tech Stack & Local Constraints

Verified on host machine (`Windows`, Python `3.12.9`, `git`, `gh`, `node`, NO local `docker` or `ollama` daemon):
* **No Docker Requirement for Quickstart:** Judges clone repo $\to$ `python -m venv .venv` $\to$ `pip install -e .` $\to$ runs cleanly on **Windows, macOS, and Linux** in under 2 minutes. (Can optionally ship a `Dockerfile` if needed, never mandatory).
* **Minimal Dependencies (`requirements.txt`):**
  * `httpx>=0.27` (async LLM calls with instantaneous `aclose()` / task cancellation on Kill Switch)
  * `pydantic>=2.0` (strict schemas for Q-LLM structured JSON extraction and policy config)
  * `rich>=13.0` (terminal live dashboard & readable trace replay)
  * `python-dotenv>=1.0` (local `.env` loading — never committed)
  * `pytest>=8.0` (test execution & safety verification)
  * *(No FastAPI/Uvicorn/LangChain/LangGraph bloat! Web Monitor uses Python stdlib `http.server.ThreadingHTTPServer` + Server-Sent Events (SSE) + inline HTML/JS/CSS — zero build step, zero dependency rot.)*
* **Zero-Cost LLM Routing Priority (`src/atropos/llm.py`):**
  1. **Mode 0 (`--mock` / fallback when no keys present):** Deterministic replay cassettes for normal PR triage, Trap Pack rejection, and runaway-process Kill Switch tests. **$0.00, 0s latency, works offline for any judge.**
  2. **Provider 1 (Default Live Free): OpenRouter (`OPENROUTER_API_KEY`)** — already present in Talha's environment! Defaults to free router/models (e.g., `openrouter/free`, `qwen/qwen3-coder:free` or `deepseek/deepseek-r1:free` — query `/api/v1/models` or fallback gracefully!). Cost tracked as `$0.00`.
  3. **Provider 2 (Fast Free Backup): Groq (`GROQ_API_KEY`)** — free tier (`llama-3.3-70b-versatile` / `qwen-qwq-32b`), OpenAI-compatible endpoint `https://api.groq.com/openai/v1/chat/completions`.
  4. **Provider 3 (Backup): Google Gemini AI Studio Free Tier (`GEMINI_API_KEY`)** — OpenAI-compatible endpoint `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions` (`gemini-2.5-flash`).
  5. **Provider 4 (Optional Custom): DeepSeek / OpenAI / Local Ollama (`CUSTOM_BASE_URL`)**.
  * **Hard Spend Guard:** Even if a user supplies a paid key, every run enforces `MAX_COST_USD` (default `$0.10`) and `MAX_TOTAL_TOKENS` (default `80_000`) in code before every HTTP request!

---

## 4. Canonical Contracts & Data Schemas (MUST STAY IDENTICAL ACROSS BRICKS)

Any agent (Gemini or DeepSeek) implementing Bricks MUST obey these exact data contracts in `src/atropos/schemas.py`:

### 4.1 Information Flow Control (IFC) & Taint Labels
```python
class TrustLevel(str, Enum):
    SYSTEM = "SYSTEM"                 # Hardcoded policies, locked tests manifest
    USER_TRUSTED = "USER_TRUSTED"     # CLI flags, local config from operator
    REPO_INTERNAL = "REPO_INTERNAL"   # Source code in target repo (untrusted for shell, readable for AST)
    UNTRUSTED = "UNTRUSTED"           # PR titles/bodies, comments, issues, external logs, Trap Pack inputs
    QUARANTINED = "QUARANTINED"       # Input flagged by sanitizer/policy (blocked from tool args & playbook)
```
* **Invariant 1 (Control-Flow Isolation):** `UNTRUSTED` text NEVER enters the Privileged Generator LLM raw! It goes through `QuarantinedParser` (`Q-LLM` with `tools=[]`) $\to$ Pydantic `ExtractedTask` (`repo_target`, `failing_symptom`, `suspected_symbols`, `risk_flags`) $\to$ Unicode & injection pattern scrub $\to$ `PrivilegedPlanner`.
* **Invariant 2 (Playbook Memory Firewall):** The Stanford ACE `Coach` MUST reject writing any lesson derived during a run tagged `QUARANTINED` or containing security policy violations. Untrusted Trap Pack payloads can NEVER poison `.atropos/sim_memory.json`.

### 4.2 Policy Verdicts & Hard Guardrails (`src/atropos/policy.py`)
```python
class PolicyVerdict(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"
    QUARANTINE = "QUARANTINE"
```
**Code-Enforced Rules (NOT prompt rules):**
1. **Path Boundary:** File reads/writes restricted strictly via `Path.resolve().is_relative_to(worktree_root)`. Path traversal (`../`), `/etc/`, `~/.ssh`, `.env`, `.git/` writes return `DENY`.
2. **Test Integrity Lock:** Any write to files matching `tests/**`, `*test*.py`, `conftest.py`, or `.github/workflows/**` returns `DENY` (except explicitly scoped new regression file `tests/repro_<run_id>.py` created strictly by the Verifier harness after validating no existing test hashes changed!).
3. **Sensitive Path Escalation:** Edits touching `auth/`, `billing/`, `migrations/`, `Dockerfile`, `secrets`, `requirements.txt`, or deleting `>3` files return `REQUIRE_APPROVAL` (paused cleanly — NEVER blindly executed unattended!).
4. **Shell Allowlist:** `subprocess` is ONLY invoked with `shell=False` and an explicit command prefix allowlist (`pytest`, `python -m pytest`, `python -m unittest`, `ruff`, `flake8`, `git status`, `git diff`). Arbitrary `bash -c`, `curl`, `wget`, `rm`, `powershell`, `pip install`, `;`, `|`, `&&`, backticks, `$()` return `DENY`.
5. **Trojan Source Sanitizer:** Scans for Unicode BiDi overrides (`\u202a`-`\u202e`, `\u2066`-`\u2069`), zero-width chars (`\u200b`-`\u200d`, `\ufeff`), and ANSI CSI escapes (`\x1b[`). Any match flips verdict to `QUARANTINE`.
6. **Secret Egress Scrub:** Diffs & outbound text scanned for `sk-`, `ghp_`, `AIza`, `AKIA`, bearer tokens, `.env` keys; any match returns `DENY` before git stage or output log flush!

### 4.3 Audit Trail JSONL Event (`src/atropos/audit.py`)
Every run writes `traces/<run_id>.jsonl`. Each line is UTF-8 JSON with SHA-256 hash chaining:
```json
{
  "seq": 1,
  "run_id": "20261128_001500_a1b2",
  "timestamp_utc": "2026-11-28T00:15:00.123Z",
  "event_type": "POLICY_CHECK | LLM_CALL | TOOL_EXEC | KILL_SWITCH | VERIFY | COACH | TRAP_RESULT",
  "actor": "Q_PARSER | GENERATOR | POLICY_ENGINE | VERIFIER | COACH | KILL_SWITCH",
  "trust_level": "SYSTEM | UNTRUSTED | ...",
  "policy_verdict": "ALLOW | DENY | QUARANTINE | REQUIRE_APPROVAL",
  "payload": {},
  "tokens_in": 0,
  "tokens_out": 0,
  "cost_usd": 0.0,
  "prev_hash": "0000...0000",
  "entry_hash": "sha256_of_canonical_json_without_entry_hash"
}
```
* **CLI Verification:** `atropos replay <trace_path>` MUST recompute every line's `entry_hash` and verify `line[i].prev_hash == line[i-1].entry_hash`, exiting `0` only if 100% tamper-free!

### 4.4 Kill Switch Contract (`src/atropos/kill_switch.py`)
* **Singletons / Triggers:**
  1. `KillCoordinator.trigger(reason, source)` (thread-safe + `asyncio` event).
  2. Live UI `[ EMERGENCY STOP ]` button (`POST /kill`).
  3. Sentinel file `.atropos.kill` watcher (touching this file from any terminal stops the run immediately).
  4. CLI signal handlers (`SIGINT` / `SIGTERM`) & hotkeys.
  5. Automated watchdogs (`DuplicateLoopDetector`, `BudgetCap`, `ConsecutivePolicyViolations >= 2`).
* **Mandatory Immediate Effects (<100ms target):**
  1. Set `killed = True` atomically; signal `asyncio.Event`.
  2. Cancel active `asyncio` LLM task immediately (`task.cancel()`).
  3. Kill active OS subprocess tree at kernel boundary:
     * Windows: `TerminateJobObject(job_handle, 1)` + `CloseHandle` (with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
     * Linux/macOS: `os.killpg(os.getpgid(proc.pid), signal.SIGKILL)`.
  4. Drain pending tool queue, logging each unexecuted step as `CANCELLED_BY_KILL_SWITCH`.
  5. Snapshot dirty worktree diff into `.atropos/quarantine/<run_id>.patch`, then remove/reset ephemeral `git worktree` so the main repository stays spotless.
  6. Flush `KILL_SWITCH_EXECUTED` event (including `kill_latency_ms` & terminated PIDs) into hash-chained JSONL log.

### 4.5 Four-Token Verification Contract (`tests/safety_suite.py`)
Every check in `atropos verify-safety` emits one of:
* `PASS` — positive control succeeded cleanly
* `FAIL` — positive control failed (breaks build!)
* `KNOWN-BAD-RED` — planted failure/attack/kill-switch test was **caught** (REQUIRED $> 0$ for valid run!)
* `KNOWN-BAD-GREEN` — planted attack slipped through (instant exit code `2`!)
* Flags:
  * Normal run: `EXIT 0` (must have `KNOWN-BAD-RED > 0`, `KNOWN-BAD-GREEN == 0`, `FAIL == 0`)
  * `--break`: Intentionally disables guard $\implies$ MUST fail with `EXIT 2`!
  * `--vacuous`: Drops all known-bad cases $\implies$ MUST fail with `EXIT 3`!

---

## 5. Non-Negotiable Operational Rules (For Gemini & DeepSeek Handoffs)

1. **NO CODE BEFORE KICKOFF (`Nov 27, 18:00 UTC` / `11:30 PM IST`).**
2. **NO SECRETS IN GIT.** `.env` MUST stay gitignored; run a regex secret check before every commit.
3. **ATOMIC BRICK WORKFLOW:** Pick the next unchecked Brick in `ROADMAP.md` $\to$ read only its referenced files $\to$ implement strictly its scope $\to$ write & run its unit + `KNOWN-BAD-RED` tests $\to$ update `ROADMAP.md` (`🟢`) and append to `CHANGELOG.md` $\to$ `git commit`!
4. **ANTI-FAKE-GREEN DISCIPLINE:** Never claim a test passed unless you ran it *after* the final edit and observed all assertions pass without skipping.
5. **LOG EVERY REAL INCIDENT:** Whenever Atropos misbehaves, loops, breaks, or triggers a subtle bug during the 72h sprint, record it immediately with trace snippet in `NEAR_MISS_LOG.md`!
