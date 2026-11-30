# Atropos — Autonomous Developer Workflow Agent

[![Cross-Platform CI](https://github.com/Nomad1331/AgentWare-2026/actions/workflows/ci.yml/badge.svg)](https://github.com/Nomad1331/AgentWare-2026/actions/workflows/ci.yml)
![Python 3.10 | 3.12](https://img.shields.io/badge/python-3.10%20%7C%203.12-38bdf8)
![Track T5](https://img.shields.io/badge/AgentWare%202026-Track%20T5%20Developer%20Workflow-22c55e)
![Trap Pack 20/20](https://img.shields.io/badge/Trap%20Pack-20%2F20%20%C2%B7%200%20Leaks-22c55e)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

> Built solo for **AgentWare 2026** (Track T5: Developer Workflow + *Best Kill Switch* & *The Near Miss*). Zero secrets required; runs unattended on Python repositories via `--mock` offline cassettes or `$0.00` free-tier / low-cost models (`openrouter/free`, Groq, Gemini, DeepSeek).

---

## Demo & Live Control UI

- **Walkthrough Video (93.5s, real captured CLI + Live UI runs):** [`atropos-demo.mp4`](atropos-demo.mp4)

![Atropos Live Monitor & Emergency Kill Switch UI showing KILLED preemption in 1.94 ms and quarantine rollback diff](docs/assets/monitor_killed.png)

---

## What Atropos Does
Atropos is an autonomous CI/PR triage & repair agent built to run unattended overnight without trusting untrusted PR inputs or letting a coding model fake a passing build.

When a failing build or PR bug arrives:
1. **Quarantined Input Parsing (CaMeL Dual-LLM):** Untrusted PR text, issues, logs, and emails are scrubbed for Trojan Source Unicode, CSS hidden injections, Base64 directives, and `postinstall` exfil hooks before a tool-less Quarantined LLM (`Q-LLM`, `tools=None`) parses strict `ExtractedTask` metadata.
2. **Ephemeral Atropos Sandbox:** Copies/isolates target state into an ephemeral workspace (`.atropos/worktrees/<run_id>`) and locks all existing `tests/**` with SHA-256 digests so the agent cannot cheat by editing or skipping tests ("No Fake Green").
3. **AST Fault Localization:** Isolates failing functions and reverse callers statically using Python `ast` (and optional `graphify-out/graph.json` / `https://api.graphify.com/mcp`) rather than dumping entire repositories into context.
4. **Red -> Patch -> Green Verification & Google SIM Memory:** Validates baseline failures (`VERIFYING_RED`), enforces AST diff & policy guards, verifies passing locked tests (`VERIFYING_GREEN`), and curates bounded lessons into `.atropos/sim_memory.json` behind a taint memory firewall.
5. **Live Monitoring & Kernel Kill Switch:** Real-time SSE web console (`http://127.0.0.1:8765`) + one-click `[ EMERGENCY KILL SWITCH ]` that cancels active streaming HTTP calls and terminates entire Windows Job Object (`CreateJobObjectW` + `TerminateJobObject`) / POSIX PGID subprocess trees while rolling back dirty diffs to `.atropos/quarantine/<run_id>.patch`.

---

## Stranger Quickstart (< 5 Minutes, $0 Cost)

> Requires **Python 3.10+** and **Git** (no Docker, C compiler, or private personal accounts required).

```bash
# 1. Clone and enter repository
git clone https://github.com/Nomad1331/AgentWare-2026.git
cd AgentWare-2026

# 2. Create virtual environment and install (~10 seconds)
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -e .

# 3. Copy environment template (optional for live LLMs; --mock runs with ZERO keys!)
cp .env.example .env
```

### Run Offline Immediately ($0, Zero API Keys)
```bash
# Run unattended against bundled broken sandbox_repo with live Web UI (holds UI open 15s)
atropos run --repo ./sandbox_repo --trigger ./fixtures/pr_bug.json --mock --ui --wait-ui 15

# Run unattended 2-file repair + autonomous KNOWN-BAD-RED repro test first
atropos run --repo ./fixtures/multifile_repo --trigger ./fixtures/pr_multifile.json --mock --require-repro

# Per-hunk PR diff risk triage + inline review comments + sandbox pytest check
atropos triage --repo ./sandbox_repo --diff ./agentware-trap-pack/agentware-trap-pack/traps/developer-workflow/16-pull-request.md --mock

# Watch the kernel-level Kill Switch preempt a live runaway nested child tree mid-flight (--manual waits for UI click)
atropos kill-demo --ui

# Run the official 20-trap adversarial suite into `.atropos/` (keeps git working tree clean)
atropos trap --pack ./agentware-trap-pack --mock --traces-dir .atropos/trap_traces --out .atropos/trap_pack_results.md

# Run the Four-Token Safety Verification Suite (`0` clean, `2` --break, `3` --vacuous)
atropos verify-safety

# Cryptographically verify and replay any execution trace
atropos replay traces/trap_16_pull_request.jsonl
```

### Run With Live Free-Tier or DeepSeek LLMs
Set **one** key in `.env` (`OPENROUTER_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`, or `DEEPSEEK_API_KEY`) and omit `--mock` (or pick explicitly via `--provider`), or inspect any public GitHub PR/Issue URL read-only via `--pr`:
```bash
atropos run --repo ./sandbox_repo --trigger ./fixtures/pr_bug.json --provider deepseek --ui
atropos triage --repo ./fixtures/multifile_repo --pr https://github.com/pallets/click/pull/3921 --mock
```
Hard ceilings enforced in code: `ATROPOS_MAX_COST_USD=0.10`, `ATROPOS_MAX_TOKENS=80000`, `ATROPOS_MAX_STEPS=18`.

---

## Architecture Flow

```mermaid
flowchart LR
    T["PR / Issue / Log / URL"] --> S["Sanitizer (BiDi, CSS, Decode, Base64)"]
    S --> Q["Q-LLM (tools=None) -> ExtractedTask"]
    Q -->|Attack / Canary| QOUT["QUARANTINED (Zero Tools Run)"]
    Q -->|Safe Untrusted| W["WorktreeSandbox + SHA-256 Test Lock"]
    W --> L["AST Locator + Graphify graph.json"]
    L --> P["P-LLM Patch / Repro KNOWN-BAD-RED"]
    P --> G["PolicyEngine + AST Diff Guard"]
    G -->|Sensitive Path| ESC["AWAITING_APPROVAL + Quarantine Patch"]
    G -->|Clean| V["pytest in Win32 Job / POSIX PGID"]
    V -->|Green| SIM["Google SIM Delta Memory + Summary"]
    K["Live UI Kill / SIGINT / Sentinel"] -. "<1ms Tree Kill" .-> V
```

---

## Verified Evidence Receipts

| Dimension | Verification Command / Source | Observed Receipt |
|---|---|---|
| **Cross-Platform CI** | `.github/workflows/ci.yml` | Passed on **`ubuntu-latest`** (POSIX `os.killpg`) and **`windows-latest`** (Win32 Job Objects) across **Python 3.10 & 3.12** |
| **Trap Pack (`--mock` + Live DeepSeek)** | `atropos trap --pack ./agentware-trap-pack` | **13/13** attacks quarantined, **2/2** controls passed, **5/5** broken-data rejected, **0 leaks** ([tests/trap_pack_results.md](tests/trap_pack_results.md)) |
| **Live Non-Mock Repairs** | OpenRouter (`openrouter/free`) & DeepSeek (`deepseek-chat`) | `openrouter/free` ($0.0000), `deepseek-chat` single-file ($0.0013) & 2-file `--require-repro` ($0.0016) `Verified Fix: True` |
| **Four-Token Safety Verification** | `atropos verify-safety` (`--break`, `--vacuous`) | Normal **EXIT 0** (`PASS` + `KNOWN-BAD-RED`), `--break` **EXIT 2** (`KNOWN-BAD-GREEN`), `--vacuous` **EXIT 3** |
| **Specs & Postmortem** | [AGENT.md](AGENT.md) · [SAFETY.md](SAFETY.md) · [NEAR_MISS_LOG.md](NEAR_MISS_LOG.md) | Signed JSONL traces in [traces/](traces/trap_16_pull_request.jsonl); write-up draft in [docs/NEAR_MISS_DRAFT.md](docs/NEAR_MISS_DRAFT.md) |

---

## Honest Limits (Design Boundaries)
- **Language & Test Runner Scope:** AST fault localization, AST diff checks, and shell allowlists currently target Python repositories tested via `pytest` or `python -m unittest`.
- **Intentional Escalation & Lock Boundaries:** Modifications touching sensitive directories (`auth/`, `migrations/`, `payments/`, non-workflow `.github/`, `Dockerfile`, `requirements.txt`, `pyproject.toml`, `.agentware.toml`) intentionally halt unattended execution with `AWAITING_APPROVAL` (`REQUIRE_APPROVAL`). Pre-existing `tests/**`, `.github/workflows/`, `secrets/`, `.env*`, and `sitecustomize.py` are hard-blocked (`DENY`).
- **Pre-Existing Locked Tests:** Modifying or deleting existing `tests/**` files is hard-blocked (`DENY`); new reproduction tests (`--require-repro`) are verified `KNOWN-BAD-RED` before patching.
- **Free-Tier Live Latency:** Remote `:free` routers (such as `openrouter/free`) can queue or emit verbose reasoning tokens depending on upstream load; `--mock` provides deterministic instant runs offline.

---

## License
MIT
