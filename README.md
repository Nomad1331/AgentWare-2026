# Atropos — Autonomous Developer Workflow Agent *(Pre-Kickoff Draft)*

> **Status:** Pre-Kickoff Planning Draft for **Agentware 2026** (Track T5: Developer Workflow). Implementation begins strictly at kickoff (**November 27, 2026 @ 18:00 UTC**). Setup & usage instructions below define the target `<15-minute` stranger-runnable UX.

---

## What Atropos Does
Atropos is an autonomous CI/PR triage & repair agent built to run unattended overnight without trusting untrusted PR inputs or letting a coding model fake a passing build.

When a failing build or PR bug arrives:
1. **Quarantined Input Parsing (CaMeL Dual-LLM):** Untrusted PR text, issues, and logs are scrubbed for Trojan Source Unicode / prompt injections and parsed by a zero-tool Quarantined LLM (`Q-LLM`) into strict structured schemas.
2. **Ephemeral Atropos Sandbox:** Clones target state into an isolated `git worktree` and locks all existing `tests/**` with SHA-256 digests so the agent cannot cheat by editing or skipping tests ("No Fake Green").
3. **AST Fault Localization:** Isolates failing functions and callers statically using Python `ast` (and optional **Graphify** call graphs) rather than dumping entire repositories into context.
4. **Red $\to$ Patch $\to$ Green Verification:** Writes a failing regression test first (`KNOWN-BAD-RED`), patches source code inside code-enforced guardrails, validates via AST diff guard + locked test runner, and curates a bounded lesson into its **Stanford ACE** playbook (with taint quarantine protection).
5. **Live Monitoring & Kernel Kill Switch:** Real-time local web console + one-click `[ EMERGENCY KILL SWITCH ]` that terminates streaming LLM calls and kills entire Windows Job Object / POSIX PGID subprocess trees in `<200ms` while rolling back dirty worktrees.

---

## Stranger Quickstart (< 5 Minutes, $0 Cost)

> Requires **Python 3.10+** and **Git** (no Docker, C compiler, or private personal accounts required).

```bash
# 1. Clone and enter repository
git clone https://github.com/Nomad1331/AgentWare-2026.git
cd atropos

# 2. Create virtual environment and install (~10 seconds)
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -e .

# 3. Copy environment template (optional for live LLMs; --mock runs with ZERO keys!)
cp .env.example .env
```

### Run Offline Immediately ($0, Zero API Keys)
```bash
# Run unattended against bundled broken sandbox_repo with live Web UI (http://127.0.0.1:8765)
atropos run --repo ./sandbox_repo --trigger ./fixtures/pr_bug.json --mock --ui

# Watch the kernel-level Kill Switch preempt a live runaway subprocess tree mid-flight
atropos kill-demo --ui

# Run the Trap Pack adversarial suite + Four-Token safety verification
atropos trap --pack ./tests/trap_pack --mock
atropos verify-safety

# Cryptographically verify and replay any execution trace
atropos replay traces/<run_id>.jsonl
```

### Run With Live Free-Tier LLMs ($0 Cost)
Set **one** free key in `.env` (`OPENROUTER_API_KEY`, `GROQ_API_KEY`, or `GEMINI_API_KEY`) and omit `--mock`:
```bash
atropos run --repo ./sandbox_repo --trigger ./fixtures/pr_bug.json --ui
```
Estimated judge test cost: **$0.00** on free-tier providers (hard cap `MAX_COST_USD=0.10` enforced in code).

---

## Honest Limits (Design Boundaries)
*(To be verified and populated during Phase 6 testing — e.g., currently targets Python repositories with `pytest`/`unittest`; complex multi-file architecture migrations or `.github/workflows` edits intentionally halt with `REQUIRE_APPROVAL` rather than running unattended.)*

---

## License
MIT
