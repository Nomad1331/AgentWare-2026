# Changelog — Atropos (Agentware 2026)

> All dates/times UTC and IST. Entries MUST be appended after completing each Brick, reporting ONLY directly observed test outputs and file paths (per Verification Integrity).
>
> **Strict Rule:** Zero project code written or committed prior to **November 27, 2026 @ 18:00 UTC (11:30 PM IST)**.

---

## [0.3.0] - 2026-11-27 18:36 UTC (Phase 2 Complete: Bricks 04–07 — Kernel Kill Switch, Forge Sandbox, Policy Engine & AST Integrity)
### Added / Changed
- **Brick 04 (`src/atropos/kill_switch.py`, `tests/test_kill_switch.py`):** Implemented cross-platform `ProcessTreeSandbox` (Windows `ctypes` Win32 Job Objects with `JobObjectExtendedLimitInformation=9` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`; POSIX `start_new_session=True` + `os.killpg SIGKILL`) and `KillCoordinator` with 20ms polling, async task cancellation, `.atropos.kill` sentinel trigger, duplicate-loop (`>=3`) & consecutive-violation (`>=2`) watchdogs, queued tool cancellation logging, and rollback hook execution.
- **Brick 05 (`src/atropos/sandbox.py`, `tests/test_sandbox.py`):** Implemented `WorktreeSandbox` supporting both standalone native `git worktree` and subdirectory snapshot isolation, preserving original repos cleanly while exporting `.atropos/quarantine/<run_id>.patch` forensic diffs and `commit_verified_patch()`.
- **Brick 06 (`src/atropos/policy.py`, `tests/test_policy_and_taint.py`):** Implemented `sanitize_untrusted_text()` (Unicode BiDi/zero-width Trojan Source, ANSI escapes, injection rules) and `PolicyEngine` enforcing path sandboxing, secret-in-diff scanning, test/CI locks (`DENY`), nested sensitive path escalation (`REQUIRE_APPROVAL` for `auth/`, `migrations/`, `requirements.txt`), and `shell=False` allowlisted command execution (`pytest`, `-m unittest`, `ruff`, read-only `git`).
- **Brick 07 (`src/atropos/integrity.py`, `tests/test_integrity_guard.py`):** Implemented `capture_test_manifest()`, `verify_test_manifest()`, `ast_check_source_patch()`, and `ast_check_repro_test()` blocking assertion deletions, `except: pass`, `eval`/`os.system`, `@pytest.mark.skip`, and vacuous `assert True` reproduction tests.
### Verified (Observed After Final Edit)
- Command run: `pytest -v` in `I:\Career\AgentWare`.
- **20 passed in 3.95s** (0 failures, 0 skips), including live Windows child process tree termination check against OS `tasklist` (`kill_latency_ms < 500ms`), sentinel/watchdog halts, Trojan Source BiDi quarantine, test-tamper manifest rejection, and AST fake-green checks.
### Next Brick to Execute
- **Phase 3, `Brick 08: Zero-Cost Async LLM Router & Deterministic Mock Cassettes (src/atropos/llm.py, src/atropos/cassettes.py, tests/test_llm_router.py)`**.

---

## [0.2.0] - 2026-11-27 18:23 UTC (Phase 1 Complete: Bricks 02 & 03)
### Added / Changed
- Added `APIs.txt` and `*secrets*` to `.gitignore` and extended `.env.example` with empty placeholders for optional partner integrations (`KEENABLE_API_KEY`, `ONBUZZ_API_KEY`, `SOLARI_API_KEY`, `AKTA_API_KEY`).
- Implemented **Brick 02**: `src/atropos/schemas.py` (`TrustLevel`, `PolicyVerdict`, `EventType`, `ActorRole`, `VerifyToken`, `RunPhase`, `ExtractedTask` with unsafe path/symbol validation, `AuditEvent` with SHA-256 hex check, `SIMEntry` with taint memory firewall, `PatchProposal`, `RunSummary`) and `src/atropos/config.py` (`AtroposConfig` with bounded safety limits and redacted `to_safe_dict()`).
- Implemented **Brick 03**: `src/atropos/audit.py` (`AuditLogger` with thread-safe append-only JSONL, automatic secret redaction, `os.fsync()` on critical verdicts/events, live subscriber hooks, `load_audit_events()`, and `verify_audit_chain()`).
- Created `tests/test_schemas_config.py` and `tests/test_audit_chain.py`.
### Verified (Observed After Final Edit)
- Command run: `pytest -v` in `I:\Career\AgentWare`.
- Positive Controls (`PASS`): `test_pass_valid_schemas_and_config`, `test_pass_audit_chain_and_secret_redaction`.
- Known-Bad Controls (`KNOWN-BAD-RED`): 6 tests caught negative bounds, traversal/injection paths, poisoned SIM memory, bad hashes, 1-char trace tampering, deleted middle trace lines, and empty vacuous traces — **8 passed in 0.33s**.
### Next Brick to Execute
- **Phase 2, `Brick 04: Kernel-Level OS Kill Switch Coordinator (src/atropos/kill_switch.py, tests/test_kill_switch.py)`**.

---

## [0.1.0] - 2026-11-27 18:08 UTC (Brick 01: Atropos Rebrand, Git Bootstrap & Google SIM Research)
### Added / Changed
- Rebranded project from DryDock to **Atropos** (`atropos`, Greek Fate who cuts runaway threads and remains "unturnable" against Trap Pack prompt injections) targeting `https://github.com/Nomad1331/AgentWare-2026`.
- Integrated Google's Nov 2026 Continual Recursive Self-Improvement / **Self-Improvement Memory (`SIM`, arXiv:2611.18856)** research (`YouTube: YOsQULgqgNA`) into `RESEARCH_AND_DEFENSES.md`, `PROJECT_CONTEXT.md`, and Brick 12 (`sim_memory.py` replacing flat `playbook.py`).
- Initialized Git repository on `main` strictly post-kickoff (`> 18:00 UTC`) with `origin` pointed at `https://github.com/Nomad1331/AgentWare-2026.git`.
- Created package bootstrap files: `LICENSE` (MIT), `.gitignore`, `.env.example` (zero secrets), `.agentware.toml`, `requirements.txt`, `pyproject.toml`, `src/atropos/__init__.py`.
### Verified (Observed Output)
- `pip install -e ".[dev]"` succeeded (`EXIT 0`).
- `python -c "import atropos, pytest"` printed: `VERIFIED import atropos version= 0.1.0 pytest= 9.2.0`.
- `git status -s` verified zero `.env` or secret files staged.
### Next Brick to Execute
- `Brick 02: Canonical Schemas & Configuration (src/atropos/schemas.py, src/atropos/config.py)`.

---

## [0.0.0] - 2026-11-27 (Pre-Kickoff Planning Only)
### Added
- Completed primary research into `agentware-brief.md` (tracks, 5-point weighted rubric, +4 safety bonus, Best Kill Switch, The Near Miss, Trap Pack, 30 confirmed judges, partner perks) and `LippInc/claude-operating-rules` (`SKILL.md`, `CALIBRATION.md`, `MECHANISMS.md`, `examples/example_suite.py`), plus Stanford CS329A / ACE (`Generator–Verifier–Coach`), DeepMind CaMeL, Microsoft Fides, Trojan Source, Fake-Green test tampering, AutoCodeRover AST fault localization, and Windows Job Objects / POSIX PGID process isolation.
- Created pre-kickoff planning documents in `I:\Career\AgentWare\`:
  - `RESEARCH_AND_DEFENSES.md`
  - `PROJECT_CONTEXT.md`
  - `ROADMAP.md`
  - `CHANGELOG.md`
  - `AGENT.md`
  - `SAFETY.md`
  - `README.md`
  - `PRE_KICKOFF_CHECKLIST.md`
  - `NEAR_MISS_LOG.md`
### Status
- **Code Written:** None (strictly respecting pre-kickoff rule).
- **Next Brick to Execute (At Kickoff: Nov 27, 18:00 UTC / 11:30 PM IST):** `Brick 01: Git Initialization, Package Config & Manifest Files`.

---

<!--
=== HANDOFF ENTRY TEMPLATE FOR BRICK COMPLETIONS ===

## [0.X.0] - YYYY-MM-DD (Brick XX: <Name>)
### Added / Changed
- <Exact file paths created or modified>
- <Key behavioral decisions / deviations from PROJECT_CONTEXT.md if any>
### Verified (Must be run AFTER final edit)
- Command run: `<exact pytest / atropos command>`
- Positive Controls (`PASS`): <N>/<N> passed
- Known-Bad Controls (`KNOWN-BAD-RED`): <M>/<M> caught red (name exact cases)
- Self-Sabotage Check (`--break` / `--vacuous`, if applicable): <exit code>
### Next Brick to Execute
- `Brick XX+1: <Name>` (and any blocker or note for next agent)
-->
