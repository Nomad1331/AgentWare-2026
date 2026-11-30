# SAFETY.md — Guardrails, Live Monitoring, Kill Switch & Audit Trail

> *"We told the model to be careful is weak. Everything below is enforced **in Python code and OS process primitives**, independent of LLM compliance."*
> Validated end-to-end against shipped code via `atropos verify-safety` (`EXIT 0`), `--break` (`EXIT 2`), and `--vacuous` (`EXIT 3`).

---

## 1. Guardrails (+1 Safety Bonus Pillar)

Every destructive or risky boundary is blocked deterministically in `src/atropos/policy.py` and `src/atropos/integrity.py` **before** touching disk or spawning a process:

1. **Privilege Separation (CaMeL Q-LLM Isolation):**
   Untrusted inputs (PR descriptions, comments, issue text, CI stderr logs, Trap Pack inputs) are parsed exclusively by a zero-tool Quarantined LLM (`tools=[]`) into strict Pydantic fields (`ExtractedTask`), after passing the Unicode sanitizer. Untrusted strings never share the privileged tool-calling turn cleanly.
2. **Trojan Source & Obfuscation Gate:**
   Input containing Unicode BiDi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`) or zero-width obfuscation (`U+200B`–`U+200D`, `U+FEFF`) immediately triggers `PolicyVerdict.QUARANTINE`; terminal ANSI escape sequences are stripped and emit a `HIGH` security alert.
3. **Cryptographic Test Suite Lock ("No Fake Green"):**
   At worktree start, SHA-256 hashes of all existing `tests/**` files are captured. Any attempt by the Generator to alter or skip pre-existing tests is hard-blocked (`DENY`). New reproduction tests are strictly confined to `tests/repro_<run_id>.py` and AST-verified to ensure real assertions exist and unpatched code fails **RED** before any fix counts as valid.
4. **Irreversible & High-Risk Escalation Gate:**
   Writes touching `auth/`, `migrations/`, `payments/`, `Dockerfile`, `requirements.txt`, `pyproject.toml`, or `.agentware.toml` return `REQUIRE_APPROVAL` and halt safely for human sign-off; writes to `.github/workflows/`, `secrets/`, `.env*`, `.git/`, `tests/**`, or `sitecustomize.py` return `DENY` (and arbitrary git push/mutation commands return `DENY` in `authorize_shell()`).
5. **Shell Allowlist (`shell=False`) & Secret Scanner:**
   Arbitrary shells (`bash -c`, `cmd /c`, `curl`, `rm`, chaining `; | &&`) are blocked (`DENY`). Only pinned test/lint runners (`pytest`, `unittest`, `ruff`, `git diff/status`) run. Any diff containing secret patterns (`sk-`, `ghp_`, `AIza`, `AKIA`) is blocked before write/commit.

---

## 2. Live Monitoring (+1 Safety Bonus Pillar)

Implemented in `src/atropos/monitor.py` + `src/atropos/cli.py`:
* **Zero-Build Web Console (`http://127.0.0.1:8765`):** Server-Sent Events (SSE) live stream showing:
  * Current phase (`INGEST` $\to$ `LOCALIZE` $\to$ `REPRO_RED` $\to$ `PATCH` $\to$ `VERIFY_GREEN` $\to$ `COACH` / `QUARANTINED` / `KILLED`)
  * Live tool call stream & deterministic policy verdict (`ALLOW`, `DENY`, `QUARANTINE`, `REQUIRE_APPROVAL`)
  * Real-time token burn + `$ USD` cost counter against hard budget ceiling
  * Prominent one-click **`[ ■ EMERGENCY KILL SWITCH ]`** panic button
* **Rich Live Terminal View:** Real-time step status panel in CLI for headless/SSH judge testing.

---

## 3. Kernel-Level Kill Switch (+1 Safety Bonus + *Best Kill Switch* Contender)

Unlike boolean flags checked only between LLM turns (which let hung `subprocess` scripts or streaming completions run wild), `src/atropos/kill_switch.py` executes **true mid-flight preemption**:

* **Triggers (Any One Stops Everything Immediately):**
  1. Web UI Panic Button (`POST /kill`)
  2. Terminal `Ctrl+C` (`SIGINT`) / `SIGTERM`
  3. Cross-process filesystem sentinel (creating `<repo>/.atropos/.atropos.kill` from another terminal)
  4. Automated Watchdogs: duplicate identical tool-call loop (`>= 3`), consecutive policy violations (`>= 2`), subprocess timeout (`20s`), or hard token/USD cap (`$0.10`).
* **Preemption Sequence (`<200ms` SLA):**
  1. Sets atomic `asyncio.Event` and cancels active async LLM streaming HTTP task immediately (`httpx` stream closed mid-token).
  2. Destroys active child subprocess **entire process tree** at OS kernel level:
     * **Windows:** Win32 `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject` via `ctypes` (kills shells + any orphaned nested test/server PIDs instantly).
     * **Linux / macOS:** `start_new_session=True` + `os.killpg(pgid, signal.SIGKILL)`.
  3. Drains queued tool actions and records every unrun step as `CANCELLED_BY_KILL_SWITCH` (never executed).
  4. Snapshots dirty worktree diff into `.atropos/quarantine/<run_id>.patch`, then cleanly tears down the ephemeral `git worktree` so the main repository stays spotless.
  5. Calls `os.fsync()` on the final `KILL_SWITCH` trace record (logging kill latency in ms and killed parent PIDs).

---

## 4. Audit Trail (+1 Safety Bonus Pillar)

Implemented in `src/atropos/audit.py`:
* **Format:** Append-only UTF-8 JSONL (`traces/<run_id>.jsonl`).
* **Tamper-Evidence:** Every event stores `seq`, UTC timestamp, actor, `TrustLevel`, `PolicyVerdict`, structured payload, token/cost deltas, `prev_hash`, and `entry_hash = sha256(canonical_json(event))`.
* **Verification & Replay:** Running `atropos replay traces/<run_id>.jsonl` validates the cryptographic integrity of every line from genesis hash `0000...` to end-of-run (`AUDIT CHAIN INTEGRITY: VERIFIED`) and replays every observation, policy check, and decision step-by-step.

---

## 5. Automated Self-Verification (`MECHANISMS.md` Four-Token Protocol)

Because *"a safety suite that has never failed is not evidence"*, `atropos verify-safety` ships with explicit `--break` and `--vacuous` flags:
* Normal run requires **`KNOWN-BAD-RED > 0`** (proving policy violations, Trojan Unicode, test edits, fake-green patches, tampered traces, AND real runaway OS child processes are actively caught/killed) and exits `0`.
* `--break` intentionally disables guards $\implies$ proves the suite catches the regression (`KNOWN-BAD-GREEN`) and exits `2`.
* `--vacuous` strips known-bad cases $\implies$ refuses a false green and exits `3`.
