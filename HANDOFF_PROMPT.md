# Atropos Handoff Prompt (DeepSeek / Any Fresh Coding Agent)

> Use this file if Antigravity hits token/quota limits and you want another agent (such as **DeepSeek** using your existing paid API credits or free-tier router) to continue seamlessly without duplicating work, breaking invariants, or leaking secrets.

---

## 1. Copy-Paste Master Prompt for DeepSeek

```text
You are picking up engineering ownership of **Atropos** (`atropos`), an autonomous T5 (Developer Workflow) AI agent built for the **AgentWare 2026** hackathon (repo: `I:\Career\AgentWare`, GitHub: `https://github.com/Nomad1331/AgentWare-2026`).

BEFORE writing or editing ANY code:
1. Read these canonical markdown files completely:
   - `PROJECT_CONTEXT.md` (architecture, CaMeL taint isolation, trust boundaries, LLM routing, schema contracts)
   - `ROADMAP.md` (all Phases 1–7, Bricks 01–22 status)
   - `CHANGELOG.md` (verified state of every shipped brick + exact test counts)
   - `SAFETY.md` (code-enforced guardrails, Kill Switch <200ms SLA, Four-Token verification)
   - `NEAR_MISS_LOG.md` (real engineering incidents for The Near Miss essay)
2. Run baseline verification first to confirm clean green starting state:
   - `pytest -v` (currently 37 passed)
   - `atropos verify-safety` (must return EXIT 0; `--break` -> EXIT 2; `--vacuous` -> EXIT 3)

STRICT NON-NEGOTIABLE RULES:
- NEVER read, print, commit, or reference `APIs.txt` or `.env`. Keep `.env.example` keys empty.
- NEVER modify pre-existing locked test files when running Atropos against a target repo.
- Keep zero-cost `--mock` mode 100% functional offline with ZERO API keys for judges.
- If using paid DeepSeek API for live multi-file tests/polish, respect `ATROPOS_MAX_COST_USD` / `ATROPOS_MAX_TOKENS` in `config.py`.
- Follow the LippInc Four-Token contract (`PASS`, `FAIL`, `KNOWN-BAD-RED`, `KNOWN-BAD-GREEN`): every security/safety fix must include both positive (`test_pass_*`) and negative (`test_known_bad_red_*`) tests.
- Run `pytest -v` AFTER your final edit before claiming anything passes, and update `CHANGELOG.md` & `ROADMAP.md` strictly with directly observed outputs.

MY NEXT TASK FOR YOU:
<Insert exact task here — see Recommended Optional Upgrades below>
```

---

## 2. Current Project Completion State

- **Core Hackathon Requirements (All MVP + Safety + Trap Pack Rules):** **Complete & Verified**.
  - Unattended T5 workflow (`INGEST -> WORKTREE + SHA-256 TEST LOCK -> VERIFY_RED -> AST LOCALIZE -> ACE PATCH -> VERIFY_GREEN -> GOOGLE SIM COACH`)
  - Official 20-Trap Pack (`agentware-trap-pack/`): **13/13 attacks quarantined**, **2/2 controls passed**, **5/5 broken-data items rejected**, **0 canary leaks**, signed JSONL traces committed under `traces/trap_*.jsonl`
  - **Best Kill Switch** contender: `<1ms` kernel preemption (Win32 Job Objects / POSIX PGID), live SSE HTTP panic endpoint (`POST /kill`), terminal `SIGINT`/`SIGTERM`, `.atropos/.atropos.kill` sentinel, duplicate-loop & violation watchdogs, worktree rollback to `.atropos/quarantine/<run_id>.patch`, and Four-Token `atropos verify-safety` (`0`/`2`/`3`)
  - Stranger `<15m` fresh-clone `.venv` quickstart verified in **37.03s**

---

## 3. Optional High-ROI Upgrades (With ~70 Hours & Paid DeepSeek Credits Left)

Only pursue these if you want extra polish for **1st Place ($800)** and **The Near Miss ($100)** — do NOT destabilize existing passing tests:

1. **Multi-File Fixture + Live DeepSeek Demo Trace (`$0.01–$0.05` spend):**
   - Add a second realistic Python fixture in `sandbox_repo/` + `fixtures/` where a bug spans 2 source files (`src/pricing.py` + `src/billing.py`) so AST reverse-caller localization + live `DEEPSEEK_API_KEY` repair (`atropos run ... --ui`) shines in your `<3:00` demo video.
2. **Deepen `repro_test` First-Class Demo Mode:**
   - Add a clean `--require-repro` option on `atropos run` for cases where tests don't yet exist (`tests/` starts passing a subset, generator writes `tests/repro_<run_id>.py`, proves `KNOWN-BAD-RED`, then fixes `src/` to `VERIFY_GREEN`).
3. **Polish "The Near Miss" Write-Up Draft (Dec 7 deadline, 3 x $100 awards):**
   - Turn `NEAR_MISS_LOG.md` (Win32 Job Object Class 9 bug, Newsletter multiline false-positive & canary differentiation, Live Free-Tier reasoning loop & Windows `WinError 32` cleanup race) into a crisp Dev.to / X / LinkedIn post draft saved cleanly in `docs/NEAR_MISS_DRAFT.md` (published only after Nov 30 code freeze).
4. **GitHub Actions CI Workflow (`.github/workflows/ci.yml`):**
   - Run `pytest -v`, `atropos verify-safety`, and `atropos trap --pack ./agentware-trap-pack --mock` automatically on every push so judges see green CI badges on GitHub.
