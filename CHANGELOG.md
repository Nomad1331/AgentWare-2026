# Changelog — Atropos (Agentware 2026)

> All dates/times UTC and IST. Entries MUST be appended after completing each Brick, reporting ONLY directly observed test outputs and file paths (per Verification Integrity).
>
> **Strict Rule:** Zero project code written or committed prior to **November 27, 2026 @ 18:00 UTC (11:30 PM IST)**.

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
