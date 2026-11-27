# The Near Miss Log — Atropos Incident & Close-Call Tracker

> Purpose: Capture real debugging scares, near-rogue agent runs, guardrail bypass attempts, and Trap Pack discoveries *as they happen* during the 72-hour build (Nov 27–30, 2026). This feeds our **The Near Miss** write-up side quest (3 × $100 awards, deadline **Dec 7, 18:00 UTC**).

---

## Template Entry
```markdown
### Incident #N — [Date/Time IST] — <Short Punchy Title>
- **Brick / Phase:** Brick XX
- **What Triggered It:** <Exact input / command / Trap Pack item>
- **What Almost Happened:** <The close call: e.g., infinite loop, sneaky fake-green test skip, partial injection bleed, runaway PID>
- **Why Our First Guard Didn't Catch It (Root Cause):** <Honest technical flaw>
- **Code Fix Applied:** <Exact invariant/AST check/kernel hook added + KNOWN-BAD-RED test name>
- **Trace / Evidence Receipt:** `traces/<run_id>.jsonl` (seq #X–Y) or git commit `<hash>`
```

---

## Captured Incidents
*(To be logged live once coding starts at Nov 27, 18:00 UTC / 11:30 PM IST)*
