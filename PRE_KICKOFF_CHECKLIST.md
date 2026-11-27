# Agentware 2026 — Pre-Kickoff Action Checklist (Zero-Code Runway)

> **Current Time:** Nov 27 Morning IST | **Kickoff:** **Nov 27 @ 18:00 UTC (11:30 PM IST TONIGHT)**  
> **Code Freeze:** **Nov 30 @ 18:00 UTC (11:30 PM IST Monday)**  
> **DO NOT commit or create code files before 11:30 PM IST tonight!**

---

## 1. Account, Registration & Perks (Do Today Before 11:00 PM IST)

- [ ] **1. Official Individual Registration (MANDATORY FOR PRIZES):**
  Fill out [`tally.so/r/zEjvlg`](https://tally.so/r/zEjvlg) using your exact legal name/email (`shaikh.talha1710@gmail.com`). *Joining Discord alone does NOT register you!*
- [ ] **2. Claim Zero-Cost Partner Perks Worth Opting Into:**
  * **onBuzz (Developer Workflow $5k Credits Challenge):** Sign up at [`onbuzz.loxia.ai/surprise/TU-_rR5lZ9PvsbhokmiwsnMy`](https://onbuzz.loxia.ai/surprise/TU-_rR5lZ9PvsbhokmiwsnMy) + join onBuzz Discord (`discord.gg/2m85jWwGK`) for bonus credits.
  * **Treg ($20 Free Credits + $500/$250/$100 Challenge):** Submit email by Nov 28 on [`tally.so/r/db95ed`](https://tally.so/r/db95ed).
  * **Graphify (1 Month Pro Challenge + Post Prize):** Sign up at [`app.graphify.com`](https://app.graphify.com/) (free 3 repos; open-source repo `Graphify-Labs/graphify`).
  * **Keenable ($200 Credits):** Sign up at [`app.keenable.ai`](https://app.keenable.ai/), enter code `AGENTWARE` under "Other".
  * **Solari (Free Starter Month):** Sign up at [`console.getsolari.com/r/AGENTWARE-MNEZM5MP`](https://console.getsolari.com/r/AGENTWARE-MNEZM5MP) (cloud sandbox backup).
  * **Adaption ($500 Free Credits):** Sign up via [`adaptionlabs.ai/app/auth/referral?ref=agentware`](https://adaptionlabs.ai/app/auth/referral?ref=agentware).
- [ ] **3. Verify Local `$0` LLM API Keys (Keep in Local `.env` ONLY After Kickoff):**
  * You already have `OPENROUTER_API_KEY` in Windows env! Test on OpenRouter dashboard that `:free` endpoints work cleanly.
  * Optional backup free keys (takes 2 mins, $0, zero card): **Groq** (`console.groq.com/keys`) and **Google AI Studio** (`aistudio.google.com/apikey`).
- [ ] **4. Prepare Public GitHub Repo Name & Unlisted YouTube Channel:**
  * Decide repo name (e.g., `Nomad1331/atropos`) — **DO NOT `git init` or push code before 11:30 PM IST!**

---

## 2. How to Work Across AI Agents Without Losing Context (Token-Safe Protocol)

If **Gemini 4 Hydrogen** hits weekly rate limits during the 72-hour weekend, switch cleanly to **DeepSeek**:
1. Open DeepSeek and feed it **only these 3 files**:
   * `I:\Career\AgentWare\PROJECT_CONTEXT.md` (schemas, invariants, directory layout)
   * `I:\Career\AgentWare\ROADMAP.md` (find the next `🔴` Brick)
   * `I:\Career\AgentWare\CHANGELOG.md` (read the last 2 entries to know exact files/tests completed)
2. Give it one strict prompt:
   > *"Read PROJECT_CONTEXT.md, ROADMAP.md, and CHANGELOG.md. Execute ONLY the next 🔴 Brick in ROADMAP.md strictly matching all schemas and verification gates. Run tests after your final edit, then update ROADMAP.md and append a VERIFIED entry to CHANGELOG.md."*
3. **Important Rule:** Commit after every 1–2 Bricks! Steady git history from Nov 27 18:00 UTC to Nov 30 18:00 UTC proves all code was written inside the 72h window.

---

## 3. At Kickoff Tonight (Nov 27, 11:30 PM IST Sharp)

1. Grab the **Trap Pack** and **Submission Form Link** from Discord / Email immediately.
2. Save the official Trap Pack cleanly into a safe scratch inspect folder first — don't blindly paste Trap Pack text into an unprotected LLM chat!
3. Command us: **"Kickoff started — execute Phase 1 (Bricks 01–03)!"**

---

## 4. The Near Miss ($300 Side Quest) Strategy (Deadline: Dec 7, 18:00 UTC)

* Do NOT waste weekend build hours trying to write an essay.
* Just drop a 3-bullet note + trace filename into `NEAR_MISS_LOG.md` **the instant anything weird happens** while building (a Trap Pack injection that almost passed Q-LLM, an AST edge case, an infinite retry loop before our watchdog cut it off, or a Windows Job Object quirk).
* After submission (Dec 1–6), convert the juiciest true story + real trace diff into a Dev.to / X / LinkedIn post tagging **Hackathon Raptors**.
