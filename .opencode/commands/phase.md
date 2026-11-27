---
description: Build one phase of the KRONUS dashboard (usage: /phase 3)
agent: build
---
Build phase $1 of the KRONUS dashboard. Work carefully and completely.

1. Orient: run `git status --short`, `git log --oneline -8`, and show the end of
   `dashboard/progress/gates.log` if it exists. Read `dashboard/PROGRESS.md`.
   If $1 is greater than 1 and the log has no `PASSED` line for the phase before
   it, stop and tell me. If there are uncommitted changes, look at them and either
   finish that step or tell me. Start at the first unticked step of phase $1.
2. Read the phase file in `dashboard/spec/phases/` (P01.md to P15.md) for phase
   $1, then everything in its "Read first" list. Read the real code you will call.
3. Make a todo list: every unticked step, then "recheck against spec",
   "review own diff", "gate", "reviewer", "report".
4. Do the steps in order, using the loop in RULES.md: implement, verify by running
   the command and reading its output, tick PROGRESS.md, commit that step alone.
   Many small commits; never squash, amend or push.
5. Finish exactly as RULES.md "Finishing a phase" says. Do not start the next phase.

$2
