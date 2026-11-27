---
description: Fix one problem you saw (usage: /fix what happened and where)
agent: build
---
Problem reported by the human: $ARGUMENTS

1. Reproduce it first. Run the app or write a failing test that shows it. If you
   cannot reproduce it, say what you tried and ask for the exact steps.
2. Find the root cause by reading code and logs. State it in one or two sentences
   before changing anything.
3. Make the smallest correct fix under `dashboard/`. Add a regression test next to
   the code (not in the frozen test folders) when it is testable.
4. Verify the reproduction now passes, then run the gate for the highest phase
   already passed (see `dashboard/progress/gates.log`).
5. Commit as `fix: <what>`. Report the cause, the fix and the verification.
