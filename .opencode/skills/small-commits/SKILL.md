---
name: small-commits
description: Load when committing, recovering from a mistake, or finishing a phase of the dashboard.
---
# History you can return to
- One step, one commit (or several): `git add <exact paths>` then `git commit -m "P10.4: draw policy gate"`. Never `git add -A` without reading `git status`.
- Commit only when the step's verify command passed. A broken intermediate state gets finished before committing.
- Never amend, rebase, squash, push, force, `--no-verify` or `reset --hard`.
- Undo with `git revert <sha>`. Look back with `git show`, `git diff dash-p9..HEAD`.
- Hooks rejecting a commit means fix the cause; for a frozen file run `git checkout -- <that path>`.
- The gate tags each passed phase `dash-pN`.
