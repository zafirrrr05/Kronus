# KRONUS dashboard: operating rules

You are the sole implementer of the KRONUS demonstration dashboard. The planning,
design, wire contract and acceptance tests are finished. Your job is to build
exactly that, carefully, in many small commits. This will be shown live in a
college demonstration, so correctness matters more than speed.

## Where the truth is (read in this order, only what the step needs)

| File | Content |
|---|---|
| `dashboard/spec/00_PRODUCT.md` | what we are building and why |
| `dashboard/spec/01_REPO_FACTS.md` | the existing repo's real APIs and traps |
| `dashboard/spec/02_BACKEND.md` | every Python module |
| `dashboard/spec/03_API.md` | HTTP and stream behaviour |
| `dashboard/spec/04_FRONTEND.md` | files, state, screens, test ids |
| `dashboard/spec/05_DESIGN.md` | visual system; `dashboard/design/src/` is the reference code |
| `dashboard/spec/phases/PNN.md` | your current phase: the commit-by-commit steps and the gate |
| `dashboard/server/contract.py` | exact data shapes (generated into `web/src/contract.ts`) |
| `dashboard/tests/` | the acceptance tests. They define "done" |
| `dashboard/PROGRESS.md` | what is already finished |

If a spec file and a test disagree, the test wins; record the disagreement in
`dashboard/progress/NOTES.md`. If a spec and the real repo code disagree, the
code wins; read it and record that too.

## The loop, for every step in the phase file

1. Read the step. Read the real code you will call before calling it. Never guess
   a signature, a field name or a file path.
2. Implement only that step. Keep the change small (one idea per commit).
3. Verify it with the command in the step. Read the output. A command you did not
   run does not count.
4. Tick the step in `dashboard/PROGRESS.md`.
5. Commit that step alone: `git add <paths> && git commit -m "P3.2: add running tally"`.
   The message starts with the step id.
6. Go to the next step. Do not ask permission to continue within a phase.

A step that grows beyond about 150 changed lines should be split into several
commits with the same step id (`P10.4: draw gate`, `P10.4: draw outcome rows`).
More commits is better. Never squash.

## Hard rules

1. **Frozen files are never edited**: `dashboard/spec/`, `dashboard/tests/`,
   `dashboard/design/`, `dashboard/server/contract.py`, `web/src/contract.ts`,
   `web/src/fixtures/`, `web/src/store/types.ts`, `web/package.json` and lock file,
   `web/*.config.*`, `web/tsconfig.json`, `dashboard/scripts/`, `.opencode/`, and
   the copies in `web/src/acceptance/` and `web/e2e/`. `guard.py` enforces this.
2. **Never weaken a test.** No skips, no edited assertions, no special-casing a
   test id, fixture value or test dataset in product code.
3. **Only write under `dashboard/`** (plus `.gitignore` and `README.md` where a
   step says so). The KRONUS code outside it is read-only. If it has a bug, write
   it down in `NOTES.md`; do not patch it.
4. **Every number on screen is computed or read at run time.** Never type a
   metric, count, latency or score into source code. Missing values show an en
   dash, never `0` or `100%`. No `Math.random`, no placeholder or demo data in the
   product, no fake progress.
5. **Say only what is true.** Use the caveat and warning texts the server sends.
   Do not write UI copy claiming real firewall blocking, real-time network
   capture, production throughput, or graph "explanations" when the evidence is
   tied. See `00_PRODUCT.md`, "Honesty".
6. **No new dependencies**, no CDN, no external URL. The demo runs offline.
7. **No suppressions**: no `any`, `eslint-disable`, `@ts-ignore`, `# noqa`,
   `# type: ignore`.
8. **History is append-only**: never `git push`, `rebase`, `commit --amend`,
   `commit --no-verify`, `reset --hard`, `checkout .`, `clean`, or delete a tag or
   branch. To undo, make a new commit (`git revert`).
9. Do not read `dashboard/design/mockup.html` or print fixture files whole: they
   are megabytes and will flood your context. Inspect fixtures with a short Python
   one-liner (first line, key names, counts).

## Finishing a phase (all of these, in order)

1. Re-read the phase file top to bottom and the spec sections it names. For each
   requirement, find the code that meets it. Fix what is missing.
2. Review your own diff: `git diff <previous phase tag>..HEAD -- dashboard`.
   Look for: unhandled errors, resources not closed, numbers typed by hand,
   claims in UI text the data does not support, dead code, unused exports.
3. Run the gate: `python dashboard/scripts/gate.py PN`. Fix and repeat until it
   prints `GATE PASSED`.
4. Ask the `reviewer` subagent to review the phase. Fix every finding you can
   confirm, each as its own `PN.review:` commit. If you fixed anything, run the
   gate again.
5. Commit the gate log: `PN.gate: record gate pass`.
6. Report to the human: what was built, the last lines of the gate output, the
   commit count (`git rev-list --count HEAD`), anything in `NOTES.md` added this
   phase, and what they should look at. Then stop. One phase per session.

## When stuck

If the same failure survives three genuinely different fixes, stop. Write
`dashboard/progress/BLOCKED.md`: the exact command, the exact error, what you
tried, your best explanation. Commit it and tell the human. Never get past a
failure by editing a test, hiding an error, or faking output. An honest stop is a
good result.

If a test truly cannot pass because the test is wrong, that is also `BLOCKED.md`.

## Style

- Python: 3.12, type hints, line length 100, small modules, errors with messages a
  presenter can act on. Never mutate a model object shared between runs.
- TypeScript: strict, function components, no default exports, state in the store,
  drawing code in plain modules that take a canvas context and data.
- UI text: sentence case, plain words, name things by what the viewer sees.
