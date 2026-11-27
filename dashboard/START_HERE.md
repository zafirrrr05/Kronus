# Start here (for MJ)

You run DeepSeek V4 Flash through OpenRouter inside OpenCode. It builds the
dashboard one phase at a time. The kit already contains the planning, the design,
the data contract, the tests and the checks. You open a session, type one command,
and check the result.

Open `dashboard/design/mockup.html` in a browser first. That is the target.

## What is ready and what gets built

| Ready in this kit | Built by DeepSeek |
|---|---|
| Specification and 15 phase plans (`dashboard/spec/`) | The Python server |
| Wire contract and recorded real pipeline output | The React app |
| Acceptance tests (backend, front-end logic, browser) | Documentation of what it built |
| Design source code and mockup | |
| Gate, guard and git hooks; OpenCode config, commands, agents, skills | |

## 1. One-time setup (macOS, in Terminal)

Needs: git, Python 3.12, Node 22.12 or newer.

```bash
cd path/to/Kronus                      # your clone
git status                             # must be clean
git pull
git switch -c feat/dashboard

unzip ~/Downloads/kronus-dashboard-kit.zip -d .
ls dashboard .opencode                 # both exist

python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Policy engine (Apple Silicon; on an Intel Mac use `opa_darwin_amd64`):

```bash
mkdir -p bin
curl -L -o bin/opa https://github.com/open-policy-agent/opa/releases/download/v1.22.4/opa_darwin_arm64_static
chmod +x bin/opa && ./bin/opa version
```

Data and the default models (skip what you already have):

```bash
python scripts/download_data.py
python -m services.bouncer.train
python -m services.detective.train --limit 20000 --epochs 4
```

Web packages and the test browser:

```bash
(cd dashboard/web && npm ci && npx playwright install chromium)
```

Turn on the safety checks and commit the kit:

```bash
chmod +x dashboard/scripts/hooks/*
git config core.hooksPath dashboard/scripts/hooks
python dashboard/scripts/guard.py       # note the "seal" value it prints
git add .opencode dashboard
git commit -m "kit: dashboard spec, tests, design and agent setup"
git tag dash-kit
git push -u origin feat/dashboard
```

## 2. OpenCode and OpenRouter

```bash
npm install -g opencode-ai@1.19.6
```

Create a key at openrouter.ai/keys and give it a credit limit (for example 10 USD),
so a runaway session cannot spend more. Then:

```bash
export OPENROUTER_API_KEY="sk-or-..."   # never put this in a file in the repo
opencode debug config                   # shows model openrouter/deepseek/deepseek-v4-flash-0731
```

The config is already in `.opencode/opencode.json`: DeepSeek V4 Flash (0731), high
reasoning, only providers that support every requested parameter, no pushing, no
history rewriting, frozen files read-only. The version of OpenCode is pinned
because the config was written for it. I have not measured what the whole build
costs; watch the OpenRouter activity page after the first two phases.

## 3. Build, one phase per session

In the repo root, with the virtualenv active:

```bash
opencode
```

Type:

```
/phase 1
```

It reads the plan, works through the steps with one commit each, runs the gate,
asks the `reviewer` agent to attack its work, fixes the findings and reports.

**After every phase, you check three things yourself** (in a second terminal, with
the virtualenv active):

```bash
python dashboard/scripts/gate.py P1     # your own run must print GATE PASSED
python dashboard/scripts/guard.py       # same seal as on day one
git log --oneline | head -30            # small commits, sensible messages
git push                                # you push; the agent cannot
```

(Your gate run adds a line to `dashboard/progress/gates.log`. Commit it:
`git commit -am "chore: gate rerun"`.)

Then start a **new session** (`/new`) and run `/phase 2`. A fresh session keeps
the model's context clean. Continue to `/phase 15`.

| Phase | Result | Look at it yourself? |
|---|---|---|
| 1 | setup check | run `python -m dashboard.server --check` |
| 2–4 | datasets, explanations, benchmark | no |
| 5 | live engine (the hard backend phase) | no |
| 6 | complete HTTP API | no |
| 7 | front-end state | no |
| 8 | Set up screen | yes |
| 9 | Benchmark screen | yes |
| 10 | the stage (the hard visual phase) | yes, compare with the mockup |
| 11 | live panels | yes |
| 12 | release, tamper, honeypot, keys | yes, click everything |
| 13 | Evidence screen | yes |
| 14 | projector and laptop fit | yes, on the projector if possible |
| 15 | rehearsal and audit | follow `DEMO.md` |

To run the app while building (from Phase 8):

```bash
(cd dashboard/web && npm run build) && python -m dashboard.server
# open http://127.0.0.1:8800   -- stop it before running a gate
```

Extra commands inside OpenCode:

| Command | Use |
|---|---|
| `/fix the release button does nothing after reload` | one bug you saw, in your words |
| `/review 10` | another independent review of a phase |
| `/visual` | screenshot comparison, using DeepSeek V4.1 Flash because it reads images |

## 4. When something goes wrong

- **It stopped and wrote `dashboard/progress/BLOCKED.md`.** Good behaviour. Read it.
  Start a new session and use `/fix` with that text. If it fails again, switch to a
  stronger model for that one problem with `/models`, or bring the file back to
  Claude.
- **It says done but your gate fails.** Paste the failing lines into `/fix`.
- **`guard FAILED: frozen file changed`.** `git checkout -- <path>`. If a commit
  already contains the change, `git revert <commit>`.
- **A test looks truly wrong.** Do not let the model edit it. Decide yourself; if you
  change a frozen file, run `python dashboard/scripts/guard.py --reseal` in your own
  terminal and commit it.
- **Go back to any point.** `git log --oneline`, then
  `git switch -c rescue <commit or dash-p9>`. Every passed phase has a tag.
- **Garbled tool calls or repeated provider errors.** In `.opencode/opencode.json`
  add `"order": ["<provider>"]` inside `provider` options to pin a provider you trust
  (names are on the model's OpenRouter page), then reseal.

## 5. Final checks before the demo

```bash
python dashboard/scripts/gate.py P15
python -m dashboard.server --check
rm -f data/dashboard/datasets/*e2e*      # test uploads, if any are left
```

Rehearse `dashboard/DEMO.md` twice, once with Wi-Fi off.
