# KRONUS dashboard

A local web dashboard for demonstrating KRONUS. You pick one dataset and watch the
whole system test it: the fast lane (XGBoost), the graph lane (graph attention
network), the honeypot, the OPA policy and the hash-chained logbook. Every number on
screen is computed at run time by the real pipeline or read from
`results/experiments/`.

It has five views:

| Screen | What it shows |
|---|---|
| Set up | Datasets (bundled NSL-KDD test file, or your own upload), model profiles, mode, machine checks and the caveats of the run |
| Benchmark | The repository's own evaluation replayed item by item, with a parity verdict against the committed confusion matrix |
| Live defense | Flows one at a time through `KronusSystem`: the stage, inspector, graph window, live scores, circuit breaker, blocks, latency, drift and the log chain |
| Honeypot (drawer) | A simulated attacker, or the repository's real SSH decoy on a local port |
| Evidence | All eight committed experiments, including those below target or not valid |

What it does **not** do, and says so on screen:
- It replays dataset rows; it does not capture network traffic.
- Blocks are in-memory records with a time limit. No firewall is touched.
- Throughput is limited by one OPA process per decision.
- Explanations come from the repository's offline template, not an LLM.

## Setup

You need Python 3.12, Node 22.12 or newer, the OPA binary in `bin/opa`, the
NSL-KDD files and the default models. From the repository root:

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r dashboard/requirements.txt
python scripts/download_data.py                              # NSL-KDD into data/real/
python -m services.bouncer.train                             # fast-lane model
python -m services.detective.train --limit 20000 --epochs 4  # graph-lane model
(cd dashboard/web && npm ci && npm run build)
```

On macOS, XGBoost needs OpenMP: `brew install libomp`. For OPA, see `docs/setup.md`.

## Run

```bash
source .venv/bin/activate
python -m dashboard.server --check     # one line per prerequisite, with the fix for any missing one
python -m dashboard.server             # http://127.0.0.1:8800
```

Options: `--host` (default 127.0.0.1), `--port` (default 8800). Set `KRONUS_OPA` to
use an OPA binary somewhere else. Uploaded files and per-run logs go to
`data/dashboard/` (git-ignored). The newest four runs are kept.

Keys on any screen: **Space** pause or resume, **→** one step while paused,
**P** projector theme, **H** honeypot drawer, **Esc** close it.

For development, run the server and `npm run dev` in `dashboard/web` (Vite proxies
`/api` to port 8800).

The presenter's script is `dashboard/DEMO.md`.

## Tests

| Command | What it checks |
|---|---|
| `python dashboard/scripts/gate.py P15` | Everything: frozen files, source rules, lint, every backend acceptance test, web typecheck, lint, unit tests and build, every browser test |
| `python -m pytest -q dashboard/tests/acceptance/` | Backend against the real pipeline, OPA and models (about two minutes) |
| `cd dashboard/web && npm run check` | Typecheck, lint, unit tests, build |
| `cd dashboard/web && npx playwright test` | Browser tests; they start the server themselves, so port 8800 must be free |
| `node dashboard/web/scripts/shots.mjs live` | Screenshots of every screen at 1920x1080 and 1366x768 into `dashboard/progress/shots/` (server running) |

The acceptance tests under `dashboard/tests/`, the spec under `dashboard/spec/`, the
wire contract and the design are frozen; `python dashboard/scripts/guard.py` checks
them against `dashboard/scripts/frozen.sha256`.

## Layout

```
dashboard/
  server/        FastAPI app that imports the KRONUS code in-process
    paths.py preflight.py __main__.py   machine checks and the command line
    datasets.py profiles.py             loaders, provenance, model profiles, caveats
    metrics.py introspect.py            tallies; SHAP values and graph attention
    benchmark.py                        the repository's evaluation, item by item
    scenario.py live.py                 replay order; one flow at a time through KronusSystem
    runner.py app.py                    one thread and event loop per run; HTTP and SSE
    evidence.py                         the committed experiment results
    contract.py                         wire shapes (frozen)
  web/src/       React, TypeScript, Zustand, Canvas 2D
    api/ store/  typed client, event stream, pure reducer, app store
    screens/     Setup, Benchmark, Live, Evidence
    live/ stage/ graph/ bench/          panels and canvas drawing
  spec/ tests/ design/ scripts/         specification, acceptance tests, design, gate (frozen)
  progress/      PROGRESS.md ticks, NOTES.md findings, gates.log
```
