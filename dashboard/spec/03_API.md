# Run engine and HTTP API

## runner.py: `Run`
One run = one thread running its own asyncio loop; the `LiveSession` or
`BenchmarkRun` lives there. HTTP handlers never touch the session directly: they
submit to the loop (`run_coroutine_threadsafe`) under an `asyncio.Lock` shared
with the stepping loop. A command arriving before the session has started waits
briefly. Each run buffers `C.Envelope`s with `seq` 1, 2, 3 … guarded by a lock.
States: running, paused, idle (live stream ended, session still usable),
finished (benchmark done), stopped, error. Every change emits `run_state`.
An exception emits `run_error` (message, hint "See the server log.") and state
error. It is logged, never swallowed.

Live loop: emit `run_started` (stream_order, total_events, caveats), start, state.
Pace by `speed` events per second (default 20) with a deadline accumulator that
never bursts to catch up more than 0.5 s. Skip over chapter steps in the same
turn. Emit `tick` at most 10 per second, plus: immediately after a step command,
and once when pausing if unsent flows remain (the shown position must be exact).
When the stream ends: `finish()`, state idle; then once a second advance the
replay clock by real elapsed time and emit `tick` (block timers keep counting
down). On stop: `tick`, `run_finished(state="stopped")`, state stopped. Build and
cache the final report **before** closing the session.

Benchmark loop (every 0.1 s): progress rises by `elapsed * speed / 20`, capped at
1 (speed 1.0 reveals everything in about 20 s, both lanes together). Each lane
emits `bench_tick` with only the newly revealed items and the running tally, then
`bench_done` once. When all lanes are done: `run_finished(finished)`, state
finished. Step while paused reveals one more item per lane.

Commands: pause/resume (409 if the stream finished), step (only when paused),
speed (live 1–200, benchmark 0.1–20, else 422), stop. Any command on an ended run
is 409. Actions that need a live session on a benchmark or ended run are 409.

## app.py: `create_app(repo_root=None, data_dir=None)`
`data_dir` defaults to `<root>/data/dashboard` (git-ignored). Per-run database
`data_dir/run-<id>.db`. Keep the newest 4 runs. Starting a run stops the current
one. Stop the current run on shutdown. Datasets and profiles are cached.
Bundled datasets: id `nsl-kdd-test` ("NSL-KDD test set (KDDTest+)") when present,
plus every `.csv`/`.txt` in `data_dir/datasets/` as `file-<slug>` named after the
file. A file that fails to load is logged and skipped.

| Method and path | Result | Errors |
|---|---|---|
| GET `/api/health` | `C.Health` | |
| GET `/api/catalog` | `C.Catalog` | |
| POST `/api/datasets?filename=x.csv` | raw file body → `C.DatasetInfo` | 400 with the DatasetError text; 413 above 600 MB |
| POST `/api/runs` `C.StartRun` | `C.RunCreated` | 404 unknown dataset/profile; 422 bad mode, speed ≤ 0, missing lane; 503 live without OPA |
| GET `/api/runs/{id}/events?after=0` | `C.EventsPage` | 404 |
| GET `/api/runs/{id}/stream?after=0` | SSE | 404 |
| POST `/api/runs/{id}/control` `C.Control` | `{state, speed}` | 409, 422 |
| GET `/api/runs/{id}/report` | `C.RunReport` | |
| GET `/api/runs/{id}/verdicts/{vid}` | `C.VerdictDetail` | 404, 409 |
| POST `/api/runs/{id}/decoy` `C.DecoyRequest` | `{"status":"recorded"}` | 409 |
| POST `/api/runs/{id}/correction` | `C.CorrectionEvent` | 404 unknown address |
| GET, POST `/api/runs/{id}/honeypot` | `C.HoneypotStatus` | 409; 422 if the port cannot be bound |
| POST `/api/runs/{id}/verify` | `C.VerifyResult` | 409 |
| POST `/api/runs/{id}/tamper` | `C.TamperResult` | 409 |
| GET `/api/evidence` | `C.EvidenceReport` | |
| GET `/` | the built app from `dashboard/web/dist`, else a short HTML notice with the build command | |

Uploads: stream the body to `data_dir/datasets/`, with a sanitised file name
(only letters, digits, `._-`; no directories, no leading dots), delete it if it is
too large or fails to load.

SSE: each message is `id: <seq>\ndata: <envelope json>\n\n`; resume from the
`Last-Event-ID` header, else `after`; `: ping` every 10 s; end the response once
the run is in a terminal state and everything was sent. Headers
`Cache-Control: no-cache`, `X-Accel-Buffering: no`. Poll every 50 ms; stop when
the client disconnects.

Report: live from the current tick snapshot plus a chain verification; benchmark
from the finished lanes (`chain` null). A stopped run returns its cached report.

No CORS: the app is served from the same origin; in development Vite proxies `/api`.

## evidence.py: `load_evidence(root)`
Rows A–H from `results/experiments/<stem>_metrics.json`; a missing file omits
the row. **No result number is written in code.**

| id | stem | name | hosts |
|---|---|---|---|
| A | repo_data | NSL-KDD | reconstructed_label_informed |
| B | cic_ids2017 | CIC-IDS2017 | real |
| C | unsw_nb15 | UNSW-NB15 | reconstructed_label_informed |
| D | dohbrw2020 | CIRA-CIC-DoHBrw-2020 | real |
| E | dnsexf2021 | CIC-Bell-DNS-EXF-2021 | reconstructed |
| F | cicids2018 | CSE-CIC-IDS2018 | reconstructed |
| G | cicddos2019 | CIC-DDoS2019 | real |
| H | ciciot2023 | CIC IoT 2023 | real |

Lane status: absent or `skipped` → skipped with the reason (file's
`detective_skipped_reason` for the detective, else "Not trained in this
experiment."); `reportable_as_detection: false` → not_reportable with
`why_not_reportable`; an external row (not A) with f1 < 0.85 → below_slo; else
reported. `slo_f1` 0.85. notes = `dataset.synthetic_hosts_note` and `finding`
when present; dataset = `dataset.source` or the name.
