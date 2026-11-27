# Notes

## Stream message types (from `dashboard/server/contract.py`)

Every SSE message is an `Envelope {seq, run_id, type, data}`; `seq` starts at 1 and
rises by one per message of a run. `data` validates against `PAYLOADS[type]`.

| type | payload | what it is for |
|---|---|---|
| `run_started` | RunStarted | First message of a run: mode, dataset and profile info, stream order, total events, and the caveats the screen must show. A new run id resets the client state. |
| `run_state` | RunState_ | Every state change (running, paused, idle, finished, stopped, error) and the current speed. Header controls reflect this, never an assumed success. |
| `chapter` | Chapter | Live mode: a scenario segment begins (index, id, title, caption) for the chapter strip. |
| `tick` | Tick | Live mode: cumulative snapshot (processed, totals, action counts, both tallies, breaker, active blocks, latency stats, log tail) plus every FlowMark processed since the previous tick. Drives the stage particles and every live panel. |
| `window` | Window | Live mode: a graph window closed and the graph model judged it: nodes, edges with attention, class probabilities, composition and truth, tie measure, and the policy decision (None for the final flushed window). |
| `decoy` | Decoy | A honeypot session (simulated or real SSH) went through the policy: credentials, commands, decision, latency. |
| `correction` | CorrectionEvent | A presenter marked a block a false positive; says whether the address is still blocked. |
| `drift` | Drift | Sent once when the live stream ends: PSI per feature against the training data, or why it is unavailable. |
| `bench_tick` | BenchTick | Benchmark mode: items revealed since the last tick for one lane, and the running tally. |
| `bench_done` | BenchDone | Benchmark mode: a lane finished; final tally, headline numbers as the repo defines them, committed numbers and the parity verdict. |
| `run_finished` | RunFinished | The stream ended: `idle` (live, session still usable), `finished` (benchmark) or `stopped`, with a summary. |
| `run_error` | RunError | Something failed in the run; message plus a hint. The state becomes `error`. |

## Disagreements and observations

- P2: rows read from a user's CSV are tagged `DataOrigin.REAL`, because the repo's replay
  helpers (`build_feature_matrix`, `build_labeled_snapshots`) assert that origin. The tag
  means "not synthetic"; the hosts note still says the addresses are taken from the file.
- P2: a profile counts as having the fast lane only when both `bouncer.json` and
  `calibration.json` exist, since `BouncerModel.load` needs both.
- P5: the drift baseline (KDDTrain+ replayed through `build_feature_matrix`) takes about
  13 s to build. It is cached per server process; the app warms it in the background at
  start-up so the end of the first live run does not stall.
- P5: `handle_decoy_session` does not return the decoy verdict. The session captures it
  through the decoy pipeline's own `on_verdict` callback (a no-op in `KronusSystem`), so the
  inspector explains the real verdict object.
- P5: `ingest_to_block` is the wall time of the whole `ingest_event` call for flows whose
  fast-lane decision was a block; `decoy_to_block` the same for honeypot sessions.
- P6 (measured on this laptop, real server via HTTP): benchmark on KDDTest+ at speed 1
  finished in 32 s (scoring both lanes takes the first seconds, then about 20 s of reveal);
  both lanes report `match`. Live scenario (1700 flows) requested at 200/s reached idle in
  36 s (about 47 flows/s: one OPA process per decision, p95 18.5 ms). 18 windows, 81 blocks,
  250 throttled by the breaker, chain of 4230 entries verified in 50 ms.
- P6: a live step rarely suspends (OPA is a blocking subprocess), so the step loop yields
  after every step; without that, commands waited for the whole stream when the requested
  speed was above what OPA allows. Stop answers only once the run has stopped.
- P5 review: a step that raises (for example OPA failing) ends the run with `run_error`
  and state `error`; the session's counters are not reconciled afterwards, because the
  run is over. A graph verdict the policy rejects (malformed input) would be emitted with
  `decision: null`, like the final flushed window; the pipeline only rejects malformed
  verdicts, which the models do not produce.
- P6 review (independent reviewer, fixed): run state and its `run_state` message now change
  together under the buffer lock (the stream could end before the final state); starts are
  serialised (a double click left two runs going); evicted runs are stopped outside the
  shared lock; a failed session start is still closed; timed-out commands are cancelled;
  stop answers 504 if the run did not stop; a failed run keeps a report; unique temporary
  upload names; `after` past the end no longer resends; `a.csv` and `a.txt` get different ids.
- P6 review (left as is): `KeyError` from a live action becomes 404 because the session
  raises `KeyError` for unknown verdicts and addresses (the acceptance tests require it);
  upload chunks are written synchronously, which is fine for a local single-user demo.
- P14 (measured, Chromium 1920x1080, full NSL-KDD scenario at 200 flows/s): 61 fps
  throughout, JS heap between 4 and 8 MB with no growth, 1700 of 1700 flows shown at idle.
- P14: server restart tested in a browser: while the server is down the page shows
  "Reconnecting to the server"; after the restart it says the run is gone and returns to
  Set up instead of retrying for ever. A failing OPA (test double that fails `eval`) ends
  the run with state `error` and the page shows the message and its hint.
- Spec vs tokens: 05_DESIGN asks for 14 px minimum text at 1920 wide, but the frozen
  token `--t-1` is clamp(12px, 0.68vw, 14px), which is 13 px at 1920. Text uses the tokens
  (nothing below `--t-1`); the tokens are frozen, so the 13 px stays.
- P15 rehearsal (DEMO.md walked literally by a browser script at 1366x768, this laptop):
  every step works. Differences found and fixed: block rows were not clickable (now they
  pin the verdict that created the block), the narrative was hidden at 1366 by the
  design's small-screen rule (now kept), and the speed panel showed the last rate while
  paused (now "paused"). At the honeypot step in the lull the decoy was blocked in 30 ms.
- P15 offline: the browser tests and the rehearsal fail on any request leaving
  127.0.0.1; none was made. Fonts are bundled from @fontsource. The only addresses in the
  built JavaScript are the SVG namespace and React's error-message links, never fetched.
  Not done by the agent: turning Wi-Fi off. Rehearse once with Wi-Fi off before the demo.
- P15 parity on this machine (KDDTest+, default models, from Set up): fast lane `match`,
  graph lane `match`; "Confusion matrix identical to the committed result" for both.
- P15 screenshots, both modes, both sizes: no page errors, no document scroll.
- P15 gate: the first full P15 gate failed once in the browser tests (output not kept);
  the next gate and five full browser-suite runs passed. A real race was found that fits:
  right after Start, before the run's first state message arrives, Space and Pause did
  nothing. Both now send pause (the server holds the command until the run has started).
