# Progress

Tick a box in the same commit that finishes the step.

## P1: Setup checks and server skeleton
- [x] P1.1 Add `data/dashboard/` to the root `.gitignore`
- [x] P1.2 `dashboard/requirements.txt` containing `-r ../requirements-dev.txt`
- [x] P1.3 `server/paths.py`: REPO_ROOT and opa_binary
- [x] P1.4 `server/preflight.py`: package check and the _check helper
- [x] P1.5 preflight: OPA found and runnable
- [x] P1.6 preflight: model files, data files, web build, each with a fix command
- [x] P1.7 `server/__main__.py`: arguments and `--check` (import the app lazily)
- [x] P1.8 `__main__`: run uvicorn when not checking
- [x] P1.9 Read `contract.py` end to end and write what each stream type is for in `dashboard/progress/NOTES.md`
- [x] P1.gate

## P2: Datasets and model profiles
- [x] P2.1 `datasets.py` and `profiles.py` with every public name (bodies raise NotImplementedError) so the tests import; DatasetError, LoadedDataset, the sha constants
- [x] P2.2 detect_format: NSL-KDD and the generic CSV
- [x] P2.3 detect_format: CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15 headers
- [x] P2.4 detect_format: refusals with reasons
- [x] P2.5 generic CSV loader with `Line N` errors and the label map
- [x] P2.6 large-file sampling that keeps every label, in file order
- [x] P2.7 load_dataset: hashing, loader dispatch, loader errors become DatasetError
- [x] P2.8 load_dataset: provenance table and warnings
- [x] P2.9 `profiles.py`: discover_profiles
- [x] P2.10 profiles: load_profile
- [x] P2.11 profiles: run_caveats
- [x] P2.gate

## P3: Model introspection and metrics
- [x] P3.1 `metrics.py`: make_tally with None for empty denominators, plus an `introspect.py` skeleton so the tests import
- [x] P3.2 metrics: RunningTally
- [x] P3.3 `introspect.py`: bouncer probability, margin and temperature
- [x] P3.4 introspect: SHAP contributions and bias
- [x] P3.5 introspect: detective probabilities, nodes and edges
- [x] P3.6 introspect: pipeline evidence and the tie measure
- [x] P3.gate

## P4: Benchmark replay
- [x] P4.1 `benchmark.py`: construction, unlabelled refusal, lanes
- [x] P4.2 bouncer items
- [x] P4.3 detective items
- [x] P4.4 seeded shuffle and caching
- [x] P4.5 done(): tally and headline per lane
- [x] P4.6 done(): committed numbers, parity rule and notes
- [x] P4.gate

## P5: Live defense engine
- [x] P5.1 `scenario.py`: Step, constants, file order
- [x] P5.2 scenario chapters, clock gaps and fallback
- [x] P5.3 `live.py`: construction, steps and totals
- [x] P5.4 start(): logbook with row capture
- [x] P5.5 start(): KronusSystem with OPA, offline explainer, drift watcher
- [x] P5.6 recording graph builder
- [x] P5.7 per-session timing proxies and feature capture
- [x] P5.8 step_one(): chapter and bouncer path, FlowMark, action counts, bouncer tally
- [x] P5.9 window events: composition, truth, chapter, detective tally
- [x] P5.10 tick(): rates, breaker, blocks, latency, log tail
- [x] P5.11 finish() and advance_clock()
- [ ] P5.12 drift()
- [ ] P5.13 verdict_detail() with the real verdict for narratives
- [ ] P5.14 correct()
- [ ] P5.15 decoy() simulated
- [ ] P5.16 real SSH honeypot start, status, stop
- [ ] P5.17 verify() and tamper() on a copy; close()
- [ ] P5.18 run the full scenario test and fix what it finds
- [ ] P5.gate

## P6: Evidence, run engine and HTTP API
- [ ] P6.1 `evidence.py`: rows from the committed files
- [ ] P6.2 evidence: lane statuses, hosts and notes
- [ ] P6.3 `runner.py`: Run, envelope buffer, states, thread and loop
- [ ] P6.4 benchmark loop with speed and stepping
- [ ] P6.5 live loop: pacing, ticks, pause, step, idle clock, stop
- [ ] P6.6 commands, call() under the step lock, cached report
- [ ] P6.7 `app.py`: create_app, state, bundled datasets, health, catalog
- [ ] P6.8 uploads: sanitised names, limits, errors
- [ ] P6.9 create run and its errors; stop the previous run
- [ ] P6.10 events page and SSE stream
- [ ] P6.11 control, report, verdicts
- [ ] P6.12 decoy, correction, honeypot, verify, tamper
- [ ] P6.13 evidence endpoint, static app, build notice, shutdown
- [ ] P6.14 source honesty check and full backend run
- [ ] P6.15 Start the server and drive one benchmark and one live run with curl; note timings in NOTES.md
- [ ] P6.gate

## P7: Front end foundations: types, state, connection
- [ ] P7.1 `npm ci`; confirm the starter builds (typecheck reports the missing modules named by the activated tests until this phase is done: expected)
- [ ] P7.2 `lib/format.ts`: pct, clock, num, f3 and plain-word label maps
- [ ] P7.3 `lib/outcome.ts`
- [ ] P7.4 reducer: initial state, identity, sequence rules (the test file can now import)
- [ ] P7.5 reducer: chapters, ticks, flows, outcomes
- [ ] P7.6 reducer: windows, decoys, corrections, drift, errors
- [ ] P7.7 reducer: benchmark lanes and histograms
- [ ] P7.8 `api/client.ts`: typed fetch with server error text
- [ ] P7.9 `api/stream.ts`: connect, batch per frame, close on terminal states
- [ ] P7.10 stream reconnect and banner state, with a unit test using a fake EventSource
- [ ] P7.11 `store/app.ts`: screen, selection, run state, toast, drawer, theme, reload persistence
- [ ] P7.gate

## P8: Shell and Set up screen
- [ ] P8.1 `styles/tokens.css` copied verbatim; base styles in `app.css`; fonts load
- [ ] P8.2 Header: brand, nav, `?screen=` sync
- [ ] P8.3 Four empty screens with empty states
- [ ] P8.4 Setup: catalog loading, dataset cards
- [ ] P8.5 Setup: category bar, hosts note, warnings
- [ ] P8.6 Setup: upload and drag and drop with errors
- [ ] P8.7 Setup: modes, order, profiles, defaults
- [ ] P8.8 Setup: machine checks
- [ ] P8.9 Setup: caveats and start button with disabled reasons
- [ ] P8.10 Browser tests and visual check
- [ ] P8.gate

## P9: Benchmark screen
- [ ] P9.1 `bench/hist.ts` ported with a typed theme
- [ ] P9.2 useCanvasSize hook (ResizeObserver, devicePixelRatio)
- [ ] P9.3 LaneCard: title, revealed count, histogram
- [ ] P9.4 confusion counts
- [ ] P9.5 metrics, switching to headline when done
- [ ] P9.6 parity panel for all three values and pending
- [ ] P9.7 lanes that cannot run; caveats; header controls for benchmark speed
- [ ] P9.8 Browser test and visual check
- [ ] P9.gate

## P10: The stage
- [ ] P10.1 `stage/geometry.ts`: timings, yFrac, rows, outcomeOf re-export
- [ ] P10.2 `stage/stage.ts`: class, resize, theme reading
- [ ] P10.3 draw the fast lane ruler, bands and thresholds
- [ ] P10.4 draw the recent-score histogram
- [ ] P10.5 draw the policy gate and outcome row backgrounds
- [ ] P10.6 flow particles with trails and deterministic jitter
- [ ] P10.7 graph window slots and the copy of each flow
- [ ] P10.8 window verdict token
- [ ] P10.9 honeypot lane and token
- [ ] P10.10 StageView: canvas lifecycle, animation loop, feeding flows from the store
- [ ] P10.11 DOM outcome counts minus in-flight
- [ ] P10.12 catch-up rules, particle cap, reduced motion
- [ ] P10.13 Live screen grid and ChapterStrip with processed and total
- [ ] P10.14 Header run controls: pause, step, speed, run state
- [ ] P10.15 Visual comparison with the mockup using `node scripts/shots.mjs`; fix differences
- [ ] P10.16 Browser test
- [ ] P10.gate

## P11: Live panels
- [ ] P11.1 `graph/layout.ts`: components, with layout and topFanOut declared so the test imports
- [ ] P11.2 layout and local rings
- [ ] P11.3 topFanOut
- [ ] P11.4 `graph/draw.ts`
- [ ] P11.5 GraphPanel: canvas, meta, probabilities, label truth
- [ ] P11.6 GraphPanel: busiest host, tie warning, hover counts
- [ ] P11.7 Inspector: header, confidence meter, outcome chip
- [ ] P11.8 Inspector: SHAP bars and plain names
- [ ] P11.9 Inspector: narrative, ATT&CK, graph-lane variant
- [ ] P11.10 Inspector: follow mode, pinning, request limit
- [ ] P11.11 ScoresPanel
- [ ] P11.12 BreakerPanel: cells and block list
- [ ] P11.13 SpeedPanel and drift
- [ ] P11.14 ChainRibbon rows and log count
- [ ] P11.15 Screenshots at both sizes; fix overflow
- [ ] P11.16 All web checks
- [ ] P11.gate

## P12: Actions: release, verify, tamper, honeypot, keyboard
- [ ] P12.1 Toast component (single element, polite live region)
- [ ] P12.2 Release button and released state
- [ ] P12.3 Verify chain
- [ ] P12.4 Tamper with a copy and broken block highlight
- [ ] P12.5 HoneypotDrawer shell with open and close
- [ ] P12.6 simulated attacker and terminal
- [ ] P12.7 real SSH server controls, command, errors, LAN warning
- [ ] P12.8 honeypot sessions on the stage
- [ ] P12.9 useKeyboard: Space, →, P, H, Escape with the focus rules
- [ ] P12.10 Browser test
- [ ] P12.gate

## P13: Evidence screen
- [ ] P13.1 rows with names and host provenance
- [ ] P13.2 F1 axis computed from the data and the target line
- [ ] P13.3 lane cells by status
- [ ] P13.4 notes, source files, footnote
- [ ] P13.5 fit both sizes
- [ ] P13.6 Browser test
- [ ] P13.gate

## P14: Presentation quality
- [ ] P14.1 projector theme across DOM and canvases
- [ ] P14.2 no document scroll at 1366×768: each screen, one commit per fix
- [ ] P14.3 the same at 1920×1080
- [ ] P14.4 reload mid-run restores everything
- [ ] P14.5 server stopped and restarted: clear message, no crash
- [ ] P14.6 run_error surfaced with its hint
- [ ] P14.7 keyboard focus order, labels, canvas aria-labels
- [ ] P14.8 performance: no re-render per frame, stable memory over a full run
- [ ] P14.9 small-text and contrast pass using screenshots
- [ ] P14.10 Browser tests
- [ ] P14.gate

## P15: Rehearsal and release
- [ ] P15.1 `dashboard/README.md`: what it is, setup, run, tests, layout
- [ ] P15.2 add a short Dashboard section to the root `README.md` linking to it
- [ ] P15.3 rehearse DEMO.md literally with the server; record each place reality differs in NOTES.md and fix the app
- [ ] P15.4 offline check: turn Wi-Fi off (or ask the human to) and run both modes; confirm the browser tests report no external request
- [ ] P15.5 benchmark mode from Set up shows parity on this machine; record the result in NOTES.md
- [ ] P15.6 audit every sentence of UI text against 00_PRODUCT honesty; fix overclaims
- [ ] P15.7 audit for hand-typed numbers, dead code and unused files
- [ ] P15.8 run both screenshot modes and review all images
- [ ] P15.9 full gate twice in a row
- [ ] P15.gate
