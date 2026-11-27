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
- [x] P5.12 drift()
- [x] P5.13 verdict_detail() with the real verdict for narratives
- [x] P5.14 correct()
- [x] P5.15 decoy() simulated
- [x] P5.16 real SSH honeypot start, status, stop
- [x] P5.17 verify() and tamper() on a copy; close()
- [x] P5.18 run the full scenario test and fix what it finds
- [x] P5.gate

## P6: Evidence, run engine and HTTP API
- [x] P6.1 `evidence.py`: rows from the committed files
- [x] P6.2 evidence: lane statuses, hosts and notes
- [x] P6.3 `runner.py`: Run, envelope buffer, states, thread and loop
- [x] P6.4 benchmark loop with speed and stepping
- [x] P6.5 live loop: pacing, ticks, pause, step, idle clock, stop
- [x] P6.6 commands, call() under the step lock, cached report
- [x] P6.7 `app.py`: create_app, state, bundled datasets, health, catalog
- [x] P6.8 uploads: sanitised names, limits, errors
- [x] P6.9 create run and its errors; stop the previous run
- [x] P6.10 events page and SSE stream
- [x] P6.11 control, report, verdicts
- [x] P6.12 decoy, correction, honeypot, verify, tamper
- [x] P6.13 evidence endpoint, static app, build notice, shutdown
- [x] P6.14 source honesty check and full backend run
- [x] P6.15 Start the server and drive one benchmark and one live run with curl; note timings in NOTES.md
- [x] P6.gate

## P7: Front end foundations: types, state, connection
- [x] P7.1 `npm ci`; confirm the starter builds (typecheck reports the missing modules named by the activated tests until this phase is done: expected)
- [x] P7.2 `lib/format.ts`: pct, clock, num, f3 and plain-word label maps
- [x] P7.3 `lib/outcome.ts`
- [x] P7.4 reducer: initial state, identity, sequence rules (the test file can now import)
- [x] P7.5 reducer: chapters, ticks, flows, outcomes
- [x] P7.6 reducer: windows, decoys, corrections, drift, errors
- [x] P7.7 reducer: benchmark lanes and histograms
- [x] P7.8 `api/client.ts`: typed fetch with server error text
- [x] P7.9 `api/stream.ts`: connect, batch per frame, close on terminal states
- [x] P7.10 stream reconnect and banner state, with a unit test using a fake EventSource
- [x] P7.11 `store/app.ts`: screen, selection, run state, toast, drawer, theme, reload persistence
- [x] P7.gate

## P8: Shell and Set up screen
- [x] P8.1 `styles/tokens.css` copied verbatim; base styles in `app.css`; fonts load
- [x] P8.2 Header: brand, nav, `?screen=` sync
- [x] P8.3 Four empty screens with empty states
- [x] P8.4 Setup: catalog loading, dataset cards
- [x] P8.5 Setup: category bar, hosts note, warnings
- [x] P8.6 Setup: upload and drag and drop with errors
- [x] P8.7 Setup: modes, order, profiles, defaults
- [x] P8.8 Setup: machine checks
- [x] P8.9 Setup: caveats and start button with disabled reasons
- [x] P8.10 Browser tests and visual check
- [x] P8.gate

## P9: Benchmark screen
- [x] P9.1 `bench/hist.ts` ported with a typed theme
- [x] P9.2 useCanvasSize hook (ResizeObserver, devicePixelRatio)
- [x] P9.3 LaneCard: title, revealed count, histogram
- [x] P9.4 confusion counts
- [x] P9.5 metrics, switching to headline when done
- [x] P9.6 parity panel for all three values and pending
- [x] P9.7 lanes that cannot run; caveats; header controls for benchmark speed
- [x] P9.8 Browser test and visual check
- [x] P9.gate

## P10: The stage
- [x] P10.1 `stage/geometry.ts`: timings, yFrac, rows, outcomeOf re-export
- [x] P10.2 `stage/stage.ts`: class, resize, theme reading
- [x] P10.3 draw the fast lane ruler, bands and thresholds
- [x] P10.4 draw the recent-score histogram
- [x] P10.5 draw the policy gate and outcome row backgrounds
- [x] P10.6 flow particles with trails and deterministic jitter
- [x] P10.7 graph window slots and the copy of each flow
- [x] P10.8 window verdict token
- [x] P10.9 honeypot lane and token
- [x] P10.10 StageView: canvas lifecycle, animation loop, feeding flows from the store
- [x] P10.11 DOM outcome counts minus in-flight
- [x] P10.12 catch-up rules, particle cap, reduced motion
- [x] P10.13 Live screen grid and ChapterStrip with processed and total
- [x] P10.14 Header run controls: pause, step, speed, run state
- [x] P10.15 Visual comparison with the mockup using `node scripts/shots.mjs`; fix differences
- [x] P10.16 Browser test
- [x] P10.gate

## P11: Live panels
- [x] P11.1 `graph/layout.ts`: components, with layout and topFanOut declared so the test imports
- [x] P11.2 layout and local rings
- [x] P11.3 topFanOut
- [x] P11.4 `graph/draw.ts`
- [x] P11.5 GraphPanel: canvas, meta, probabilities, label truth
- [x] P11.6 GraphPanel: busiest host, tie warning, hover counts
- [x] P11.7 Inspector: header, confidence meter, outcome chip
- [x] P11.8 Inspector: SHAP bars and plain names
- [x] P11.9 Inspector: narrative, ATT&CK, graph-lane variant
- [x] P11.10 Inspector: follow mode, pinning, request limit
- [x] P11.11 ScoresPanel
- [x] P11.12 BreakerPanel: cells and block list
- [x] P11.13 SpeedPanel and drift
- [x] P11.14 ChainRibbon rows and log count
- [x] P11.15 Screenshots at both sizes; fix overflow
- [x] P11.16 All web checks
- [x] P11.gate

## P12: Actions: release, verify, tamper, honeypot, keyboard
- [x] P12.1 Toast component (single element, polite live region)
- [x] P12.2 Release button and released state
- [x] P12.3 Verify chain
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
