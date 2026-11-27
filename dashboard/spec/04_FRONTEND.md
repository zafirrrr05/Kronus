# Front end: `dashboard/web/`

React 19, TypeScript (strict), Vite, Zustand, Canvas 2D and plain SVG/DOM. No
router, UI kit, chart library or animation library. Everything is bundled; fonts
come from the `@fontsource` packages already in `package.json`.

## Files

```
src/main.tsx            fonts, styles, <App/>            (starter provided)
src/App.tsx             header + the four screens        (starter provided)
src/styles/tokens.css   verbatim copy of design/src/tokens.css
src/styles/app.css      port of design/src/styles.css (split per screen if large)
src/contract.ts         generated, frozen
src/lib/format.ts       pct, clock, num, f3, plain-word label maps
src/lib/outcome.ts      outcomeOf(action, reason)
src/api/client.ts       one typed function per endpoint in 03_API.md
src/api/stream.ts       the event stream connection
src/store/types.ts      frozen
src/store/reduce.ts     pure reducer
src/store/app.ts        zustand store: screen, selection, run view state, toast, drawer, theme
src/components/         Header, Toast, EmptyState, small shared pieces
src/screens/            Setup, Benchmark, Live, Evidence
src/live/               ChapterStrip, StageView, ChainRibbon, Inspector, GraphPanel,
                        ScoresPanel, BreakerPanel, SpeedPanel, HoneypotDrawer
src/stage/geometry.ts   timings, scale, rows (re-exports outcomeOf)
src/stage/stage.ts      canvas class
src/graph/layout.ts     components, layout, topFanOut
src/graph/draw.ts       canvas drawing
src/bench/hist.ts       histogram drawing
src/hooks/              useKeyboard, useCanvasSize
```

## lib
`pct(v, digits = 1)`: `"–"` for null/undefined, else `(v*100).toFixed(digits)+"%"`.
`clock(seconds)`: `m:ss`, floored, never below `0:00`.
`outcomeOf(action, reason)`: block → "block"; throttled → "throttled";
allowlist_exempt → "exempt"; dry_run + gray_zone → "review"; else "logged".

## Reducer (`store/reduce.ts`)
Exports `initialState()` and `reduce(state, message)` exactly as typed in
`types.ts`. Rules: pure (never mutate input); same run and `seq <= lastSeq` →
return **the same object**; a `run_started` with a new run id starts from
`initialState()`; other messages from a different run are ignored; every applied
message sets `lastSeq`. `tick` appends flows (keep the newest FLOW_LIMIT), adds to
`flowCount`, stores the tick with `flows: []`, derives `outcomes` from
`tick.actions` keys `"action:reason"` with `outcomeOf`. `window` appends and
empties `nodes`/`edges` on all but the newest WINDOW_GRAPH_LIMIT. `bench_tick`
sets revealed/total/tally and adds each item to `hist.attack` or `hist.benign` at
bin `min(BINS-1, floor(score*BINS))`.

## Connection (`api/stream.ts`)
`EventSource('/api/runs/{id}/stream?after=0')`. Queue messages and apply them in
one store update per animation frame. When a `run_state` is stopped, finished or
error, **close** the EventSource (otherwise the browser reconnects for ever). Keep
it open while idle. If it reaches `CLOSED` unexpectedly, reconnect after 1 s with
`after=lastSeq`; show a quiet "Reconnecting to the server" banner meanwhile. Only
one connection at a time; starting a run closes the previous one.

Survive a reload: keep the run id in `sessionStorage` (`kronus.run`, wrapped in
try/catch) and the screen in the URL (`?screen=setup|bench|live|evidence`,
`history.replaceState`). On load, reconnect a stored run from `after=0`. If the
server no longer knows it, forget it and show Set up.

Never make a request you expect to fail (a failed request prints a console error
and fails the browser tests): fetch verdict details and honeypot status only for a
live run that has not stopped.

## Header (all screens)
Brand, nav (`nav-setup`, `nav-bench`, `nav-live`, `nav-evidence`,
`aria-current="page"`), dataset and model name, run controls when a run exists:
`pause` (label Pause/Resume), `step` (enabled only while paused), `speed`
(`<select>`; live values 5,10,20,50,100,200; benchmark 0.5,1,2,5,10,20),
`run-state` (`data-state` = the contract state, with a plain word), `honeypot-open`
(live only), projector button. Controls send `/control` and reflect the **server's**
state; they do not assume success.

## Set up
Three columns (mockup `#setup`). `upload-input` (a real file input inside the drop
zone; also handle drag and drop; clear its value after each upload; show progress
text while the server parses). `dataset-card-<id>`: name, row count, category
bar with legend, hosts note, warnings. Server error text in `setup-error`; keep
existing cards. Mode choices `mode-benchmark`, `mode-live` (explain each in one
sentence; live also offers order: guided story or file order). `profile-<id>`.
`caveats`: the selected dataset's provenance and warnings, plus any cross-dataset
warning. `check-<id>` for every health check with `data-ok="true|false"` and the
fix command when false. `start-run`: disabled with a stated reason when the
combination cannot run (unlabelled benchmark, missing lane for live, failed OPA
check). On success store the run, connect, switch to `bench` or `live`.
Defaults: first dataset, `registry` profile, live mode.

## Benchmark
One card per lane from `state.bench` (mockup `#bench`): revealed count in
`bench-revealed-<lane>` (digits only inside this element), histogram canvas,
confusion counts in `cm-<lane>-tp|fp|fn|tn` (digits only), precision, recall, F1,
accuracy (live tally while running; `done.headline` when finished, labelled
"macro" for the graph lane), and `bench-parity-<lane>` with `data-parity`
"pending" until done, then the server's value, showing `parity_note` and the
committed F1. "match" is green with a check mark; "differs" amber;
"not_applicable" neutral. Never show a match the server did not send. A lane that
will not run says why. Run caveats are visible.

## Live
Layout of mockup `#live`: chapter strip; stage + chain ribbon with the inspector at
the right; four bottom panels.

- **ChapterStrip**: one segment per chapter received so far, current one
  highlighted, its title and caption, an overall progress bar and
  `processed` / `total` (digits only inside each element). Do not hard-code chapter
  sizes.
- **StageView** (`stage` is the element the test screenshots): a canvas driven by
  `stage.ts` in its own animation loop, outside React renders. The four outcome
  counts are **also** rendered as DOM elements `count-block`, `count-throttled`,
  `count-review`, `count-logged` positioned over the outcome rows (the canvas does
  not draw the numbers), each showing `outcomes[x] − particles still in flight`.
  When the stream is idle and animation ends they equal the server's counts.
  Spread the flows of one tick across the next 100 ms. After a reload or a large
  batch (more than 120 flows at once) spawn only the newest 40. Graph slots show
  `flowCount − sum(window.flows)`. Cap live particles at 400.
- **ChainRibbon**: newest 8 `log_tail` rows as linked blocks (short hash, entry
  type), `log-count`, `verify`, `tamper`. Results appear in the single `toast`
  element: "Chain intact: N entries checked in X ms" /
  "Edited <field> of entry N in a copy (<before> → <after>). Verification fails at
  entry M. The real log is untouched." Mark the broken block when visible.
- **Inspector** (`inspector`): lane tag, target address, confidence
  (`inspector-confidence`) with the meter and the 0.50/0.85 marks, label, outcome
  chip; for the fast lane the SHAP bars sorted by size with plain feature names and
  values; for the graph lane a sentence saying it judges the whole window; ATT&CK
  id and name; narrative (remove a leading "Window <id>: ", capitalise), marked
  "offline template, no LLM call". Follow mode: newest blocked flow, else newest
  flagged flow, else newest flow; in the scan chapter the newest port-scan window.
  Fetch at most one detail per second. Clicking a block row or the graph verdict
  pins that verdict; a "Follow latest" button unpins.
- **GraphPanel** (`graph`): canvas with the newest window, hosts and links count,
  the three class probabilities, what the labels in the window were (say "not
  scored" for mixed/other), the busiest source labelled "graph count" when it
  contacts at least 5 hosts, and, when `evidence.discriminative` is false, the
  warning "Model attention is tied across N of M links, so it cannot say which ones
  mattered." Highlight pipeline evidence edges only when discriminative. A list or
  tooltip gives each hovered host's counts.
- **ScoresPanel**: both tallies as counts plus precision, recall, F1; units
  (flows / windows) and the number of windows not scored; dashes when undefined.
- **BreakerPanel**: `breaker.used` of `limit` as cells, with the used number in
  `breaker-used`; active blocks newest first with time left (`clock`), "records
  only, no firewall change", and a button `release-<ip>` per block, which posts a
  false-positive correction (operator "presenter"). Released rows stay listed,
  struck through, button disabled. All rows reachable by scrolling inside the panel.
- **SpeedPanel**: measured flows/s now, p95 for each latency with its target marker
  when the server sends one, dashes when no samples, and one sentence that this
  single-process demo is far below the README throughput target. Drift: when
  `state.drift` exists show each feature's PSI against the threshold, or the reason
  it is unavailable.

## Honeypot drawer
`honeypot-drawer` (hidden when closed; Escape and Close close it). Plain sentence
about the decoy and its fixed 100% confidence. `decoy-sim` posts credentials
`["root:toor"]`, commands `["uname -a", "cat /etc/passwd"]`.
`honeypot-terminal` renders every decoy from state: origin, address, credentials,
commands, outcome, latency. `honeypot-port` (default 2222),
`honeypot-real-toggle` starts/stops the server, `honeypot-command` shows
`ssh -p <port> demo@127.0.0.1` while enabled ("any password works"). Show server
errors (for example port in use). Local-network exposure is a separate checkbox,
off by default, with a one-line warning.

## Evidence
From `/api/evidence`: one row per experiment `evidence-row-<id>` (id, name, host
provenance in words), one cell per lane `evidence-<id>-<lane>` with `data-status`;
dot on an F1 axis (lower bound = lowest value rounded down to 0.1), a line at
`slo_f1`, value with 3 decimals. below_slo says "below target". not_reportable
shows "n/a" and "not a valid detection result" and **never prints the number**
(note available on hover/focus). skipped says why. Expandable notes per row and the
source file path. The footnote of the mockup is kept.

## Keyboard
Space pause/resume, → step, P projector theme (`html[data-theme="projector"]`),
H honeypot drawer, Escape close. Ignore keys typed in inputs and selects; when a
button has focus let Space activate that button only. Focus is always visible.

## Layout
No document scroll at 1920×1080 or 1366×768 on any screen; panels scroll inside
themselves only where listed. On the live screen at 1366×768 the stage, inspector,
graph, breaker, verify and pause controls are visible. Empty states explain what to
do ("Start a run from Set up").

## Starter files
`main.tsx` and a one-line `App.tsx` already exist. There are no unit tests until
`activate.py` copies the frozen ones; add your own `*.test.ts(x)` beside modules
where useful.
