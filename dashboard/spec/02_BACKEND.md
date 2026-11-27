# Backend: `dashboard/server/`

FastAPI app that imports the KRONUS code in-process. Data shapes are in
`contract.py` (imported as `C`). Construct only contract models for output.
The acceptance tests show exact names and signatures; read the test for a module
before writing it.

```
server/__init__.py  contract.py (frozen)  paths.py  preflight.py  __main__.py
server/datasets.py  profiles.py  introspect.py  metrics.py  benchmark.py
server/scenario.py  live.py      runner.py      app.py      evidence.py
requirements.txt  (dashboard/requirements.txt: -r ../requirements-dev.txt)
```
Nothing new is installed: FastAPI, uvicorn, httpx, numpy, pandas, xgboost,
asyncssh, pytest and ruff already come from the repo's requirements.

## paths.py
`REPO_ROOT = Path(__file__).resolve().parents[2]`.
`opa_binary(root) -> str | None`: env `KRONUS_OPA` (return it only if the file
exists, else None), then `<root>/bin/opa` (`opa.exe` on Windows), then
`shutil.which("opa")`.

## preflight.py
`run_preflight(root) -> list[C.CheckItem]`, ids in this order:
`python_packages` (fastapi uvicorn pydantic numpy pandas xgboost autograd
asyncssh importable), `opa` (found **and** `opa version` exits 0),
`bouncer_model` (`models/registry/bouncer/bouncer.json`), `detective_model`
(`models/registry/detective/detective.npz`), `nsl_kdd_test`
(`data/real/KDDTest+.txt`), `nsl_kdd_train` (`data/real/KDDTrain+.txt`),
`web_build` (`dashboard/web/dist/index.html`). Failed items carry a `fix` with the
exact command (model training: `python -m services.bouncer.train`,
`python -m services.detective.train --limit 20000 --epochs 4`; data:
`python scripts/download_data.py`; OPA: see docs/setup.md, put binary in bin/;
web: `cd dashboard/web && npm ci && npm run build`).

## __main__.py
`python -m dashboard.server [--host 127.0.0.1] [--port 8800] [--check]`. Print one
line per check (`[ok]`/`[!!]`, detail, fix). `--check` exits 0 when every check
except `web_build` passes, else 1. Import `create_app` **inside** `main` after the
check (so `--check` works before app.py exists). Run uvicorn with
`timeout_graceful_shutdown=3`.

## datasets.py
`NSL_TEST_SHA256 = "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84"`,
`NSL_TRAIN_SHA256 = "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95"`.
`class DatasetError(ValueError)`; `@dataclass LoadedDataset(info: C.DatasetInfo, rows: list)`.

`detect_format(path)` reads the first line (`utf-8-sig`):
- 43 comma fields and field 2 in tcp/udp/icmp → `nsl_kdd`
- header ⊇ source_ip,dest_ip,dest_port,protocol,bytes,duration_ms → `kronus_csv`
- header has `Inbound` or `SimillarHTTP` → error: CIC-DDoS2019 is not supported
  for replay; its results are on the Evidence screen
- ⊇ Source IP, Destination IP, Flow Duration, Label, Total Length of Fwd Packets → `cic_ids2017`
- ⊇ Dst Port, Protocol, Timestamp, Flow Duration, TotLen Fwd Pkts, TotLen Bwd Pkts, Label → `cicids2018`
- ⊇ attack_cat, proto, dur, sbytes, dbytes → `unsw_nb15`
- Flow Duration + Label without Source IP → error naming the TrafficLabelling files
- otherwise → error starting "Unrecognised file format." listing what is supported
CIC headers have leading spaces: strip names and quotes.

`load_dataset(path, dataset_id, name, max_rows=200_000)`: SHA-256 of the original
file (chunked). For header-based formats with a label column (cic: `Label`,
unsw: `attack_cat`, generic: `label` if present) and more than `max_rows` data
rows, first write a temporary sample: per label quota, rarest labels first
(`quota = min(count, max(1, remaining // labels_left))`), keeping the **first** rows
of each label in file order; mark `truncated` and add a warning mentioning
"rows". Call the repo loader (cicids2018 with `sample_per_file=None,
with_features=False`). Any loader exception becomes `DatasetError`. Zero rows is
an error. Slice to `max_rows` as a last resort.
Generic CSV loader: build `NSLKDDRow`s; unknown protocol → other; integer
bytes/duration, non-negative; empty port → None; label map
benign/normal→normal, flood/dos→dos, port_scan/probe→probe, empty or no column →
`unlabelled`, anything else → other. A bad row raises
`DatasetError("Line N: …")` (header is line 1).
Info: `categories` = count per category; `labelled` = not only unlabelled;
`hosts` and `provenance`:

| format | hosts | provenance (use this wording) |
|---|---|---|
| nsl_kdd | reconstructed_label_informed | NSL-KDD has no IP addresses. twin/nsl_kdd.py rebuilds them, and uses the attack category to decide which rows share a source host. |
| unsw_nb15 | reconstructed_label_informed | These UNSW-NB15 files have no IP addresses. twin/unsw_nb15.py rebuilds them using the attack category. |
| cicids2018 | reconstructed | These CSE-CIC-IDS2018 files have no source or destination addresses. twin/cicids2018.py rebuilds them. |
| cic_ids2017 | real | Source and destination addresses come from the capture itself. |
| kronus_csv | real | Addresses are taken from your file as given. |

Extra warnings: sha equals the train file → "This is the training file for the
default models. Scores on it are not a test result."; unlabelled → "No labels in
this file, so no accuracy can be computed."

## profiles.py
`@dataclass LoadedProfile(info, bouncer, detective)`.
`discover_profiles(root)`: `models/registry` (id `registry`, label "Default
models", trained_on "NSL-KDD") and each `models/experiments/<name>` (id
`experiments/<name>`, label "Experiment: <trained_on>"), listed only when
`bouncer/bouncer.json` or `detective/detective.npz` exists. trained_on:
repo_data NSL-KDD, cic_ids2017 CIC-IDS2017, unsw_nb15 UNSW-NB15, cicids2018
CSE-CIC-IDS2018, cicddos2019 CIC-DDoS2019, dohbrw2020 CIRA-CIC-DoHBrw-2020,
dnsexf2021 CIC-Bell-DNS-EXF-2021, ciciot2023 CIC IoT 2023, else the folder name.
`load_profile(id, root)` → loads existing lanes (missing lane None); unknown id → KeyError.
`run_caveats(ds_info, profile_info, mode, stream_order) -> list[str]`, in order:
provenance if hosts is not real; the dataset warnings; if profile.trained_on
differs from the dataset family (nsl_kdd NSL-KDD, cic_ids2017 CIC-IDS2017,
unsw_nb15 UNSW-NB15, cicids2018 CSE-CIC-IDS2018, kronus_csv "your own CSV") →
"Cross-dataset run: the models were trained on X, this data is Y. Do not expect
the published scores."; else if an experiment profile other than repo_data →
"These models were trained on part of this dataset family, so some rows may
overlap their training data."; benchmark → "Benchmark replay follows the repo's
own evaluation procedure. Only the reveal order on screen is shuffled."; live →
the scenario or file-order sentence ("Scenario order replays selected segments, so
live scores differ from the benchmark scores." / "File order mixes traffic types,
so live scores differ from the benchmark scores."), "Blocks are in-memory records.
No firewall rule is changed.", "Speed is limited by one OPA process per decision
and is not the README throughput target."

## metrics.py
`make_tally(tp=0, fp=0, tn=0, fn=0, excluded=0) -> C.Tally`: precision, recall,
f1 = 2tp/(2tp+fp+fn), accuracy; each None when its denominator is zero.
`RunningTally.add(truth: bool|None, predicted: bool)` (None → excluded), `.tally()`.

## introspect.py
`bouncer_explain(model, features) -> dict`: keys `p_flood` (model.predict_proba),
`margin` (booster output_margin), `contributions` (booster
`predict(DMatrix(..., feature_names=FEATURE_NAMES), pred_contribs=True)`, per
feature), `bias` (last column), `temperature` (model._scaler.temperature).
`detective_explain(model, snapshot, verdict=None, k=3) -> dict`: `probs` (softmax
over logits, three class names), `nodes` (C.GraphNodeView), `edges`
(C.GraphEdgeView, id "src->dst", attention = rollout value,
`in_pipeline_evidence` = id in verdict.evidence.edge_ids), `evidence`
(C.EvidenceInfo: method, edge_ids, `tied_edges` = count with attention ≥ k-th
highest − 1e-6, k, `discriminative` = tied_edges ≤ k).

## benchmark.py
`BenchmarkRun(dataset, profile, seed=7, root=REPO_ROOT)`; unlabelled → DatasetError.
`lanes()`: "bouncer" if model, some dos rows and some non-dos rows; "detective" if
model, normal and probe rows. `items(lane)` (cached): bouncer = every row via
`build_feature_matrix`, `score` = p, predicted = p ≥ 0.5, id = str(row position in
X); detective = `build_labeled_snapshots(rows, limit=20000)`, truth = port scan,
predicted = verdict label != benign, score = 1 − p(benign), id = window id. Then
shuffle with `np.random.default_rng(seed).permutation`.
`done(lane) -> C.BenchDone`: tally over all items. `headline` rounded to 4:
bouncer = the tally's binary values; detective = macro average of precision,
recall, f1 over the two classes (attack tally and its mirror), accuracy as is.
`committed` and parity only when profile is registry or experiments/repo_data,
dataset sha is NSL_TEST_SHA256, not truncated, and
`results/experiments/repo_data_metrics.json` exists under `root`: committed =
its precision/recall/f1/accuracy for the lane; parity "match" iff
(tn,fp,fn,tp) equals its confusion matrix, else "differs" with both listed in
`parity_note`; match note "Confusion matrix identical to the committed result."
Otherwise `not_applicable`, committed None, and a note saying committed results
exist only for NSL-KDD KDDTest+ with the NSL-KDD profile.

## scenario.py
`T0 = 2026-01-01T00:00:00Z`, `SPACING = 20 ms`, `CHAPTER_GAP = 120 s`,
`@dataclass Step(kind: "chapter"|"event", chapter=None, row=None, ts=None)`,
`build_stream(rows, order, cap=5000)`. Scenario segments (id, category, slice of
that category's rows, title, caption):

| id | rows | title | caption |
|---|---|---|---|
| calm | normal 0:200 | Ordinary traffic | Only benign flows. Both lanes should stay quiet. |
| flood | dos 0:250 | Flood | Denial-of-service flows. Watch the fast lane and the circuit breaker. |
| scan | probe 0:400 | Port scan | Probe flows. The graph lane judges each 2 second window. |
| calm2 | normal 200:400 | Quiet again | Benign flows after the attacks. |
| flood2 | dos 250:500 | Second flood | Pick a blocked host and mark it a false positive. |
| mixed | file 0:300 | File order | The first 300 rows as stored, mixed together. |
| lull | normal 400:500 | Lull | Benign flows. The block limit resets, ready for the honeypot. |

Empty segments are omitted; chapter `index` counts emitted chapters. Events are
SPACING apart; each later chapter starts CHAPTER_GAP later (so the breaker's
minute resets between chapters). `file` order: one chapter id "file", title "File
order", caption "Rows replayed in the order they are stored.", first `cap` rows.
Scenario with no dos or probe rows falls back to file order. Row order is never
shuffled.

## live.py: `LiveSession`
`LiveSession(dataset, profile, run_id, order, db_path, emit, opa_binary="opa",
root=REPO_ROOT)`; needs both models (else DatasetError). `emit(kind, payload)`.
Attributes `steps`, `total`, `processed`. `self.sys` is created in `await start()`.

`start()`: SQLiteLogbookStore(db_path); wrap its `append` to also record a
`C.LogRow` (index, ids, ts iso, hashes, summary = the payload's tier/label/action/
verdict_was values joined by spaces). KronusSystem with InMemoryEventBus,
ResponseEngine(PolicyClient(opa_binary, root/"policy")), offline explainer, a
DriftWatcher with a dummy baseline. Replace `_graph_builder` with a subclass that
remembers the last closed snapshot **and the events in it** (copy `_buffer` before
calling super in `ingest` and `flush`). Wrap the featurizer's `features_for` to
capture each feature dict. Time the model calls and `decide` with **per-session
proxy objects**: never assign attributes on the loaded model objects, which are
shared between runs.

`step_one() -> "chapter" | "event" | None`: chapter steps emit `chapter`. Events:
`flow_row_to_event(row, ts)`, `ingest_event(event, now=ts)`, replay clock = ts.
Bouncer decision is `decisions[0]`; count actions as `"<action>:<reason>"`; store
a verdict detail; p = bouncer_explain p_flood; Bouncer tally truth = category dos
(unlabelled excluded), predicted p ≥ 0.5; append a `C.FlowMark` (`i` = 0-based
position). If a detective verdict came out, count its decision and emit `window`.
`window`: composition = categories of the member events; truth = benign (only
normal), port_scan (only probe), mixed (several), other; detective tally uses only
benign/port_scan windows (predicted = label != benign), others counted in
`windows_mixed` and `excluded`; `chapter_id` = chapter of the first member;
decision None for the final flushed window.

`tick() -> C.Tick` returns the cumulative snapshot and **drains** the flows buffer;
`tick_snapshot()` the same without draining. `sim_ms` = replay clock − T0.
`events_per_s` = rate over the last 3 s of wall time, 0 after finish. `wall_ms` =
since the first event, frozen at finish. breaker used/limit/tripped at the replay
clock; blocks = unexpired active blocks with remaining seconds on the replay clock
(keep reversed ones, flagged). latency: five LatencyStat (ingest_to_block only for
events whose bouncer decision blocked, target 400; decoy_to_block target 200; the
rest no target), p50/p95 over the last 500, None when empty. log_tail = newest 12.

`finish()` (once): flush the last window (emit `window`, no decision),
`drain_explanation_jobs`, emit `tick`, `drift`, `run_finished(state="idle",
summary={processed, windows, actions})`.
`drift()`: available only for registry / experiments/repo_data with KDDTrain+
present and some live features: baseline = `build_feature_matrix(load_nsl_kdd(train))`
(cache it), live = last 500 feature dicts, `per_feature_drift`; else available
False with a reason.
`advance_clock(seconds)`: moves the replay clock (only after the stream ends).
`decoy(C.DecoyRequest, origin="simulated", session=None)`: build a DecoySession at
the replay clock (port 22, ends 1.2 s later) unless given;
`handle_decoy_session`; time it; remember a verdict detail (tier decoy, label
decoy_interaction, confidence 1.0, same verdict_id as the decision); emit `decoy`
then `tick`.
`correct(C.CorrectionRequest) -> C.CorrectionEvent`: record_correction (ValueError
→ KeyError); `still_blocked` from `is_blocked`; emit `correction` then `tick`.
`verify() -> C.VerifyResult` with timing.
`tamper() -> C.TamperResult`: back the SQLite database up into a temporary copy,
verify the copy, change the `action` field of the first policy_decision payload
(dry_run↔block), verify again. The real log is never modified.
`start_honeypot(port, expose_on_lan)`: asyncssh server on 127.0.0.1 (0.0.0.0 only
if asked) using the repo's `_DecoySSHServer` and `_handle_shell` with a generated
host key; completed sessions call `decoy(..., origin="ssh", session)` on the loop.
`honey_status()`, `stop_honeypot()` (await wait_closed), `close()` (honeypot,
system, logbook).
`verdict_detail(verdict_id) -> C.VerdictDetail` (unknown → KeyError): bouncer
verdicts include features, SHAP values and p_flood; narrative = explainer on the
**real stored verdict object** (benign: "Benign. No technique attributed.");
attck_id from lookup_technique; decision and target as recorded.
Every emitted payload must be JSON-safe (no NaN, no numpy types).
