# Facts about the repository you are building on

Verified against commit `ca58368`. If the code you see differs, the code wins.
Read a file before you call it.

## Layout

`libs/` (schemas, constants, event bus) · `services/` (bouncer, detective, decoy,
response_engine, logbook, llm_explainer, drift_watcher, graph_builder,
telemetry_exporter) · `pipeline/kronus_system.py` · `twin/` (dataset loaders) ·
`policy/response.rego` · `api/` (existing API; we do not use or change it) ·
`results/experiments/*_metrics.json` (committed results) · `scripts/` · `tests/`.

`models/registry/`, `models/experiments/`, `data/real/`, `bin/` are git-ignored
and local. `pyproject.toml` sets `pythonpath=["."]`, `asyncio_mode="auto"`, ruff
line length 100 with rules E,F,W,I,UP,B.

## Signatures

```python
# pipeline/kronus_system.py
KronusSystem(bus, bouncer, detective, response_engine, logbook, explainer, drift_watcher)
await sys.start();  await sys.stop()
outcome = await sys.ingest_event(event, now)     # Outcome: bouncer_verdict, detective_verdict|None,
                                                 # decisions[0]=bouncer, decisions[1]=detective if any
verdict = sys.flush_graph_window(now)            # NOT async; not sent to policy or logbook
outcome = await sys.handle_decoy_session(session, now)
await sys.record_correction(target_ip, is_false_positive, operator)   # ValueError: unknown ip
await sys.drain_explanation_jobs()
# private attributes the dashboard reads or wraps:
# sys._featurizer, sys._graph_builder, sys._bouncer, sys._detective,
# sys._response_engine, sys._explainer
# The detective's policy target is evidence.node_ids[0] when present, else event.source_ip.

# services
InMemoryEventBus()                                       # libs/event_bus.py
ResponseEngine(PolicyClient(binary_path=..., policy_dir=...))
  .decide(...)  .is_blocked(ip, now)  ._active_blocks{ip: ActiveBlock(target_ip, decision_id,
  expires_at, reversed)}  ._circuit_breaker._action_times, ._circuit_breaker._max,
  ._circuit_breaker.is_tripped(now)                      # 20 blocks per rolling minute
SQLiteLogbookStore(path)   await .append(entry_type, payload, actor)  await .read_all()
  await .verify_chain() -> (ok, broken_index|None)   await ._tamper_for_testing(entry_id, payload)
  .close()   ._conn (sqlite3 connection; use .backup() to copy)
LLMExplainer(api_key="")         # offline. .explain(verdict, job_id=...) -> .narrative
lookup_technique(Label(x))       # services/llm_explainer/attck_kb.py -> .technique_id | None
DriftWatcher(baseline_features={name: np.ndarray})
per_feature_drift(expected, actual) -> {name: psi};  PSI_DRIFT_THRESHOLD = 0.2   # drift_watcher/metrics.py
WindowedGraphBuilder(window_seconds=2.0)  .ingest(event) -> snapshot|None  .flush(end_time)
  ._buffer holds the events of the open window
FlowFeaturizer().features_for(event) -> dict of FEATURE_NAMES
FEATURE_NAMES = ['event_rate','byte_rate','dest_port_entropy','unique_dest_count',
                 'avg_duration_ms','same_dest_ratio']
BouncerModel.load(dir)  .predict_proba(X) -> p(flood)  .predict_verdict(features, window_id)
  ._booster (xgboost Booster)  ._scaler.temperature
build_feature_matrix(rows) -> (X, y)          # services/bouncer/train.py; y = 1 for dos;
                                              # replays dos and non-dos as separate streams
DetectiveModel.load(dir)  .params  .predict_verdict(snapshot, window_id, top_k_evidence=3)
forward_with_attention(params, node_feats, src_idx, dst_idx, edge_feats) -> (logits[3], rollout[edges])
snapshot_to_arrays(snapshot) -> (node_feats, src_idx, dst_idx, edge_feats, node_ids, edge_pairs)
  # class order: benign, port_scan, lateral_movement
  # a verdict in the 0.50-0.85 band is relabelled "uncertain"
build_labeled_snapshots(rows, limit) -> [(snapshot, Label)]   # services/detective/train.py;
                                              # normal and probe replayed separately
DecoySession(source_ip, dest_port, credentials_tried, commands_typed, started_at, ended_at)
_DecoySSHServer(on_session_complete), _handle_shell     # services/decoy/ssh_honeypot.py
flow_row_to_event(row, ts=...)                # services/telemetry_exporter/converters.py
load_nsl_kdd(path)                                                   # twin/nsl_kdd.py
load_cicids2017(path, limit=None, sample_per_file=None)              # twin/cicids2017.py
load_unsw_nb15(path, limit=None, sample_per_file=None)               # twin/unsw_nb15.py
load_cicids2018(path, limit=None, sample_per_file=60000, stride=None, with_features=True)
# all return list[NSLKDDRow(source_ip, dest_ip, source_port, dest_port, protocol, total_bytes,
#   duration_ms, raw_label, category, kronus_label, difficulty, features, origin)]
# category: normal, dos, probe, r2l, u2r, ... depending on the loader
```

Schemas are Pydantic models in `libs/schemas.py`; enums in `libs/constants.py`
are `str` enums (`PolicyAction`: block, dry_run, allowlist_exempt, throttled;
`AuditEntryType`: detection, explanation, policy_decision, enforcement,
correction). `AuditLogEntry` fields: entry_id, prev_hash, entry_hash, ts,
entry_type, payload, actor (`system` or `operator:<id>`).

## Policy (`policy/response.rego`)

`uncertain` → dry_run/gray_zone. benign or confidence < 0.50 →
dry_run/below_gray_zone. 0.50–0.85 → dry_run/gray_zone. ≥ 0.85: allowlisted →
allowlist_exempt/on_allowlist; breaker tripped → throttled/circuit_breaker_exceeded;
else block/confidence_above_threshold with ttl 900 s. A window already acted on →
dry_run/window_already_resolved.

## Traps

- The existing `api/` and its drift baseline are not used by the dashboard.
- `drain_explanation_jobs` rebuilds verdicts without detective evidence. For the
  inspector, call `explainer.explain` on the real verdict object on demand.
- A correction for an unknown address raises `ValueError`.
- `flush_graph_window` produces a verdict with no policy decision.
- `build_feature_matrix` and `build_labeled_snapshots` regroup rows by category.
  Benchmark mode must use them unchanged; live mode must not.
- Each OPA decision spawns a process (about 16–22 ms measured). Do not "optimise"
  this by bypassing OPA.
- Results JSON: each file has `bouncer`, `detective`, `dataset`. A lane may be
  `{"skipped": ...}` or absent, or have `reportable_as_detection: false` with
  `why_not_reportable`. Confusion matrices are `[[tn, fp], [fn, tp]]`.
