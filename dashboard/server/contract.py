"""KRONUS dashboard wire contract.

This file is part of the spec and is FROZEN: the acceptance tests, the recorded
fixtures and dashboard/web/src/contract.ts all depend on these exact names.
If something here looks wrong, stop and tell the human. Do not "fix" it.

Every message on the SSE stream is an `Envelope`. `Envelope.data` validates
against the model registered for `Envelope.type` in `PAYLOADS`.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

Mode = Literal["benchmark", "live"]
StreamOrder = Literal["scenario", "file"]
Lane = Literal["bouncer", "detective"]
Truth = Literal["benign", "port_scan", "mixed", "other"]
Action = Literal["block", "dry_run", "allowlist_exempt", "throttled"]
RunState = Literal["running", "paused", "idle", "finished", "stopped", "error"]


class Wire(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- catalogue -------------------------------------------------------------

class CheckItem(Wire):
    id: str
    ok: bool
    detail: str
    fix: str | None = None


class ProfileInfo(Wire):
    id: str                      # "registry" or "experiments/<name>"
    label: str
    has_bouncer: bool
    has_detective: bool
    trained_on: str


class DatasetInfo(Wire):
    id: str
    name: str
    format: Literal["nsl_kdd", "cic_ids2017", "unsw_nb15", "cicids2018", "kronus_csv"]
    rows: int
    truncated: bool
    sha256: str
    categories: dict[str, int]
    labelled: bool
    hosts: Literal["real", "reconstructed", "reconstructed_label_informed"]
    provenance: str              # one or two plain sentences shown in the UI
    warnings: list[str]


# --- shared pieces ----------------------------------------------------------

class Tally(Wire):
    """Binary confusion counts. precision/recall/f1/accuracy are None when
    their denominator is zero; the UI must show a dash, never 0 or 100%."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    excluded: int = 0            # items with no usable ground truth
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    accuracy: float | None = None


class DecisionInfo(Wire):
    decision_id: str
    verdict_id: str
    target_ip: str
    action: Action
    reason_codes: list[str]
    ttl_seconds: int | None
    policy_version: str


class BlockInfo(Wire):
    target_ip: str
    decision_id: str
    ttl_remaining_s: float       # measured on the replay (simulated) clock
    reversed: bool


class BreakerInfo(Wire):
    used: int
    limit: int
    tripped: bool


class LatencyStat(Wire):
    name: Literal["ingest_to_block", "bouncer_infer", "detective_infer",
                  "policy_decide", "decoy_to_block"]
    n: int
    p50_ms: float | None
    p95_ms: float | None
    target_ms: float | None      # SLO from README.md, None when there is none


class FlowMark(Wire):
    i: int                       # position in the replayed stream
    src: str
    dst: str
    port: int | None
    category: str                # ground truth category from the loader
    verdict_id: str
    p_flood: float
    label: str                   # Bouncer verdict label
    action: Action
    reason: str


class GraphNodeView(Wire):
    id: str
    degree_in: float
    degree_out: float
    bytes_total: float
    ports: int


class GraphEdgeView(Wire):
    id: str                      # "src->dst"
    src: str
    dst: str
    bytes: float
    flows: int
    attention: float
    in_pipeline_evidence: bool


class EvidenceInfo(Wire):
    method: str
    edge_ids: list[str]          # exactly what the pipeline put on the verdict
    tied_edges: int              # edges scoring >= the k-th highest score
    k: int
    discriminative: bool         # False => the UI must not present edges as "why"


class LogRow(Wire):
    index: int
    entry_id: str
    entry_type: str
    actor: str
    ts: str
    prev_hash: str
    entry_hash: str
    summary: str


# --- stream payloads --------------------------------------------------------

class RunStarted(Wire):
    mode: Mode
    dataset: DatasetInfo
    profile: ProfileInfo
    stream_order: StreamOrder | None
    total_events: int
    caveats: list[str]


class RunState_(Wire):
    state: RunState
    speed: float                 # same meaning as StartRun.speed


class Chapter(Wire):
    index: int
    id: str
    title: str
    caption: str


class Tick(Wire):
    processed: int
    total: int
    sim_ms: int
    wall_ms: int
    events_per_s: float
    flows: list[FlowMark]        # every flow processed since the previous tick
    actions: dict[str, int]      # cumulative, keys "<action>:<reason>"
    bouncer: Tally
    detective: Tally
    windows_mixed: int
    breaker: BreakerInfo
    blocks: list[BlockInfo]
    latency: list[LatencyStat]
    log_entries: int
    log_tail: list[LogRow]       # newest <= 12 rows, oldest first


class Window(Wire):
    index: int
    window_id: str
    verdict_id: str
    chapter_id: str              # chapter of the window's FIRST flow
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]
    flows: int
    composition: dict[str, int]
    truth: Truth
    probs: dict[str, float]      # keys benign, port_scan, lateral_movement
    label: str
    confidence: float
    evidence: EvidenceInfo
    decision: DecisionInfo | None  # None for the final flushed window


class VerdictDetail(Wire):
    """GET /api/runs/{run_id}/verdicts/{verdict_id}"""

    verdict_id: str
    tier: Literal["bouncer", "detective", "decoy"]
    label: str
    confidence: float
    target_ip: str
    features: dict[str, float] | None
    contributions: dict[str, float] | None  # XGBoost SHAP, log-odds
    bias: float | None
    margin: float | None
    temperature: float | None
    p_flood: float | None
    decision: DecisionInfo | None
    attck_id: str | None
    narrative: str


class Decoy(Wire):
    origin: Literal["simulated", "ssh"]
    source_ip: str
    credentials: list[str]
    commands: list[str]
    verdict_id: str
    confidence: float
    decision: DecisionInfo
    latency_ms: float


class CorrectionEvent(Wire):
    target_ip: str
    is_false_positive: bool
    operator: str
    still_blocked: bool


class Drift(Wire):
    available: bool
    reason: str | None
    scores: dict[str, float]
    threshold: float
    breached: bool
    n_live: int


class BenchItem(Wire):
    truth: int                   # 1 = attack, 0 = not
    score: float                 # probability of the attack class
    predicted: int
    id: str


class BenchTick(Wire):
    lane: Lane
    revealed: int
    total: int
    tally: Tally
    items: list[BenchItem]       # revealed since the previous tick


class BenchDone(Wire):
    lane: Lane
    tally: Tally
    headline: dict[str, float]   # precision, recall, f1, accuracy as the repo defines them
    committed: dict[str, float] | None
    parity: Literal["match", "differs", "not_applicable"]
    parity_note: str


class RunFinished(Wire):
    state: Literal["finished", "idle", "stopped"]
    summary: dict[str, Any]


class RunError(Wire):
    message: str
    hint: str | None


PAYLOADS: dict[str, type[Wire]] = {
    "run_started": RunStarted,
    "run_state": RunState_,
    "chapter": Chapter,
    "tick": Tick,
    "window": Window,
    "decoy": Decoy,
    "correction": CorrectionEvent,
    "drift": Drift,
    "bench_tick": BenchTick,
    "bench_done": BenchDone,
    "run_finished": RunFinished,
    "run_error": RunError,
}


class Envelope(Wire):
    seq: int                     # starts at 1, +1 per message, per run
    run_id: str
    type: str
    data: dict[str, Any]


# --- requests / responses ----------------------------------------------------

class StartRun(Wire):
    dataset_id: str
    profile_id: str
    mode: Mode
    stream_order: StreamOrder = "scenario"
    # live: events per second (default 20).
    # benchmark: reveal-rate multiplier (default 1.0 = full reveal in about 20 s).
    speed: float | None = None
    seed: int = 7


class Control(Wire):
    action: Literal["pause", "resume", "stop", "speed", "step"]
    value: float | None = None


class DecoyRequest(Wire):
    source_ip: str = "203.0.113.66"
    credentials: list[str]
    commands: list[str]


class CorrectionRequest(Wire):
    target_ip: str
    is_false_positive: bool
    operator: str


class HoneypotRequest(Wire):
    enabled: bool
    port: int = 2222
    expose_on_lan: bool = False


class HoneypotStatus(Wire):
    enabled: bool
    host: str | None
    port: int | None
    sessions: int


class TamperResult(Wire):
    entry_index: int
    field: str
    before: str
    after: str
    intact_before: bool
    intact_after: bool
    broken_at_index: int | None
    operated_on_copy: Literal[True]


class VerifyResult(Wire):
    intact: bool
    broken_at_index: int | None
    entries: int
    took_ms: float


# --- REST responses ----------------------------------------------------------

class Health(Wire):
    status: Literal["ok"]
    checks: list[CheckItem]


class Catalog(Wire):
    datasets: list[DatasetInfo]
    profiles: list[ProfileInfo]


class RunCreated(Wire):
    run_id: str


class EventsPage(Wire):
    events: list[Envelope]       # envelopes with seq > after, oldest first
    last_seq: int
    state: RunState


class RunReport(Wire):
    run_id: str
    mode: Mode
    state: RunState
    dataset: DatasetInfo
    profile: ProfileInfo
    processed: int
    bouncer: Tally | None        # live mode
    detective: Tally | None      # live mode
    actions: dict[str, int]
    latency: list[LatencyStat]
    log_entries: int
    chain: VerifyResult | None   # live mode
    bench: list[BenchDone]       # benchmark mode
    caveats: list[str]


class LaneResult(Wire):
    status: Literal["reported", "below_slo", "skipped", "not_reportable"]
    precision: float | None
    recall: float | None
    f1: float | None
    accuracy: float | None
    confusion_matrix: list[list[int]] | None
    note: str | None             # skip reason / why not reportable


class ExperimentRow(Wire):
    id: str                      # "A" .. "H"
    name: str
    dataset: str
    hosts: Literal["real", "reconstructed", "reconstructed_label_informed"]
    bouncer: LaneResult
    detective: LaneResult
    notes: list[str]
    source_file: str             # repo-relative path the numbers were read from


class EvidenceReport(Wire):
    slo_f1: float
    rows: list[ExperimentRow]

