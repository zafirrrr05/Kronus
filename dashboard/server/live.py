"""Live defense: one flow at a time through the real KronusSystem, reported exactly.

The session owns its own pipeline objects (event bus, response engine, logbook, explainer,
graph builder). The loaded models are shared between runs, so they are wrapped in
per-session proxy objects and never modified.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import sqlite3
import tempfile
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import asyncssh
import numpy as np

from dashboard.server import contract as C
from dashboard.server.datasets import DatasetError, LoadedDataset
from dashboard.server.introspect import bouncer_explain, detective_explain
from dashboard.server.metrics import RunningTally
from dashboard.server.paths import REPO_ROOT
from dashboard.server.profiles import LoadedProfile
from dashboard.server.scenario import T0, build_stream
from libs.constants import AuditEntryType, Label
from libs.event_bus import InMemoryEventBus
from libs.schemas import DetectionVerdict, GraphSnapshot, PolicyDecision, TelemetryEvent
from pipeline.kronus_system import KronusSystem
from services.bouncer.features import FEATURE_NAMES
from services.bouncer.train import build_feature_matrix
from services.decoy.ssh_honeypot import DecoySession, _DecoySSHServer, _handle_shell
from services.drift_watcher.metrics import PSI_DRIFT_THRESHOLD, per_feature_drift
from services.drift_watcher.retrainer import DriftWatcher
from services.graph_builder.builder import WindowedGraphBuilder
from services.llm_explainer.attck_kb import lookup_technique
from services.llm_explainer.explainer import LLMExplainer
from services.logbook.base import verify_chain_integrity
from services.logbook.sqlite_store import SQLiteLogbookStore
from services.response_engine.engine import ResponseEngine
from services.response_engine.opa_client import PolicyClient
from services.telemetry_exporter.converters import flow_row_to_event
from twin.nsl_kdd import load_nsl_kdd

log = logging.getLogger("dashboard.live")
Emit = Callable[[str, object], None]
LOG_TAIL = 12
LATENCY_WINDOW = 500   # p50/p95 are computed over the newest samples
DRIFT_WINDOW = 500     # feature vectors kept for the drift comparison
LATENCY_NAMES = ("ingest_to_block", "bouncer_infer", "detective_infer", "policy_decide",
                 "decoy_to_block")
# Service-level targets stated in README.md; the other latencies have none.
LATENCY_TARGETS_MS = {"ingest_to_block": 400.0, "decoy_to_block": 200.0}
NSL_TRAIN = "data/real/KDDTrain+.txt"
NSL_PROFILES = ("registry", "experiments/repo_data")
RATE_SECONDS = 3.0     # events per second is measured over this much recent wall time
DECOY_PORT = 22
HONEYPOT_CLOSE_SECONDS = 3.0
DECOY_SESSION = timedelta(seconds=1.2)   # length given to a simulated session
SUMMARY_KEYS = ("tier", "label", "action", "verdict_was")


def _plain(value) -> str:
    return str(getattr(value, "value", value))


def decision_info(decision: PolicyDecision, target_ip: str) -> C.DecisionInfo:
    return C.DecisionInfo(
        decision_id=decision.decision_id, verdict_id=decision.verdict_id, target_ip=target_ip,
        action=_plain(decision.action), reason_codes=[_plain(r) for r in decision.reason_codes],
        ttl_seconds=decision.ttl_seconds, policy_version=decision.policy_version)


def _decision_for(decisions: list[PolicyDecision], verdict: DetectionVerdict):
    return next((d for d in decisions if d.verdict_id == verdict.verdict_id), None)


@dataclass
class VerdictRecord:
    """What the inspector needs to explain one verdict later, kept as the real objects."""
    tier: str
    verdict: DetectionVerdict
    target_ip: str
    decision: PolicyDecision | None
    features: dict[str, float] | None = None


def _summary(payload: dict) -> str:
    """A short line for the chain ribbon: the payload's tier, label, action and correction."""
    return " ".join(_plain(payload[key]) for key in SUMMARY_KEYS if payload.get(key) is not None)


_BASELINES: dict[str, dict[str, np.ndarray]] = {}


def _training_features(train: Path) -> dict[str, np.ndarray]:
    """The fast-lane features of KDDTrain+, replayed exactly as the model was trained.
    Computed once per server process (it takes several seconds)."""
    key = str(train.resolve())
    if key not in _BASELINES:
        X, _ = build_feature_matrix(load_nsl_kdd(train))
        _BASELINES[key] = {name: X[:, i] for i, name in enumerate(FEATURE_NAMES)}
    return _BASELINES[key]


class TimedModel:
    """A per-session stand-in for a shared model: times predict_verdict into `samples` and
    passes everything else through. The shared model object itself is never modified."""

    def __init__(self, model, samples: deque) -> None:
        self._model = model
        self._samples = samples

    def predict_verdict(self, *args, **kwargs):
        started = time.perf_counter()
        verdict = self._model.predict_verdict(*args, **kwargs)
        self._samples.append((time.perf_counter() - started) * 1000)
        return verdict

    def __getattr__(self, name: str):
        return getattr(self._model, name)


class TrackedDecoyServer(_DecoySSHServer):
    """The repo's SSH decoy server, plus a record of open connections so that stopping the
    honeypot can close them (closing the listener alone leaves idle shells open)."""

    def __init__(self, on_session_complete, connections: set) -> None:
        super().__init__(on_session_complete)
        self._connections = connections
        self._conn = None

    def connection_made(self, conn) -> None:
        super().connection_made(conn)
        self._conn = conn
        self._connections.add(conn)

    def connection_lost(self, exc) -> None:
        self._connections.discard(self._conn)
        super().connection_lost(exc)


class RecordingGraphBuilder(WindowedGraphBuilder):
    """The repo's graph builder, unchanged, plus a record of the last closed window and the
    events that went into it (copied from the buffer before the window closes)."""

    def __init__(self) -> None:
        super().__init__()
        self.last: tuple[GraphSnapshot, list[TelemetryEvent]] | None = None

    def ingest(self, event: TelemetryEvent) -> GraphSnapshot | None:
        members = list(self._buffer)
        snapshot = super().ingest(event)
        if snapshot is not None:
            self.last = (snapshot, members)
        return snapshot

    def flush(self, end_time) -> GraphSnapshot | None:
        members = list(self._buffer)
        snapshot = super().flush(end_time)
        if snapshot is not None:
            self.last = (snapshot, members)
        return snapshot


class LiveSession:
    def __init__(self, dataset: LoadedDataset, profile: LoadedProfile, run_id: str, order: str,
                 db_path: Path, emit: Emit, opa_binary: str = "opa",
                 root: Path = REPO_ROOT) -> None:
        if profile.bouncer is None or profile.detective is None:
            raise DatasetError("Live mode needs both the fast-lane and the graph-lane model. "
                               "Pick a profile that has both.")
        self.dataset = dataset
        self.profile = profile
        self.run_id = run_id
        self.db_path = Path(db_path)
        self.emit = emit
        self.opa_binary = opa_binary
        self.root = Path(root)
        self.steps = build_stream(dataset.rows, order)
        first = self.steps[0].chapter if self.steps else None
        self.stream_order = "file" if first is not None and first.id == "file" else "scenario"
        self.total = sum(1 for step in self.steps if step.kind == "event")
        self.processed = 0
        self.sys: KronusSystem | None = None
        self.graph: RecordingGraphBuilder | None = None
        self.engine: ResponseEngine | None = None
        self.explainer: LLMExplainer | None = None
        self.logbook: SQLiteLogbookStore | None = None
        self.log_entries = 0
        self._log_tail: deque[C.LogRow] = deque(maxlen=LOG_TAIL)
        self._latency: dict[str, deque[float]] = {
            name: deque(maxlen=LATENCY_WINDOW) for name in LATENCY_NAMES}
        self._last_features: dict[str, float] | None = None
        self._live_features: deque[dict[str, float]] = deque(maxlen=DRIFT_WINDOW)
        self._position = 0
        self.clock = T0
        self.chapter: C.Chapter | None = None
        self.actions: dict[str, int] = {}
        self.bouncer_tally = RunningTally()
        self._flows: list[C.FlowMark] = []
        self._verdicts: dict[str, VerdictRecord] = {}
        self._wall_start: float | None = None
        self._event_walls: deque[float] = deque()
        self._members: dict[str, tuple[str, str]] = {}   # event id -> (category, chapter id)
        self._wall_end: float | None = None      # set when the stream ends; freezes wall_ms
        self.finished = False
        # Set by the run engine: real SSH sessions arrive on their own and must not interleave
        # with a replay step, so they take the same lock as the step loop.
        self.lock: asyncio.Lock | None = None
        self._honeypot: asyncssh.SSHAcceptor | None = None
        self._honey_host: str | None = None
        self._honey_port: int | None = None
        self._honey_sessions = 0
        self._honey_tasks: set[asyncio.Task] = set()
        self._decoy_verdicts: dict[str, DetectionVerdict] = {}
        self._honey_connections: set = set()
        self._ingest_started: float | None = None
        self.windows = 0
        self.windows_mixed = 0
        self.detective_tally = RunningTally()

    async def start(self) -> None:
        self.logbook = SQLiteLogbookStore(self.db_path)
        append = self.logbook.append

        async def recording_append(entry_type, payload, actor="system"):
            entry = await append(entry_type, payload, actor)
            self._log_tail.append(C.LogRow(
                index=self.log_entries, entry_id=entry.entry_id,
                entry_type=_plain(entry.entry_type), actor=entry.actor,
                ts=entry.ts.isoformat(), prev_hash=entry.prev_hash,
                entry_hash=entry.entry_hash, summary=_summary(entry.payload)))
            self.log_entries += 1
            return entry

        # The logbook belongs to this session, so wrapping its method here is safe.
        self.logbook.append = recording_append

        self.engine = ResponseEngine(PolicyClient(binary_path=self.opa_binary,
                                                  policy_dir=str(self.root / "policy")))
        # api_key="" keeps the explainer offline: narratives come from its template.
        self.explainer = LLMExplainer(api_key="")
        # The pipeline only reports decoy sessions and corrections to the drift watcher;
        # the drift numbers shown on screen are computed in drift() against KDDTrain+.
        drift_watcher = DriftWatcher(baseline_features={})
        bouncer = TimedModel(self.profile.bouncer, self._latency["bouncer_infer"])
        detective = TimedModel(self.profile.detective, self._latency["detective_infer"])
        decide = self.engine.decide

        def timed_decide(verdict, target_ip, now):
            started = time.perf_counter()
            decision = decide(verdict, target_ip=target_ip, now=now)
            done = time.perf_counter()
            self._latency["policy_decide"].append((done - started) * 1000)
            # Ingest to block: from the flow entering the pipeline until the fast lane's block
            # decision returns. Graph-lane work later in the same call is not counted.
            if (self._ingest_started is not None and _plain(verdict.tier) == "bouncer"
                    and _plain(decision.action) == "block"):
                self._latency["ingest_to_block"].append((done - self._ingest_started) * 1000)
            return decision

        # The response engine belongs to this session; only the shared models need proxies.
        self.engine.decide = timed_decide
        self.sys = KronusSystem(InMemoryEventBus(), bouncer, detective,
                                self.engine, self.logbook, self.explainer, drift_watcher)
        features_for = self.sys._featurizer.features_for

        def capturing_features_for(event):
            features = features_for(event)
            self._last_features = features
            self._live_features.append(features)
            return features

        self.sys._featurizer.features_for = capturing_features_for
        # The decoy pipeline hands its verdict to this callback (a no-op in KronusSystem);
        # keeping it lets the inspector explain the real verdict object later.
        self.sys._decoy_pipeline._on_verdict = self._keep_decoy_verdict
        self.graph = RecordingGraphBuilder()
        self.sys._graph_builder = self.graph
        await self.sys.start()

    async def close(self) -> None:
        """Stops the honeypot, the pipeline and the logbook. Safe to call twice."""
        await self.stop_honeypot()
        if self._honey_tasks:
            await asyncio.gather(*self._honey_tasks, return_exceptions=True)
        if self.sys is not None:
            await self.sys.stop()
            self.sys = None
        if self.logbook is not None:
            self.logbook.close()
            self.logbook = None

    def _count_action(self, decision: PolicyDecision) -> None:
        key = f"{_plain(decision.action)}:{_plain(decision.reason_codes[0])}"
        self.actions[key] = self.actions.get(key, 0) + 1

    async def step_one(self) -> str | None:
        """Replays the next step. Returns "chapter", "event", or None at the end."""
        if self._position >= len(self.steps):
            return None
        step = self.steps[self._position]
        self._position += 1
        if step.kind == "chapter":
            self.chapter = step.chapter
            self.emit("chapter", step.chapter)
            return "chapter"
        await self._replay(step)
        return "event"

    async def _replay(self, step) -> None:
        row = step.row
        event = flow_row_to_event(row, ts=step.ts)
        self.clock = step.ts
        wall = time.monotonic()
        if self._wall_start is None:
            self._wall_start = wall
        self._members[event.event_id] = (row.category, self.chapter.id if self.chapter else "")
        self._ingest_started = time.perf_counter()
        try:
            outcome = await self.sys.ingest_event(event, now=step.ts)
        finally:
            self._ingest_started = None
        self._event_walls.append(time.monotonic())

        verdict = outcome.bouncer_verdict
        features = self._last_features
        decision = _decision_for(outcome.decisions, verdict)
        if decision is None:
            raise RuntimeError(f"The policy returned no decision for flow {self.processed} "
                               f"({event.source_ip}); see the server log.")
        self._count_action(decision)
        self._verdicts[verdict.verdict_id] = VerdictRecord(
            "bouncer", verdict, event.source_ip, decision, dict(features))
        p_flood = bouncer_explain(self.profile.bouncer, features)["p_flood"]
        truth = None if row.category == "unlabelled" else row.category == "dos"
        self.bouncer_tally.add(truth, p_flood >= 0.5)
        self._flows.append(C.FlowMark(
            i=self.processed, src=event.source_ip, dst=event.dest_ip, port=event.dest_port,
            category=row.category, verdict_id=verdict.verdict_id, p_flood=p_flood,
            label=_plain(verdict.label), action=_plain(decision.action),
            reason=_plain(decision.reason_codes[0])))
        self.processed += 1

        graph_verdict = outcome.detective_verdict
        if graph_verdict is not None:
            # The pipeline targets the first evidence host, else the flow that closed the window.
            nodes = graph_verdict.evidence.node_ids
            target = nodes[0] if nodes else event.source_ip
            graph_decision = _decision_for(outcome.decisions, graph_verdict)
            if graph_decision is not None:
                self._count_action(graph_decision)
            self._window(graph_verdict, graph_decision, target)

    def _window(self, verdict: DetectionVerdict, decision: PolicyDecision | None,
                target: str) -> None:
        """Reports a closed graph window: who talked to whom, what the labels inside it were,
        what the graph lane said, and what the policy did (None for the final flushed one)."""
        snapshot, members = self.graph.last
        composition = Counter(self._members.pop(e.event_id)[0] for e in members[1:])
        first_category, chapter_id = self._members.pop(members[0].event_id)
        composition[first_category] += 1
        kinds = set(composition)
        if kinds == {"normal"}:
            truth = "benign"
        elif kinds == {"probe"}:
            truth = "port_scan"
        elif len(kinds) > 1:
            truth = "mixed"
        else:
            truth = "other"
        flagged = _plain(verdict.label) != "benign"
        if truth in ("benign", "port_scan"):
            self.detective_tally.add(truth == "port_scan", flagged)
        else:
            self.windows_mixed += 1
            self.detective_tally.add(None, flagged)
        self._verdicts[verdict.verdict_id] = VerdictRecord("detective", verdict, target, decision)
        explained = detective_explain(self.profile.detective, snapshot, verdict)
        self.emit("window", C.Window(
            index=self.windows, window_id=snapshot.window_id, verdict_id=verdict.verdict_id,
            chapter_id=chapter_id, nodes=explained["nodes"], edges=explained["edges"],
            flows=len(members), composition=dict(composition), truth=truth,
            probs=explained["probs"], label=_plain(verdict.label),
            confidence=float(verdict.confidence), evidence=explained["evidence"],
            decision=decision_info(decision, target) if decision is not None else None))
        self.windows += 1

    def _events_per_s(self) -> float:
        if self._wall_end is not None or not self._event_walls:
            return 0.0
        now = time.monotonic()
        while self._event_walls and now - self._event_walls[0] > RATE_SECONDS:
            self._event_walls.popleft()
        span = min(RATE_SECONDS, now - self._wall_start) if self._wall_start else 0.0
        return len(self._event_walls) / span if span > 0 else 0.0

    def _latency_stats(self) -> list[C.LatencyStat]:
        stats = []
        for name in LATENCY_NAMES:
            samples = self._latency[name]
            p50 = p95 = None
            if samples:
                values = np.fromiter(samples, dtype=float)
                p50, p95 = (float(v) for v in np.percentile(values, [50, 95]))
            stats.append(C.LatencyStat(name=name, n=len(samples), p50_ms=p50, p95_ms=p95,
                                       target_ms=LATENCY_TARGETS_MS.get(name)))
        return stats

    def _breaker(self) -> C.BreakerInfo:
        breaker = self.engine._circuit_breaker
        tripped = breaker.is_tripped(self.clock)   # also drops actions older than a minute
        return C.BreakerInfo(used=len(breaker._action_times), limit=breaker._max,
                             tripped=tripped)

    def _blocks(self) -> list[C.BlockInfo]:
        """Blocks still inside their TTL on the replay clock; released ones stay, flagged."""
        return [C.BlockInfo(target_ip=b.target_ip, decision_id=b.decision_id,
                            ttl_remaining_s=(b.expires_at - self.clock).total_seconds(),
                            reversed=b.reversed)
                for b in self.engine._active_blocks.values() if self.clock < b.expires_at]

    def tick_snapshot(self, flows: list[C.FlowMark] | None = None) -> C.Tick:
        """The cumulative state now, with `flows` (default: the undrained flows)."""
        wall_end = self._wall_end if self._wall_end is not None else time.monotonic()
        wall_ms = int((wall_end - self._wall_start) * 1000) if self._wall_start else 0
        return C.Tick(
            processed=self.processed, total=self.total,
            sim_ms=int((self.clock - T0).total_seconds() * 1000), wall_ms=wall_ms,
            events_per_s=self._events_per_s(),
            flows=list(self._flows) if flows is None else flows,
            actions=dict(self.actions), bouncer=self.bouncer_tally.tally(),
            detective=self.detective_tally.tally(), windows_mixed=self.windows_mixed,
            breaker=self._breaker(), blocks=self._blocks(), latency=self._latency_stats(),
            log_entries=self.log_entries, log_tail=list(self._log_tail))

    def tick(self) -> C.Tick:
        """Like tick_snapshot, and the flows it reports are not reported again."""
        flows, self._flows = self._flows, []
        return self.tick_snapshot(flows)

    @property
    def stream_done(self) -> bool:
        return self._position >= len(self.steps)

    async def finish(self) -> None:
        """Ends the stream once: closes the last graph window (judged, but never sent to the
        policy, exactly as the pipeline's flush does), writes the explanations, and reports."""
        if self.finished:
            return
        if self.sys is None:
            raise RuntimeError("The live session has not been started.")
        self.finished = True
        self._position = len(self.steps)
        self._wall_end = time.monotonic()
        if self.processed:
            verdict = self.sys.flush_graph_window(self.clock)
            if verdict is not None:
                # Never sent to the policy, so there is no target; show the first evidence
                # host if the model named one, else nothing.
                nodes = verdict.evidence.node_ids
                self._window(verdict, None, nodes[0] if nodes else "")
        await self.sys.drain_explanation_jobs()
        await self.warm_drift_baseline()
        self.emit("tick", self.tick())
        self.emit("drift", self.drift())
        self.emit("run_finished", C.RunFinished(state="idle", summary={
            "processed": self.processed, "windows": self.windows,
            "actions": dict(self.actions)}))

    async def warm_drift_baseline(self) -> None:
        """Builds the KDDTrain+ feature baseline in a worker thread, so the event loop (and
        any SSH session or HTTP command) is not blocked for the seconds it takes."""
        train = self.root / NSL_TRAIN
        if self.profile.info.id in NSL_PROFILES and train.is_file():
            await asyncio.to_thread(_training_features, train)

    def advance_clock(self, seconds: float) -> None:
        """Moves the replay clock on after the stream ended, so block timers keep counting."""
        if not self.stream_done:
            raise RuntimeError("The replay clock only advances after the stream has ended.")
        self.clock += timedelta(seconds=seconds)

    def drift(self) -> C.Drift:
        """Population stability of the live features against the training features (PSI)."""
        n_live = len(self._live_features)
        train = self.root / NSL_TRAIN
        reason = None
        if self.profile.info.id not in NSL_PROFILES:
            reason = ("Drift is measured against KDDTrain+, so it is only shown for the NSL-KDD "
                      "models.")
        elif not train.is_file():
            reason = f"{NSL_TRAIN} is missing. Run: python scripts/download_data.py"
        elif not n_live:
            reason = "No flows have been replayed yet."
        if reason is not None:
            return C.Drift(available=False, reason=reason, scores={},
                           threshold=PSI_DRIFT_THRESHOLD, breached=False, n_live=n_live)
        baseline = _training_features(train)
        live = {name: np.array([f[name] for f in self._live_features], dtype=float)
                for name in FEATURE_NAMES}
        scores = {name: float(v) for name, v in per_feature_drift(baseline, live).items()}
        return C.Drift(available=True, reason=None, scores=scores,
                       threshold=PSI_DRIFT_THRESHOLD,
                       breached=any(v > PSI_DRIFT_THRESHOLD for v in scores.values()),
                       n_live=n_live)

    def verdict_detail(self, verdict_id: str) -> C.VerdictDetail:
        """Everything the inspector shows for one verdict, recomputed from the stored real
        objects. Unknown ids raise KeyError."""
        record = self._verdicts[verdict_id]
        verdict = record.verdict
        label = _plain(verdict.label)
        technique = lookup_technique(Label(label))
        if label == "benign":
            narrative = "Benign. No technique attributed."
        else:
            narrative = self.explainer.explain(verdict, job_id=f"inspect-{verdict_id}").narrative
        explained = {}
        if record.tier == "bouncer" and record.features is not None:
            explained = bouncer_explain(self.profile.bouncer, record.features)
        decision = record.decision
        return C.VerdictDetail(
            verdict_id=verdict_id, tier=record.tier, label=label,
            confidence=float(verdict.confidence), target_ip=record.target_ip,
            features=dict(record.features) if record.features is not None else None,
            contributions=explained.get("contributions"), bias=explained.get("bias"),
            margin=explained.get("margin"), temperature=explained.get("temperature"),
            p_flood=explained.get("p_flood"),
            decision=decision_info(decision, record.target_ip) if decision else None,
            attck_id=technique.technique_id if technique is not None else None,
            narrative=narrative)

    async def correct(self, request: C.CorrectionRequest) -> C.CorrectionEvent:
        """A presenter's verdict on a decision. A false positive releases the block now.
        An address the pipeline never decided on raises KeyError."""
        try:
            await self.sys.record_correction(request.target_ip, request.is_false_positive,
                                             request.operator)
        except ValueError as exc:
            raise KeyError(str(exc)) from exc
        event = C.CorrectionEvent(
            target_ip=request.target_ip, is_false_positive=request.is_false_positive,
            operator=request.operator,
            still_blocked=self.engine.is_blocked(request.target_ip, self.clock))
        self.emit("correction", event)
        self.emit("tick", self.tick())
        return event

    def _keep_decoy_verdict(self, verdict: DetectionVerdict) -> None:
        self._decoy_verdicts[verdict.verdict_id] = verdict

    async def decoy(self, request: C.DecoyRequest, origin: str = "simulated",
                    session: DecoySession | None = None) -> None:
        """Sends a honeypot session down the decoy path: no model, straight to the policy."""
        if session is None:
            session = DecoySession(source_ip=request.source_ip, dest_port=DECOY_PORT,
                                   credentials_tried=list(request.credentials),
                                   commands_typed=list(request.commands),
                                   started_at=self.clock, ended_at=self.clock + DECOY_SESSION)
        started = time.perf_counter()
        outcome = await self.sys.handle_decoy_session(session, now=self.clock)
        took_ms = (time.perf_counter() - started) * 1000
        if not outcome.decisions:
            raise RuntimeError("The policy returned no decision for the honeypot session.")
        decision = outcome.decisions[0]
        self._count_action(decision)
        if _plain(decision.action) == "block":
            self._latency["decoy_to_block"].append(took_ms)
        verdict = self._decoy_verdicts.pop(decision.verdict_id)
        self._verdicts[decision.verdict_id] = VerdictRecord(
            "decoy", verdict, session.source_ip, decision)
        self.emit("decoy", C.Decoy(
            origin=origin, source_ip=session.source_ip,
            credentials=list(session.credentials_tried), commands=list(session.commands_typed),
            verdict_id=decision.verdict_id, confidence=float(verdict.confidence),
            decision=decision_info(decision, session.source_ip), latency_ms=took_ms))
        self.emit("tick", self.tick())

    async def start_honeypot(self, port: int, expose_on_lan: bool) -> C.HoneypotStatus:
        """Starts the repo's SSH decoy (real protocol, any password accepted). It listens on
        127.0.0.1 unless the presenter asks to expose it on the local network."""
        if self._honeypot is not None:
            await self.stop_honeypot()
        host = "0.0.0.0" if expose_on_lan else "127.0.0.1"
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        self._honeypot = await asyncssh.create_server(
            lambda: TrackedDecoyServer(self._ssh_session_done, self._honey_connections),
            host=host, port=port,
            server_host_keys=[host_key], process_factory=_handle_shell)
        self._honey_host, self._honey_port = host, port
        return self.honey_status()

    def _ssh_session_done(self, session: DecoySession) -> None:
        """Called by the decoy server, on this loop, when an SSH connection closes."""
        task = asyncio.get_running_loop().create_task(self._record_ssh(session))
        self._honey_tasks.add(task)
        task.add_done_callback(self._honey_tasks.discard)

    async def _record_ssh(self, session: DecoySession) -> None:
        request = C.DecoyRequest(source_ip=session.source_ip,
                                 credentials=list(session.credentials_tried),
                                 commands=list(session.commands_typed))
        try:
            if self.lock is not None:
                async with self.lock:
                    await self.decoy(request, origin="ssh", session=session)
            else:
                await self.decoy(request, origin="ssh", session=session)
            self._honey_sessions += 1
        except Exception:
            log.exception("Could not record the SSH honeypot session from %s",
                          session.source_ip)

    def honey_status(self) -> C.HoneypotStatus:
        running = self._honeypot is not None
        return C.HoneypotStatus(enabled=running, host=self._honey_host if running else None,
                                port=self._honey_port if running else None,
                                sessions=self._honey_sessions)

    async def stop_honeypot(self) -> C.HoneypotStatus:
        if self._honeypot is not None:
            self._honeypot.close()
            for conn in list(self._honey_connections):
                conn.close()
            try:
                await asyncio.wait_for(self._honeypot.wait_closed(), HONEYPOT_CLOSE_SECONDS)
            except TimeoutError:
                log.warning("The SSH honeypot did not close within %s s", HONEYPOT_CLOSE_SECONDS)
            self._honeypot = None
        return self.honey_status()

    async def verify(self) -> C.VerifyResult:
        """Walks the whole hash chain of this run's log and recomputes every hash."""
        started = time.perf_counter()
        entries = await self.logbook.read_all()
        ok, broken = verify_chain_integrity(entries)
        return C.VerifyResult(intact=ok, broken_at_index=broken, entries=len(entries),
                              took_ms=(time.perf_counter() - started) * 1000)

    async def tamper(self) -> C.TamperResult:
        """Shows what tampering looks like without touching the real log: copies the
        database, edits the action of the first policy decision in the copy, verifies it."""
        folder = Path(tempfile.mkdtemp(prefix="kronus-tamper-"))
        copy: SQLiteLogbookStore | None = None
        try:
            copy_path = folder / "copy.db"
            target = sqlite3.connect(str(copy_path))
            try:
                self.logbook._conn.backup(target)
            finally:
                target.close()
            copy = SQLiteLogbookStore(copy_path)
            entries = await copy.read_all()
            intact_before, _ = verify_chain_integrity(entries)
            index, entry = next(
                ((i, e) for i, e in enumerate(entries)
                 if _plain(e.entry_type) == AuditEntryType.POLICY_DECISION.value
                 and "action" in e.payload), (None, None))
            if entry is None:
                raise RuntimeError("The log has no policy decision to edit yet.")
            before = _plain(entry.payload["action"])
            after = "block" if before == "dry_run" else "dry_run"
            await copy._tamper_for_testing(entry.entry_id, {**entry.payload, "action": after})
            intact_after, broken = await copy.verify_chain()
        finally:
            if copy is not None:
                copy.close()
            shutil.rmtree(folder, ignore_errors=True)
        return C.TamperResult(entry_index=index, field="action", before=before, after=after,
                              intact_before=intact_before, intact_after=intact_after,
                              broken_at_index=broken, operated_on_copy=True)
