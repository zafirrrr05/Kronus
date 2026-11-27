"""Live defense: one flow at a time through the real KronusSystem, reported exactly.

The session owns its own pipeline objects (event bus, response engine, logbook, explainer,
graph builder). The loaded models are shared between runs, so they are wrapped in
per-session proxy objects and never modified.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from pathlib import Path

from dashboard.server import contract as C
from dashboard.server.datasets import DatasetError, LoadedDataset
from dashboard.server.paths import REPO_ROOT
from dashboard.server.profiles import LoadedProfile
from dashboard.server.scenario import build_stream
from libs.event_bus import InMemoryEventBus
from libs.schemas import GraphSnapshot, TelemetryEvent
from pipeline.kronus_system import KronusSystem
from services.drift_watcher.retrainer import DriftWatcher
from services.graph_builder.builder import WindowedGraphBuilder
from services.llm_explainer.explainer import LLMExplainer
from services.logbook.sqlite_store import SQLiteLogbookStore
from services.response_engine.engine import ResponseEngine
from services.response_engine.opa_client import PolicyClient

Emit = Callable[[str, object], None]
LOG_TAIL = 12
SUMMARY_KEYS = ("tier", "label", "action", "verdict_was")


def _plain(value) -> str:
    return str(getattr(value, "value", value))


def _summary(payload: dict) -> str:
    """A short line for the chain ribbon: the payload's tier, label, action and correction."""
    return " ".join(_plain(payload[key]) for key in SUMMARY_KEYS if payload.get(key) is not None)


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
        self.engine: ResponseEngine | None = None
        self.explainer: LLMExplainer | None = None
        self.logbook: SQLiteLogbookStore | None = None
        self.log_entries = 0
        self._log_tail: deque[C.LogRow] = deque(maxlen=LOG_TAIL)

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
        self.sys = KronusSystem(InMemoryEventBus(), self.profile.bouncer, self.profile.detective,
                                self.engine, self.logbook, self.explainer, drift_watcher)
        self.graph = RecordingGraphBuilder()
        self.sys._graph_builder = self.graph
        await self.sys.start()

    async def close(self) -> None:
        if self.sys is not None:
            await self.sys.stop()
            self.sys = None
        if self.logbook is not None:
            self.logbook.close()
            self.logbook = None
