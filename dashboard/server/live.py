"""Live defense: one flow at a time through the real KronusSystem, reported exactly.

The session owns its own pipeline objects (event bus, response engine, logbook, explainer,
graph builder). The loaded models are shared between runs, so they are wrapped in
per-session proxy objects and never modified.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from dashboard.server.datasets import DatasetError, LoadedDataset
from dashboard.server.paths import REPO_ROOT
from dashboard.server.profiles import LoadedProfile
from dashboard.server.scenario import build_stream

Emit = Callable[[str, object], None]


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
        self.sys = None
