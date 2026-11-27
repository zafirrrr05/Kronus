"""Benchmark mode: the repository's own evaluation, replayed item by item.

The items are produced exactly as `services/*/train.py` evaluates the models
(`build_feature_matrix` for the fast lane, `build_labeled_snapshots` for the graph lane).
Only the order in which the screen reveals them is shuffled, with a fixed seed.
"""

from __future__ import annotations

from pathlib import Path

from dashboard.server import contract as C
from dashboard.server.datasets import DatasetError, LoadedDataset
from dashboard.server.paths import REPO_ROOT
from dashboard.server.profiles import LoadedProfile
from services.bouncer.train import build_feature_matrix

LANES = ("bouncer", "detective")


class BenchmarkRun:
    def __init__(self, dataset: LoadedDataset, profile: LoadedProfile, seed: int = 7,
                 root: Path = REPO_ROOT) -> None:
        if not dataset.info.labelled:
            raise DatasetError("This file has no labels, so it cannot be benchmarked. Use live "
                               "mode to watch the pipeline judge it.")
        self.dataset = dataset
        self.profile = profile
        self.seed = seed
        self.root = Path(root)
        # Rows without a label have no ground truth; the repo's evaluation never sees them.
        self.rows = [row for row in dataset.rows if row.category != "unlabelled"]

    def lanes(self) -> list[str]:
        """The lanes this dataset and profile can evaluate, in a fixed order."""
        categories = {row.category for row in self.rows}
        found = []
        if self.profile.bouncer is not None and "dos" in categories and categories - {"dos"}:
            found.append("bouncer")
        if self.profile.detective is not None and {"normal", "probe"} <= categories:
            found.append("detective")
        return found

    def lane_problem(self, lane: str) -> str | None:
        """Why a lane cannot run here, in words for the Set up and Benchmark screens."""
        if lane in self.lanes():
            return None
        if lane == "bouncer":
            if self.profile.bouncer is None:
                return "This model profile has no fast-lane model."
            return "The fast lane needs both flood (dos) rows and other rows."
        if self.profile.detective is None:
            return "This model profile has no graph-lane model."
        return "The graph lane needs both benign (normal) rows and port-scan (probe) rows."

    def items(self, lane: str) -> list[C.BenchItem]:
        if lane not in self.lanes():
            raise ValueError(self.lane_problem(lane))
        if lane == "bouncer":
            return self._bouncer_items()
        raise ValueError(f"Unknown lane {lane!r}")

    def _bouncer_items(self) -> list[C.BenchItem]:
        """Every row, featurised by the repo's own replay; id = the row's position in X."""
        X, y = build_feature_matrix(self.rows)
        probs = self.profile.bouncer.predict_proba(X)
        return [C.BenchItem(truth=int(truth), score=float(p), predicted=int(p >= 0.5), id=str(i))
                for i, (truth, p) in enumerate(zip(y, probs, strict=True))]
