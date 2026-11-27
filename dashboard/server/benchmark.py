"""Benchmark mode: the repository's own evaluation, replayed item by item.

The items are produced exactly as `services/*/train.py` evaluates the models
(`build_feature_matrix` for the fast lane, `build_labeled_snapshots` for the graph lane).
Only the order in which the screen reveals them is shuffled, with a fixed seed.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from dashboard.server import contract as C
from dashboard.server.datasets import NSL_TEST_SHA256, DatasetError, LoadedDataset
from dashboard.server.introspect import detective_explain
from dashboard.server.metrics import make_tally
from dashboard.server.paths import REPO_ROOT
from dashboard.server.profiles import LoadedProfile
from libs.constants import Label
from services.bouncer.train import build_feature_matrix
from services.detective.train import build_labeled_snapshots

LANES = ("bouncer", "detective")
NOT_APPLICABLE_NOTE = ("Committed results exist only for NSL-KDD KDDTest+ with the NSL-KDD "
                       "profile, so there is nothing to compare this run with.")
COMMITTED_FILE = "results/experiments/repo_data_metrics.json"
NSL_PROFILES = ("registry", "experiments/repo_data")
HEADLINE_KEYS = ("precision", "recall", "f1", "accuracy")
SNAPSHOT_LIMIT = 20_000  # the same limit services/detective/train.py evaluates with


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
        self._items: dict[str, list[C.BenchItem]] = {}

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
        """The lane's items in reveal order: a permutation seeded by `seed`, computed once."""
        if lane not in self.lanes():
            raise ValueError(self.lane_problem(lane))
        if lane not in self._items:
            scored = self._bouncer_items() if lane == "bouncer" else self._detective_items()
            order = np.random.default_rng(self.seed).permutation(len(scored))
            self._items[lane] = [scored[int(i)] for i in order]
        return self._items[lane]

    def _bouncer_items(self) -> list[C.BenchItem]:
        """Every row, featurised by the repo's own replay; id = the row's position in X."""
        X, y = build_feature_matrix(self.rows)
        probs = self.profile.bouncer.predict_proba(X)
        return [C.BenchItem(truth=int(truth), score=float(p), predicted=int(p >= 0.5), id=str(i))
                for i, (truth, p) in enumerate(zip(y, probs, strict=True))]

    def _detective_items(self) -> list[C.BenchItem]:
        """Every labelled window the repo's evaluation builds. Attack = port scan; predicted =
        the pipeline's verdict is not benign (so "uncertain" counts as flagged, as in
        services/detective/train.py); score = 1 - p(benign) from the same forward pass."""
        items = []
        model = self.profile.detective
        for snapshot, label in build_labeled_snapshots(self.rows, limit=SNAPSHOT_LIMIT):
            verdict = model.predict_verdict(snapshot, window_id=snapshot.window_id)
            probs = detective_explain(model, snapshot, verdict)["probs"]
            items.append(C.BenchItem(
                truth=int(label == Label.PORT_SCAN),
                score=1.0 - probs.get(Label.BENIGN.value, 1.0),
                predicted=int(verdict.label != Label.BENIGN),
                id=snapshot.window_id))
        return items

    def tally(self, lane: str) -> C.Tally:
        items = self.items(lane)
        tp = sum(1 for i in items if i.truth == 1 and i.predicted == 1)
        fp = sum(1 for i in items if i.truth == 0 and i.predicted == 1)
        fn = sum(1 for i in items if i.truth == 1 and i.predicted == 0)
        tn = sum(1 for i in items if i.truth == 0 and i.predicted == 0)
        return make_tally(tp=tp, fp=fp, tn=tn, fn=fn)

    def done(self, lane: str) -> C.BenchDone:
        tally = self.tally(lane)
        headline = _binary_headline(tally) if lane == "bouncer" else _macro_headline(tally)
        saved = self._committed_lane(lane)
        if saved is None:
            return C.BenchDone(lane=lane, tally=tally, headline=headline, committed=None,
                               parity="not_applicable", parity_note=NOT_APPLICABLE_NOTE)
        committed = {key: saved[key] for key in HEADLINE_KEYS}
        (tn, fp), (fn, tp) = saved["confusion_matrix"]
        ours = (tally.tn, tally.fp, tally.fn, tally.tp)
        if ours == (tn, fp, fn, tp):
            parity, note = "match", "Confusion matrix identical to the committed result."
        else:
            parity = "differs"
            note = ("Confusion matrix differs from the committed result. This run: "
                    f"TN {tally.tn}, FP {tally.fp}, FN {tally.fn}, TP {tally.tp}. "
                    f"Committed ({COMMITTED_FILE}): TN {tn}, FP {fp}, FN {fn}, TP {tp}.")
        return C.BenchDone(lane=lane, tally=tally, headline=headline, committed=committed,
                           parity=parity, parity_note=note)

    def _committed_lane(self, lane: str) -> dict | None:
        """The committed NSL-KDD result for this lane, only when this run repeats exactly that
        evaluation: the NSL-KDD profile on the untruncated KDDTest+ file."""
        path = self.root / COMMITTED_FILE
        same_run = (self.profile.info.id in NSL_PROFILES
                    and self.dataset.info.sha256 == NSL_TEST_SHA256
                    and not self.dataset.info.truncated)
        if not same_run or not path.is_file():
            return None
        saved = json.loads(path.read_text(encoding="utf-8")).get(lane)
        if not isinstance(saved, dict) or "confusion_matrix" not in saved:
            return None
        return saved


def _binary_headline(t: C.Tally) -> dict[str, float]:
    """services/bouncer/train.py: binary precision, recall and F1 of the flood class."""
    values = {"precision": t.precision, "recall": t.recall, "f1": t.f1, "accuracy": t.accuracy}
    return {k: round(v, 4) for k, v in values.items() if v is not None}


def _macro_headline(t: C.Tally) -> dict[str, float]:
    """services/detective/train.py: precision, recall and F1 averaged over the benign and
    port-scan classes (sklearn average="macro", zero_division=0), and plain accuracy."""
    attack = make_tally(tp=t.tp, fp=t.fp, tn=t.tn, fn=t.fn)
    benign = make_tally(tp=t.tn, fp=t.fn, tn=t.tp, fn=t.fp)
    headline = {}
    for key in ("precision", "recall", "f1"):
        per_class = [getattr(attack, key) or 0.0, getattr(benign, key) or 0.0]
        headline[key] = round(sum(per_class) / 2, 4)
    if t.accuracy is not None:
        headline["accuracy"] = round(t.accuracy, 4)
    return headline
