"""Confusion counts and the ratios derived from them. A ratio with an empty denominator is None,
so the screen shows a dash instead of an invented 0 or 100%."""

from __future__ import annotations

from dashboard.server import contract as C


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def make_tally(tp: int = 0, fp: int = 0, tn: int = 0, fn: int = 0,
               excluded: int = 0) -> C.Tally:
    return C.Tally(
        tp=tp, fp=fp, tn=tn, fn=fn, excluded=excluded,
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        f1=_ratio(2 * tp, 2 * tp + fp + fn),
        accuracy=_ratio(tp + tn, tp + fp + tn + fn),
    )


class RunningTally:
    """Counts predictions one at a time. Items with no ground truth are counted as excluded."""

    def __init__(self) -> None:
        self.tp = self.fp = self.tn = self.fn = self.excluded = 0

    def add(self, truth: bool | None, predicted: bool) -> None:
        if truth is None:
            self.excluded += 1
        elif truth and predicted:
            self.tp += 1
        elif truth:
            self.fn += 1
        elif predicted:
            self.fp += 1
        else:
            self.tn += 1

    def tally(self) -> C.Tally:
        return make_tally(self.tp, self.fp, self.tn, self.fn, self.excluded)
