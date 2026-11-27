import math

import numpy as np
import pytest

from dashboard.server.introspect import bouncer_explain, detective_explain
from dashboard.server.metrics import RunningTally, make_tally
from services.bouncer.features import FEATURE_NAMES
from services.bouncer.train import build_feature_matrix
from services.detective.train import build_labeled_snapshots


def test_bouncer_explanation_adds_up(nsl, profile):
    X, _ = build_feature_matrix(nsl.rows[:400])
    for row in X[::40]:
        features = dict(zip(FEATURE_NAMES, map(float, row), strict=True))
        out = bouncer_explain(profile.bouncer, features)
        assert set(out["contributions"]) == set(FEATURE_NAMES)
        total = sum(out["contributions"].values()) + out["bias"]
        assert total == pytest.approx(out["margin"], abs=1e-3)
        expected = float(profile.bouncer.predict_proba(row.reshape(1, -1))[0])
        assert out["p_flood"] == pytest.approx(expected, abs=1e-6)
        assert out["temperature"] > 0


def test_detective_explanation_matches_the_pipeline_verdict(nsl, profile):
    snaps = build_labeled_snapshots(nsl.rows, limit=3000)
    assert snaps
    for snap, _label in snaps[:6]:
        verdict = profile.detective.predict_verdict(snap, window_id=snap.window_id)
        out = detective_explain(profile.detective, snap, verdict)
        assert sum(out["probs"].values()) == pytest.approx(1.0, abs=1e-6)
        if verdict.label in out["probs"]:
            assert max(out["probs"], key=out["probs"].get) == verdict.label
            assert out["probs"][verdict.label] == pytest.approx(verdict.confidence, abs=1e-4)
        assert len(out["edges"]) == len(snap.edges)
        assert len(out["nodes"]) == len(snap.nodes)
        marked = {e.id for e in out["edges"] if e.in_pipeline_evidence}
        assert marked == set(verdict.evidence.edge_ids)
        ev = out["evidence"]
        assert ev.edge_ids == list(verdict.evidence.edge_ids)
        scores = np.sort([e.attention for e in out["edges"]])[::-1]
        kth = scores[min(ev.k, len(scores)) - 1]
        assert ev.tied_edges == int((scores >= kth - 1e-6).sum())
        assert ev.discriminative == (ev.tied_edges <= ev.k)
        assert all(math.isfinite(e.attention) for e in out["edges"])


def test_tally_never_invents_a_ratio():
    empty = make_tally()
    assert (empty.precision, empty.recall, empty.f1, empty.accuracy) == (None,) * 4
    quiet = make_tally(tn=5)
    assert quiet.accuracy == 1.0 and quiet.precision is None and quiet.recall is None
    t = make_tally(tp=3, fp=1, tn=4, fn=2)
    assert t.precision == pytest.approx(0.75)
    assert t.recall == pytest.approx(0.6)
    assert t.f1 == pytest.approx(2 * 3 / (2 * 3 + 1 + 2))
    assert t.accuracy == pytest.approx(0.7)


def test_running_tally_counts_excluded_items_separately():
    r = RunningTally()
    for truth, pred in [(True, True), (True, False), (False, True), (False, False), (None, True)]:
        r.add(truth, pred)
    t = r.tally()
    assert (t.tp, t.fn, t.fp, t.tn, t.excluded) == (1, 1, 1, 1, 1)
