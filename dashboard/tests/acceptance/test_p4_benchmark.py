import json
import shutil

import pytest

from dashboard.server.benchmark import BenchmarkRun
from dashboard.server.datasets import load_dataset
from services.bouncer.train import build_feature_matrix
from services.detective.train import build_labeled_snapshots

from .conftest import write_kronus_csv

RESULTS = "results/experiments/repo_data_metrics.json"


@pytest.fixture(scope="module")
def bench(nsl, profile, root):
    return BenchmarkRun(nsl, profile, seed=7, root=root)


def committed_matrix(root, lane):
    return json.loads((root / RESULTS).read_text())[lane]["confusion_matrix"]


def test_both_lanes_apply_to_nsl_kdd(bench):
    assert bench.lanes() == ["bouncer", "detective"]


def test_bouncer_items_are_the_real_model_outputs(bench, nsl, profile):
    X, y = build_feature_matrix(nsl.rows)
    probs = profile.bouncer.predict_proba(X)
    items = bench.items("bouncer")
    assert len(items) == len(nsl.rows)
    by_id = {int(i.id): i for i in items}
    for idx in range(0, len(nsl.rows), 997):
        assert by_id[idx].truth == int(y[idx])
        assert by_id[idx].score == pytest.approx(float(probs[idx]), abs=1e-6)
        assert by_id[idx].predicted == int(probs[idx] >= 0.5)


def test_detective_items_cover_every_labelled_window(bench, nsl):
    assert len(bench.items("detective")) == len(build_labeled_snapshots(nsl.rows, limit=20000))


def test_reveal_order_is_shuffled_but_repeatable(bench, nsl, profile, root):
    first = [i.id for i in bench.items("bouncer")[:200]]
    assert first != [str(i) for i in range(200)]
    again = BenchmarkRun(nsl, profile, seed=7, root=root)
    assert [i.id for i in again.items("bouncer")[:200]] == first


@pytest.mark.parametrize("lane", ["bouncer", "detective"])
def test_parity_is_decided_by_the_confusion_matrix(bench, root, lane):
    done = bench.done(lane)
    items = bench.items(lane)
    assert done.tally.tp == sum(i.truth == 1 and i.predicted == 1 for i in items)
    assert done.tally.fp == sum(i.truth == 0 and i.predicted == 1 for i in items)
    (tn, fp), (fn, tp) = committed_matrix(root, lane)
    same = (done.tally.tn, done.tally.fp, done.tally.fn, done.tally.tp) == (tn, fp, fn, tp)
    assert done.parity == ("match" if same else "differs")
    assert done.parity_note
    saved = json.loads((root / RESULTS).read_text())[lane]
    assert done.committed == {k: saved[k] for k in ("precision", "recall", "f1", "accuracy")}


def test_headline_uses_the_repo_definitions(bench):
    b = bench.done("bouncer")
    assert b.headline["f1"] == pytest.approx(b.tally.f1, abs=1e-4)
    d = bench.done("detective")
    t = d.tally
    attack_f1 = 2 * t.tp / (2 * t.tp + t.fp + t.fn)
    benign_f1 = 2 * t.tn / (2 * t.tn + t.fp + t.fn)
    macro_p = (t.tp / (t.tp + t.fp) + t.tn / (t.tn + t.fn)) / 2
    assert d.headline["precision"] == pytest.approx(macro_p, abs=1e-4)
    assert d.headline["f1"] == pytest.approx((attack_f1 + benign_f1) / 2, abs=2e-3)


def test_changing_the_committed_file_changes_the_verdict(tmp_path, nsl, profile, root):
    target = tmp_path / RESULTS
    target.parent.mkdir(parents=True)
    data = json.loads((root / RESULTS).read_text())
    data["bouncer"]["confusion_matrix"][0][0] += 1
    data["bouncer"]["f1"] = 0.1234
    target.write_text(json.dumps(data))
    done = BenchmarkRun(nsl, profile, root=tmp_path).done("bouncer")
    assert done.parity == "differs"
    assert done.committed["f1"] == 0.1234


def test_other_data_has_no_parity_claim(tmp_path, nsl, profile, root):
    ds = load_dataset(write_kronus_csv(tmp_path / "k.csv", nsl.rows[:3000]), "k", "k")
    done = BenchmarkRun(ds, profile, root=root).done("bouncer")
    assert done.parity == "not_applicable" and done.committed is None


def test_truncated_copy_has_no_parity_claim(nsl, profile, root, tmp_path):
    shutil.copy(root / "data/real/KDDTest+.txt", tmp_path / "t.txt")
    lines = (tmp_path / "t.txt").read_text().splitlines(keepends=True)
    (tmp_path / "t.txt").write_text("".join(lines[:4000]))
    ds = load_dataset(tmp_path / "t.txt", "t", "t")
    assert BenchmarkRun(ds, profile, root=root).done("bouncer").parity == "not_applicable"


def test_unlabelled_data_cannot_be_benchmarked(tmp_path, profile, root):
    p = tmp_path / "n.csv"
    p.write_text("source_ip,dest_ip,dest_port,protocol,bytes,duration_ms\n"
                 "1.1.1.1,2.2.2.2,80,tcp,10,5\n")
    with pytest.raises(ValueError):
        BenchmarkRun(load_dataset(p, "n", "n"), profile, root=root)
