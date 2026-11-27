import json
import shutil

from dashboard.server.evidence import load_evidence


def test_eight_experiments_read_from_the_committed_files(root):
    report = load_evidence(root)
    assert report.slo_f1 == 0.85
    assert [r.id for r in report.rows] == list("ABCDEFGH")
    for row in report.rows:
        data = json.loads((root / row.source_file).read_text())
        for lane in ("bouncer", "detective"):
            block, shown = data.get(lane), getattr(row, lane)
            if not block or "skipped" in block:
                assert shown.status == "skipped" and shown.f1 is None and shown.note
                continue
            assert shown.f1 == block["f1"] and shown.accuracy == block["accuracy"]
            assert shown.confusion_matrix == block["confusion_matrix"]
            if block.get("reportable_as_detection") is False:
                assert shown.status == "not_reportable" and shown.note
            elif row.id != "A" and block["f1"] < 0.85:
                assert shown.status == "below_slo"
            else:
                assert shown.status == "reported"


def test_host_provenance(root):
    hosts = {r.id: r.hosts for r in load_evidence(root).rows}
    assert {k for k, v in hosts.items() if v == "real"} == set("BDGH")
    assert {k for k, v in hosts.items() if v == "reconstructed_label_informed"} == set("AC")
    assert {k for k, v in hosts.items() if v == "reconstructed"} == set("EF")


def test_numbers_follow_the_files(tmp_path, root):
    shutil.copytree(root / "results", tmp_path / "results")
    target = tmp_path / "results/experiments/cic_ids2017_metrics.json"
    data = json.loads(target.read_text())
    data["bouncer"]["f1"] = 0.5
    target.write_text(json.dumps(data))
    row = next(r for r in load_evidence(tmp_path).rows if r.id == "B")
    assert row.bouncer.f1 == 0.5 and row.bouncer.status == "below_slo"


def test_missing_results_are_omitted_not_invented(tmp_path):
    assert load_evidence(tmp_path).rows == []
