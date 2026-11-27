"""The Evidence screen: every committed experiment, read from results/experiments at run time.

No result number is written in this file. A missing results file omits its row.
"""

from __future__ import annotations

import json
from pathlib import Path

from dashboard.server import contract as C

SLO_F1 = 0.85   # the detection target from README.md, not a result
RESULTS = "results/experiments"
# (row id, file stem, display name, how the hosts in that dataset were obtained)
EXPERIMENTS = [
    ("A", "repo_data", "NSL-KDD", "reconstructed_label_informed"),
    ("B", "cic_ids2017", "CIC-IDS2017", "real"),
    ("C", "unsw_nb15", "UNSW-NB15", "reconstructed_label_informed"),
    ("D", "dohbrw2020", "CIRA-CIC-DoHBrw-2020", "real"),
    ("E", "dnsexf2021", "CIC-Bell-DNS-EXF-2021", "reconstructed"),
    ("F", "cicids2018", "CSE-CIC-IDS2018", "reconstructed"),
    ("G", "cicddos2019", "CIC-DDoS2019", "real"),
    ("H", "ciciot2023", "CIC IoT 2023", "real"),
]
NOT_TRAINED = "Not trained in this experiment."


def _number(block: dict, key: str) -> float | None:
    value = block.get(key)
    return float(value) if isinstance(value, int | float) else None


def _skip_reason(data: dict, lane: str, block) -> str:
    if isinstance(block, dict) and isinstance(block.get("skipped"), str):
        return block["skipped"]
    if lane == "detective":
        dataset = data.get("dataset") if isinstance(data.get("dataset"), dict) else {}
        reason = data.get("detective_skipped_reason") or dataset.get("detective_skipped_reason")
        if isinstance(reason, str) and reason:
            return reason
    return NOT_TRAINED


def _lane(data: dict, lane: str, row_id: str) -> C.LaneResult:
    block = data.get(lane)
    if not isinstance(block, dict) or "skipped" in block:
        return C.LaneResult(status="skipped", precision=None, recall=None, f1=None,
                            accuracy=None, confusion_matrix=None,
                            note=_skip_reason(data, lane, block))
    f1 = _number(block, "f1")
    note = None
    if block.get("reportable_as_detection") is False:
        status = "not_reportable"
        note = str(block.get("why_not_reportable") or "The experiment marks this result as "
                   "not a valid detection result.")
    elif row_id != "A" and f1 is not None and f1 < SLO_F1:
        status = "below_slo"
    else:
        status = "reported"
    matrix = block.get("confusion_matrix")
    return C.LaneResult(
        status=status, precision=_number(block, "precision"), recall=_number(block, "recall"),
        f1=f1, accuracy=_number(block, "accuracy"),
        confusion_matrix=matrix if isinstance(matrix, list) else None, note=note)


def _notes(data: dict) -> list[str]:
    dataset = data.get("dataset") if isinstance(data.get("dataset"), dict) else {}
    notes = []
    for text in (dataset.get("synthetic_hosts_note"), data.get("finding"),
                 dataset.get("finding")):
        if isinstance(text, str) and text and text not in notes:
            notes.append(text)
    return notes


def load_evidence(root: Path) -> C.EvidenceReport:
    rows = []
    for row_id, stem, name, hosts in EXPERIMENTS:
        relative = f"{RESULTS}/{stem}_metrics.json"
        path = Path(root) / relative
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        dataset = data.get("dataset") if isinstance(data.get("dataset"), dict) else {}
        source = dataset.get("source")
        rows.append(C.ExperimentRow(
            id=row_id, name=name, dataset=source if isinstance(source, str) and source else name,
            hosts=hosts, bouncer=_lane(data, "bouncer", row_id),
            detective=_lane(data, "detective", row_id), notes=_notes(data),
            source_file=relative))
    return C.EvidenceReport(slo_f1=SLO_F1, rows=rows)
