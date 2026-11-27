"""The dashboard may display only numbers it computed or read at run time."""

import json
import re

from .conftest import ROOT

SOURCES = ["dashboard/server", "dashboard/web/src"]
FORBIDDEN_CODE = {
    "random data in the front end": re.compile(r"Math\.random\s*\("),
}


def source_files():
    for base in SOURCES:
        for f in (ROOT / base).rglob("*"):
            if f.suffix in (".py", ".ts", ".tsx") and not any(
                    part in ("fixtures", "__pycache__", "node_modules") for part in f.parts) \
                    and ".test." not in f.name:
                yield f


def committed_scores() -> set[str]:
    values = set()

    def walk(node, key=""):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif key in ("precision", "recall", "f1", "accuracy") and isinstance(node, float) \
                and 0 < node < 1:
            text = f"{node:.4f}".rstrip("0")
            if len(text) >= 5:                       # skip 0.5, 1.0 and the like
                values.add(text.lstrip("0"))

    for f in (ROOT / "results/experiments").glob("*_metrics.json"):
        walk(json.loads(f.read_text()))
    return values


def test_no_published_score_is_typed_into_the_source():
    scores = committed_scores()
    assert scores
    for f in source_files():
        text = f.read_text(encoding="utf-8")
        for value in scores:
            percent = f"{float('0' + value) * 100:.2f}"
            for needle in (value, percent):
                assert not re.search(rf"(?<![\d.])0?{re.escape(needle)}(?!\d)", text), \
                    f"{f.relative_to(ROOT)} contains the published score {needle}"


def test_no_random_numbers_in_displayed_data():
    for f in source_files():
        text = f.read_text(encoding="utf-8")
        for reason, pattern in FORBIDDEN_CODE.items():
            assert not pattern.search(text), f"{f.relative_to(ROOT)}: {reason}"
