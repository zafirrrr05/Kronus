"""Shared fixtures for the acceptance tests. FROZEN: part of the spec.

These tests need the real NSL-KDD files, the trained default models and OPA.
Missing prerequisites FAIL (they do not skip), so a green run always means the
dashboard was exercised against the real pipeline.
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
NSL_TEST = ROOT / "data/real/KDDTest+.txt"
KRONUS_HEADER = ["source_ip", "dest_ip", "dest_port", "protocol", "bytes", "duration_ms", "label"]


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def opa() -> str:
    from dashboard.server.paths import opa_binary

    found = opa_binary(ROOT)
    if not found:
        pytest.fail("OPA is missing. See docs/setup.md step 3 (put the binary in bin/opa).")
    return found


@pytest.fixture(scope="session")
def nsl():
    from dashboard.server.datasets import load_dataset

    if not NSL_TEST.is_file():
        pytest.fail("Run: python scripts/download_data.py")
    return load_dataset(NSL_TEST, "nsl-kdd-test", "NSL-KDD test")


@pytest.fixture(scope="session")
def profile():
    from dashboard.server.profiles import load_profile

    if not (ROOT / "models/registry/detective/detective.npz").is_file():
        pytest.fail("Train the default models first (docs/setup.md step 5).")
    return load_profile("registry", ROOT)


def write_kronus_csv(path: Path, rows) -> Path:
    """Writes real loader rows in the dashboard's generic CSV format."""
    names = {"normal": "benign", "dos": "flood", "probe": "port_scan"}
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(KRONUS_HEADER)
        for r in rows:
            w.writerow([r.source_ip, r.dest_ip, r.dest_port or "", str(getattr(
                r.protocol, "value", r.protocol)), r.total_bytes, r.duration_ms,
                names.get(r.category, r.category)])
    return path


def pick(rows, category: str, n: int, start: int = 0):
    return [r for r in rows if r.category == category][start:start + n]
