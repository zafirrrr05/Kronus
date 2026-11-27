#!/usr/bin/env python3
"""Copies the frozen front-end tests for phases <= N into the web app. FROZEN.

    python3 dashboard/scripts/activate.py 10
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

DASH = Path(__file__).resolve().parents[1]
# file name -> first phase that needs it
UNIT = {"helpers.ts": 7, "p07_reduce.test.ts": 7, "p10_geometry.test.ts": 10,
        "p11_layout.test.ts": 11}
E2E = {"helpers.ts": 8, "p08_setup.spec.ts": 8, "p09_benchmark.spec.ts": 9,
       "p10_stage.spec.ts": 10, "p12_actions.spec.ts": 12, "p13_evidence.spec.ts": 13,
       "p14_presentation.spec.ts": 14}


def activate(phase: int) -> list[str]:
    done = []
    for table, source, target in ((UNIT, "tests/web", "web/src/acceptance"),
                                  (E2E, "tests/e2e", "web/e2e")):
        for name, first in table.items():
            if phase >= first:
                (DASH / target).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(DASH / source / name, DASH / target / name)
                done.append(f"{target}/{name}")
    return done


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].lstrip("P").isdigit():
        sys.exit("usage: activate.py <phase number>")
    files = activate(int(sys.argv[1].lstrip("P")))
    print("\n".join(files) if files else "no front-end tests for this phase yet")
