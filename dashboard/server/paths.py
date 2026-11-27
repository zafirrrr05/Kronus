"""Where the dashboard finds the repository and the OPA binary."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def opa_binary(root: Path) -> str | None:
    """The OPA binary to use: $KRONUS_OPA, then <root>/bin/opa, then opa on PATH.

    Returns None when none of them exists, so callers can say what is missing.
    """
    configured = os.environ.get("KRONUS_OPA")
    if configured:
        return configured if Path(configured).is_file() else None
    name = "opa.exe" if sys.platform == "win32" else "opa"
    local = Path(root) / "bin" / name
    if local.is_file():
        return str(local)
    return shutil.which("opa")
