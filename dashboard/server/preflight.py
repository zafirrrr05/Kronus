"""Machine checks shown on the Set up screen and by `python -m dashboard.server --check`."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

from dashboard.server import contract as C
from dashboard.server.paths import opa_binary

PACKAGES = ["fastapi", "uvicorn", "pydantic", "numpy", "pandas", "xgboost", "autograd",
            "asyncssh"]


def _check(check_id: str, ok: bool, detail: str, fix: str) -> C.CheckItem:
    """One check result. The fix command is attached only when the check failed."""
    return C.CheckItem(id=check_id, ok=ok, detail=detail, fix=None if ok else fix)


def _packages() -> C.CheckItem:
    missing = [name for name in PACKAGES if importlib.util.find_spec(name) is None]
    if missing:
        detail = "Missing Python packages: " + ", ".join(missing)
    else:
        detail = "All required Python packages are installed"
    return _check("python_packages", not missing, detail,
                  "pip install -r dashboard/requirements.txt")


OPA_FIX = ("Download OPA as described in docs/setup.md and put the binary in bin/opa "
           "(or set KRONUS_OPA to its path)")


def _opa(root: Path) -> C.CheckItem:
    binary = opa_binary(root)
    if binary is None:
        return _check("opa", False, "OPA binary not found", OPA_FIX)
    try:
        done = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("opa", False, f"OPA at {binary} could not run: {exc}", OPA_FIX)
    if done.returncode != 0:
        return _check("opa", False, f"OPA at {binary} exited with code {done.returncode}",
                      OPA_FIX)
    first = done.stdout.strip().splitlines()[0] if done.stdout.strip() else "version unknown"
    return _check("opa", True, f"{binary} ({first})", OPA_FIX)


def run_preflight(root: Path) -> list[C.CheckItem]:
    root = Path(root)
    return [_packages(), _opa(root)]
