"""Machine checks shown on the Set up screen and by `python -m dashboard.server --check`."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from dashboard.server import contract as C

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


def run_preflight(root: Path) -> list[C.CheckItem]:
    root = Path(root)
    return [_packages()]
