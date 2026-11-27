"""The dashboard's HTTP API and the built web app, served from one origin."""

from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from dashboard.server import contract as C
from dashboard.server.datasets import LoadedDataset, load_dataset
from dashboard.server.paths import REPO_ROOT
from dashboard.server.preflight import run_preflight
from dashboard.server.profiles import LoadedProfile, discover_profiles, load_profile

log = logging.getLogger("dashboard.app")

NSL_TEST_ID = "nsl-kdd-test"
NSL_TEST_NAME = "NSL-KDD test set (KDDTest+)"
NSL_TEST_FILE = "data/real/KDDTest+.txt"
DATASET_SUFFIXES = (".csv", ".txt")


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", Path(name).stem.lower()).strip("-") or "upload"


class AppState:
    """Everything the API shares between requests: the catalogue caches and the runs."""

    def __init__(self, root: Path, data_dir: Path) -> None:
        self.root = root
        self.data_dir = data_dir
        self.uploads = data_dir / "datasets"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.datasets: dict[str, LoadedDataset] = {}
        self._profiles: dict[str, LoadedProfile] = {}

    def scan_datasets(self) -> None:
        """Loads the bundled NSL-KDD test file and every file in data/dashboard/datasets.
        A file that fails to load is logged and skipped."""
        found: dict[str, LoadedDataset] = {}
        nsl = self.root / NSL_TEST_FILE
        candidates = [(NSL_TEST_ID, NSL_TEST_NAME, nsl)] if nsl.is_file() else []
        for path in sorted(self.uploads.iterdir()):
            if path.is_file() and path.suffix.lower() in DATASET_SUFFIXES:
                candidates.append((f"file-{slug(path.name)}", path.name, path))
        for dataset_id, name, path in candidates:
            cached = self.datasets.get(dataset_id)
            if cached is not None:
                found[dataset_id] = cached
                continue
            try:
                found[dataset_id] = load_dataset(path, dataset_id, name)
            except Exception:
                log.exception("Skipping dataset %s", path)
        with self.lock:
            self.datasets = found

    def profile(self, profile_id: str) -> LoadedProfile:
        """Loads a profile once and keeps it (KeyError for an unknown id)."""
        with self.lock:
            if profile_id not in self._profiles:
                self._profiles[profile_id] = load_profile(profile_id, self.root)
            return self._profiles[profile_id]

    def catalog(self) -> C.Catalog:
        with self.lock:
            datasets = [d.info for d in self.datasets.values()]
        return C.Catalog(datasets=datasets, profiles=discover_profiles(self.root))


def create_app(repo_root: Path | None = None, data_dir: Path | None = None) -> FastAPI:
    root = Path(repo_root or REPO_ROOT)
    state = AppState(root, Path(data_dir) if data_dir else root / "data" / "dashboard")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        state.scan_datasets()
        yield

    app = FastAPI(title="KRONUS dashboard", lifespan=lifespan)
    app.state.dashboard = state

    @app.get("/api/health", response_model=C.Health)
    def health() -> C.Health:
        return C.Health(status="ok", checks=run_preflight(root))

    @app.get("/api/catalog", response_model=C.Catalog)
    def catalog() -> C.Catalog:
        return state.catalog()

    return app
