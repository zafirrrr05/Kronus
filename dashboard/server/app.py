"""The dashboard's HTTP API and the built web app, served from one origin."""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse

from dashboard.server import contract as C
from dashboard.server.benchmark import LANES, BenchmarkRun
from dashboard.server.datasets import DatasetError, LoadedDataset, load_dataset
from dashboard.server.evidence import load_evidence
from dashboard.server.live import NSL_TRAIN, training_features
from dashboard.server.paths import REPO_ROOT, opa_binary
from dashboard.server.preflight import run_preflight
from dashboard.server.profiles import (
    LoadedProfile,
    discover_profiles,
    load_profile,
    run_caveats,
)
from dashboard.server.runner import DEFAULT_SPEED, SPEED_RANGE, InvalidCommand, Run, RunConflict

log = logging.getLogger("dashboard.app")

NSL_TEST_ID = "nsl-kdd-test"
NSL_TEST_NAME = "NSL-KDD test set (KDDTest+)"
NSL_TEST_FILE = "data/real/KDDTest+.txt"
DATASET_SUFFIXES = (".csv", ".txt")
MAX_UPLOAD_BYTES = 600 * 1024 * 1024
KEEP_RUNS = 4
BUILD_NOTICE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>KRONUS dashboard</title></head><body style="font-family:sans-serif;margin:3rem">
<h1>The web app is not built yet</h1>
<p>The API is running. Build the screens once, then reload this page:</p>
<pre>cd dashboard/web &amp;&amp; npm ci &amp;&amp; npm run build</pre></body></html>"""
SSE_POLL_SECONDS = 0.05
SSE_PING_SECONDS = 10.0


def safe_filename(raw: str) -> str:
    """Only the last path part, only letters, digits and ._-, no leading dots, and a .csv or
    .txt suffix, so an upload can never land outside the uploads folder."""
    base = re.split(r"[\\/]", raw or "")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "", base).lstrip(".")
    if not name:
        name = "upload.csv"
    if Path(name).suffix.lower() not in DATASET_SUFFIXES:
        name += ".csv"
    return name


def answer(action):
    """Runs a command and turns the run engine's errors into HTTP status codes."""
    try:
        return action()
    except RunConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except InvalidCommand as exc:
        raise HTTPException(422, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, f"Not found: {exc.args[0] if exc.args else exc}") from exc
    except TimeoutError as exc:
        raise HTTPException(504, "The run did not answer in time. See the server log.") from exc


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", Path(name).name.lower()).strip("-") or "upload"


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
        self.runs: OrderedDict[str, Run] = OrderedDict()
        self.start_lock = threading.Lock()
        self.current: Run | None = None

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

    def start_run(self, request: C.StartRun) -> Run:
        """Validates the request, stops the current run, and starts the new one."""
        with self.lock:
            dataset = self.datasets.get(request.dataset_id)
        if dataset is None:
            raise HTTPException(404, f"Unknown dataset {request.dataset_id!r}.")
        try:
            profile = self.profile(request.profile_id)
        except KeyError:
            raise HTTPException(404, f"Unknown model profile {request.profile_id!r}.") from None
        low, high = SPEED_RANGE[request.mode]
        speed = DEFAULT_SPEED[request.mode] if request.speed is None else request.speed
        if not low <= speed <= high:
            raise HTTPException(422, f"Speed must be between {low:g} and {high:g}.")
        if request.mode == "benchmark":
            problem = self._benchmark_problem(dataset, profile)
        else:
            problem = None if profile.bouncer and profile.detective else (
                "Live mode needs both the fast-lane and the graph-lane model.")
        if problem:
            raise HTTPException(422, problem)
        opa = opa_binary(self.root)
        if request.mode == "live" and opa is None:
            raise HTTPException(503, "OPA is not installed, and every live decision goes "
                                     "through it. See the Set up screen for the fix.")
        with self.start_lock:
            return self._start(request, dataset, profile, speed, opa)

    def _start(self, request: C.StartRun, dataset: LoadedDataset, profile: LoadedProfile,
               speed: float, opa: str | None) -> Run:
        """Starts are serialised: a double click cannot leave two runs going."""
        if self.current is not None:
            self.current.stop()
        run_id = uuid.uuid4().hex[:12]
        caveats = run_caveats(dataset.info, profile.info, request.mode, request.stream_order)
        run = Run(run_id, request.mode, dataset, profile, caveats=caveats, speed=speed,
                  stream_order=request.stream_order, seed=request.seed,
                  db_path=self.data_dir / f"run-{run_id}.db", opa_binary=opa or "opa",
                  root=self.root)
        evicted = []
        with self.lock:
            self.runs[run_id] = run
            self.current = run
            while len(self.runs) > KEEP_RUNS:
                evicted.append(self.runs.popitem(last=False)[1])
        run.start()
        for old in evicted:
            old.stop()
            if not old.alive:
                self._remove_db(old)
        return run

    def _benchmark_problem(self, dataset: LoadedDataset, profile: LoadedProfile) -> str | None:
        if not dataset.info.labelled:
            return "This file has no labels, so it cannot be benchmarked."
        bench = BenchmarkRun(dataset, profile, root=self.root)
        if bench.lanes():
            return None
        return " ".join(p for p in (bench.lane_problem(lane) for lane in LANES) if p)

    def _remove_db(self, run: Run) -> None:
        if run.db_path is not None:
            for suffix in ("", "-wal", "-shm"):
                Path(f"{run.db_path}{suffix}").unlink(missing_ok=True)

    def warm_drift_baseline(self) -> None:
        """Builds the training-feature baseline for drift once, in the background, so the end
        of the first live run does not wait for it."""
        train = self.root / NSL_TRAIN
        if train.is_file():
            try:
                training_features(train)
            except Exception:
                log.exception("Could not build the drift baseline from %s", train)

    def run(self, run_id: str) -> Run:
        with self.lock:
            run = self.runs.get(run_id)
        if run is None:
            raise HTTPException(404, f"Unknown run {run_id!r}. Start a run from Set up.")
        return run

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
        warm = threading.Thread(target=state.warm_drift_baseline, name="drift-baseline",
                                daemon=True)
        warm.start()
        yield
        if state.current is not None:
            await run_in_threadpool(state.current.stop)

    app = FastAPI(title="KRONUS dashboard", lifespan=lifespan)
    app.state.dashboard = state

    @app.get("/api/health", response_model=C.Health)
    def health() -> C.Health:
        return C.Health(status="ok", checks=run_preflight(root))

    @app.get("/api/catalog", response_model=C.Catalog)
    def catalog() -> C.Catalog:
        return state.catalog()

    @app.post("/api/datasets", response_model=C.DatasetInfo)
    async def upload(request: Request, filename: str = "upload.csv") -> C.DatasetInfo:
        name = safe_filename(filename)
        target = state.uploads / name
        # Written under a temporary name first, so a bad upload never replaces a good file.
        part = state.uploads / f".{uuid.uuid4().hex}.part"
        size = 0
        try:
            with open(part, "wb") as out:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD_BYTES:
                        raise HTTPException(413, "The file is larger than 600 MB.")
                    out.write(chunk)
            dataset_id = f"file-{slug(name)}"
            dataset = await run_in_threadpool(load_dataset, part, dataset_id, name)
            part.replace(target)
        except DatasetError as exc:
            part.unlink(missing_ok=True)
            raise HTTPException(400, str(exc)) from exc
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        with state.lock:
            state.datasets[dataset.info.id] = dataset
        return dataset.info

    @app.post("/api/runs", response_model=C.RunCreated)
    def create_run(request: C.StartRun) -> C.RunCreated:
        return C.RunCreated(run_id=state.start_run(request).run_id)

    @app.get("/api/runs/{run_id}/events", response_model=C.EventsPage)
    def events(run_id: str, after: int = 0) -> C.EventsPage:
        found, last, run_state = state.run(run_id).events_after(after)
        return C.EventsPage(events=found, last_seq=last, state=run_state)

    @app.get("/api/runs/{run_id}/stream")
    async def stream(run_id: str, request: Request, after: int = 0) -> StreamingResponse:
        run = state.run(run_id)
        last_id = request.headers.get("last-event-id", "")
        start = int(last_id) if last_id.isdigit() else max(after, 0)

        async def messages():
            sent = start
            last_ping = time.monotonic()
            while True:
                found, last, _ = run.events_after(sent)
                for envelope in found:
                    yield f"id: {envelope.seq}\ndata: {envelope.model_dump_json()}\n\n"
                sent = max(sent, last)
                if run.ended and sent >= run.events_after(sent)[1]:
                    return
                if await request.is_disconnected():
                    return
                if time.monotonic() - last_ping >= SSE_PING_SECONDS:
                    last_ping = time.monotonic()
                    yield ": ping\n\n"
                await asyncio.sleep(SSE_POLL_SECONDS)

        return StreamingResponse(messages(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.post("/api/runs/{run_id}/control")
    def control(run_id: str, command: C.Control) -> dict:
        run = state.run(run_id)
        run_state, speed = answer(lambda: run.control(command.action, command.value))
        return {"state": run_state, "speed": speed}

    @app.get("/api/runs/{run_id}/report", response_model=C.RunReport)
    def report(run_id: str) -> C.RunReport:
        run = state.run(run_id)
        return answer(run.get_report)

    @app.get("/api/runs/{run_id}/verdicts/{verdict_id}", response_model=C.VerdictDetail)
    def verdict(run_id: str, verdict_id: str) -> C.VerdictDetail:
        run = state.run(run_id)

        async def detail(session):
            return session.verdict_detail(verdict_id)
        return answer(lambda: run.call(detail))

    @app.post("/api/runs/{run_id}/decoy")
    def decoy(run_id: str, request: C.DecoyRequest) -> dict:
        run = state.run(run_id)
        answer(lambda: run.call(lambda session: session.decoy(request)))
        return {"status": "recorded"}

    @app.post("/api/runs/{run_id}/correction", response_model=C.CorrectionEvent)
    def correction(run_id: str, request: C.CorrectionRequest) -> C.CorrectionEvent:
        run = state.run(run_id)
        return answer(lambda: run.call(lambda session: session.correct(request)))

    @app.get("/api/runs/{run_id}/honeypot", response_model=C.HoneypotStatus)
    def honeypot_status(run_id: str) -> C.HoneypotStatus:
        run = state.run(run_id)

        async def status(session):
            return session.honey_status()
        return answer(lambda: run.call(status))

    @app.post("/api/runs/{run_id}/honeypot", response_model=C.HoneypotStatus)
    def honeypot(run_id: str, request: C.HoneypotRequest) -> C.HoneypotStatus:
        run = state.run(run_id)

        async def switch(session):
            if not request.enabled:
                return await session.stop_honeypot()
            try:
                return await session.start_honeypot(request.port, request.expose_on_lan)
            except OSError as exc:
                raise InvalidCommand(f"Port {request.port} cannot be used: {exc.strerror or exc}."
                                     " Pick another port.") from exc
        return answer(lambda: run.call(switch))

    @app.post("/api/runs/{run_id}/verify", response_model=C.VerifyResult)
    def verify(run_id: str) -> C.VerifyResult:
        run = state.run(run_id)
        return answer(lambda: run.call(lambda session: session.verify()))

    @app.post("/api/runs/{run_id}/tamper", response_model=C.TamperResult)
    def tamper(run_id: str) -> C.TamperResult:
        run = state.run(run_id)
        return answer(lambda: run.call(lambda session: session.tamper()))

    @app.get("/api/evidence", response_model=C.EvidenceReport)
    def evidence() -> C.EvidenceReport:
        return load_evidence(root)

    dist = root / "dashboard" / "web" / "dist"

    @app.get("/{path:path}", include_in_schema=False)
    def web(path: str):
        """The built web app. Unknown paths get index.html; before a build, a notice."""
        if path.startswith("api/"):
            raise HTTPException(404, f"No API route /{path}")
        index = dist / "index.html"
        if path:
            candidate = (dist / path).resolve()
            if candidate.is_file() and candidate.is_relative_to(dist.resolve()):
                return FileResponse(candidate)
        if index.is_file():
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
        return HTMLResponse(BUILD_NOTICE)

    return app
