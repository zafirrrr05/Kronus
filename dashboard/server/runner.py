"""The run engine. One run = one thread running its own asyncio loop.

The live session or benchmark lives on that loop. HTTP handlers never touch it directly:
they submit coroutines to the loop and take the same lock as the stepping loop, so a command
always sees the session between two steps. Every message the run produces is buffered as a
numbered `Envelope` for the event page and the SSE stream.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from pathlib import Path

from dashboard.server import contract as C
from dashboard.server.datasets import LoadedDataset
from dashboard.server.profiles import LoadedProfile

log = logging.getLogger("dashboard.runner")

ENDED = ("finished", "stopped", "error")
START_WAIT_SECONDS = 15.0     # how long a command waits for the session to start


class RunConflict(Exception):
    """The command does not fit the run's current state (HTTP 409)."""


class Run:
    def __init__(self, run_id: str, mode: str, dataset: LoadedDataset, profile: LoadedProfile,
                 *, caveats: list[str], speed: float, stream_order: str = "scenario",
                 seed: int = 7, db_path: Path | None = None, opa_binary: str = "opa",
                 root: Path | None = None) -> None:
        self.run_id = run_id
        self.mode = mode
        self.dataset = dataset
        self.profile = profile
        self.caveats = caveats
        self.speed = float(speed)
        self.stream_order = stream_order
        self.seed = seed
        self.db_path = db_path
        self.opa_binary = opa_binary
        self.root = root
        self.state: str = "running"
        self.session = None            # LiveSession or BenchmarkRun, created on the run loop
        self.report: C.RunReport | None = None
        self._events: list[C.Envelope] = []
        self._events_lock = threading.Lock()
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._thread_main, name=f"run-{run_id}",
                                        daemon=True)
        self.lock: asyncio.Lock | None = None          # created on the run loop
        self._started: asyncio.Event | None = None
        self._stop_requested = False

    # --- message buffer -------------------------------------------------------------

    def emit(self, kind: str, payload: C.Wire) -> None:
        """Buffers one message. Payloads are validated against the contract and stored as
        JSON-safe data, so what the browser receives is exactly what was checked here."""
        data = C.PAYLOADS[kind].model_validate(payload.model_dump()).model_dump(mode="json")
        with self._events_lock:
            envelope = C.Envelope(seq=len(self._events) + 1, run_id=self.run_id, type=kind,
                                  data=data)
            self._events.append(envelope)

    def events_after(self, after: int) -> tuple[list[C.Envelope], int, str]:
        with self._events_lock:
            return list(self._events[max(after, 0):]), len(self._events), self.state

    def set_state(self, state: str) -> None:
        self.state = state
        self.emit("run_state", C.RunState_(state=state, speed=self.speed))

    @property
    def ended(self) -> bool:
        return self.state in ENDED

    # --- thread and loop --------------------------------------------------------------

    def start(self) -> None:
        self._thread.start()

    def _thread_main(self) -> None:
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._main())
        finally:
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())
            self.loop.close()

    async def _main(self) -> None:
        self.lock = asyncio.Lock()
        self._started = asyncio.Event()
        try:
            await self._run()
        except Exception as exc:
            log.exception("Run %s failed", self.run_id)
            self.emit("run_error", C.RunError(message=f"{type(exc).__name__}: {exc}",
                                              hint="See the server log."))
            self.set_state("error")
            await self._close_session()
        finally:
            self._started.set()

    async def _run(self) -> None:
        raise NotImplementedError

    async def _close_session(self) -> None:
        close = getattr(self.session, "close", None)
        if close is not None:
            try:
                await close()
            except Exception:
                log.exception("Run %s: closing the session failed", self.run_id)

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)
