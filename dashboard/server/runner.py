"""The run engine. One run = one thread running its own asyncio loop.

The live session or benchmark lives on that loop. HTTP handlers never touch it directly:
they submit coroutines to the loop and take the same lock as the stepping loop, so a command
always sees the session between two steps. Every message the run produces is buffered as a
numbered `Envelope` for the event page and the SSE stream.
"""

from __future__ import annotations

import asyncio
import logging
import math
import threading
from collections.abc import Awaitable, Callable
from pathlib import Path

from dashboard.server import contract as C
from dashboard.server.benchmark import BenchmarkRun
from dashboard.server.datasets import LoadedDataset
from dashboard.server.live import LiveSession
from dashboard.server.metrics import RunningTally
from dashboard.server.profiles import LoadedProfile

log = logging.getLogger("dashboard.runner")

ENDED = ("finished", "stopped", "error")
START_WAIT_SECONDS = 15.0     # how long a command waits for the session to start
TICK_INTERVAL = 0.1           # live ticks are sent at most 10 times a second
MAX_CATCH_UP = 0.5            # the pacing never bursts more than this to catch up
IDLE_CLOCK_SECONDS = 1.0      # after the stream ends, the replay clock moves once a second
BENCH_INTERVAL = 0.1          # seconds between benchmark reveal ticks
BENCH_FULL_SECONDS = 20.0     # at speed 1.0 everything is revealed in about this long
SPEED_RANGE = {"live": (1.0, 200.0), "benchmark": (0.1, 20.0)}
DEFAULT_SPEED = {"live": 20.0, "benchmark": 1.0}
COMMAND_TIMEOUT = 60.0
STOP_WAIT_SECONDS = 30.0


class InvalidCommand(ValueError):
    """The command is malformed for this run (HTTP 422)."""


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
        # asyncio primitives bind to the loop that first uses them: the run loop.
        self.lock = asyncio.Lock()
        self._started = asyncio.Event()
        self._wake = asyncio.Event()
        self._stop_requested = False

    # --- message buffer -------------------------------------------------------------

    def emit(self, kind: str, payload: C.Wire, new_state: str | None = None) -> None:
        """Buffers one message. Payloads are validated against the contract and stored as
        JSON-safe data, so what the browser receives is exactly what was checked here.
        `new_state` changes the run state in the same step, so a reader never sees an ended
        state before the message that announces it."""
        data = C.PAYLOADS[kind].model_validate(payload.model_dump()).model_dump(mode="json")
        with self._events_lock:
            envelope = C.Envelope(seq=len(self._events) + 1, run_id=self.run_id, type=kind,
                                  data=data)
            self._events.append(envelope)
            if new_state is not None:
                self.state = new_state

    def events_after(self, after: int) -> tuple[list[C.Envelope], int, str]:
        with self._events_lock:
            return list(self._events[max(after, 0):]), len(self._events), self.state

    def set_state(self, state: str) -> None:
        self.emit("run_state", C.RunState_(state=state, speed=self.speed), new_state=state)

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()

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
        try:
            await self._run()
        except Exception as exc:
            log.exception("Run %s failed", self.run_id)
            await self._error_report()
            self.emit("run_error", C.RunError(message=f"{type(exc).__name__}: {exc}",
                                              hint="See the server log."))
            self.set_state("error")
            await self._close_session()
        finally:
            self._started.set()

    async def _run(self) -> None:
        if self.mode == "benchmark":
            await self._run_benchmark()
        else:
            await self._run_live()

    # --- live -------------------------------------------------------------------------

    async def _run_live(self) -> None:
        session = LiveSession(self.dataset, self.profile, self.run_id, self.stream_order,
                              self.db_path, self.emit, opa_binary=self.opa_binary,
                              root=self.root)
        self.emit("run_started", C.RunStarted(
            mode="live", dataset=self.dataset.info, profile=self.profile.info,
            stream_order=session.stream_order, total_events=session.total,
            caveats=self.caveats))
        self.session = session
        await session.start()
        session.lock = self.lock
        self.set_state("running")
        self._started.set()
        await self._live_stream(session)
        if self._stop_requested:
            await self._stop()
            return
        async with self.lock:
            await session.finish()
            self.set_state("idle")
        await self._idle(session)
        await self._stop()

    async def _live_stream(self, session: LiveSession) -> None:
        """Steps through the stream at `speed` events per second until it ends or stops."""
        due = self.loop.time()
        last_tick = due
        while not self._stop_requested:
            now = self.loop.time()
            if self.state != "running":
                due = now
                await asyncio.sleep(0.02)
                continue
            if now < due:
                await asyncio.sleep(min(due - now, 0.05))
                continue
            async with self.lock:
                if self.state != "running":
                    continue
                kind = await self._step_event(session)
                if kind is None:
                    break
                due = max(due + 1.0 / self.speed, now - MAX_CATCH_UP)
                if now - last_tick >= TICK_INTERVAL:
                    self.emit("tick", session.tick())
                    last_tick = now
            # A step rarely suspends (OPA runs as a blocking subprocess), so when the stream is
            # behind schedule yield here; otherwise HTTP commands would wait for the whole run.
            await asyncio.sleep(0)

    async def _step_event(self, session: LiveSession) -> str | None:
        """Steps until one event was replayed (chapter markers are passed in the same turn)."""
        while True:
            kind = await session.step_one()
            if kind != "chapter":
                return kind

    async def _idle(self, session: LiveSession) -> None:
        """The stream has ended but the session stays usable. Move the replay clock with real
        time, so block timers keep counting down on screen."""
        last = self.loop.time()
        while not self._stop_requested:
            try:
                await asyncio.wait_for(self._wake.wait(), IDLE_CLOCK_SECONDS)
            except TimeoutError:
                pass
            if self._stop_requested:
                break
            now = self.loop.time()
            async with self.lock:
                session.advance_clock(now - last)
                self.emit("tick", session.tick())
            last = now

    # --- benchmark --------------------------------------------------------------------

    async def _run_benchmark(self) -> None:
        bench = BenchmarkRun(self.dataset, self.profile, seed=self.seed, root=self.root)
        lanes = bench.lanes()
        # Scoring every row takes a few seconds; do it off the loop so commands still answer.
        items = {lane: await asyncio.to_thread(bench.items, lane) for lane in lanes}
        self.session = bench
        self._bench_lanes = lanes
        self._bench_items = items
        self._bench_revealed = {lane: 0 for lane in lanes}
        self._bench_tallies = {lane: RunningTally() for lane in lanes}
        self._bench_done: dict[str, C.BenchDone] = {}
        self.emit("run_started", C.RunStarted(
            mode="benchmark", dataset=self.dataset.info, profile=self.profile.info,
            stream_order=None, total_events=sum(len(v) for v in items.values()),
            caveats=self.caveats))
        self.set_state("running")
        self._started.set()
        progress = 0.0
        last = self.loop.time()
        while not self._stop_requested and len(self._bench_done) < len(lanes):
            await asyncio.sleep(BENCH_INTERVAL)
            now = self.loop.time()
            elapsed, last = now - last, now
            if self.state != "running":
                continue
            async with self.lock:
                progress = min(1.0, progress + elapsed * self.speed / BENCH_FULL_SECONDS)
                for lane in lanes:
                    self._reveal(lane, math.ceil(progress * len(items[lane])))
        if self._stop_requested:
            await self._stop()
            return
        self.report = self._bench_report("finished")
        self.emit("run_finished", C.RunFinished(state="finished", summary={
            "lanes": {lane: done.parity for lane, done in self._bench_done.items()}}))
        self.set_state("finished")

    def _reveal(self, lane: str, upto: int) -> None:
        """Reveals the lane's items up to position `upto` and reports the new ones."""
        if lane in self._bench_done:
            return
        items = self._bench_items[lane]
        start, upto = self._bench_revealed[lane], min(upto, len(items))
        if upto > start:
            new = items[start:upto]
            tally = self._bench_tallies[lane]
            for item in new:
                tally.add(bool(item.truth), bool(item.predicted))
            self._bench_revealed[lane] = upto
            self.emit("bench_tick", C.BenchTick(lane=lane, revealed=upto, total=len(items),
                                                tally=tally.tally(), items=new))
        if self._bench_revealed[lane] >= len(items):
            done = self.session.done(lane)
            self._bench_done[lane] = done
            self.emit("bench_done", done)

    def _bench_report(self, state: str) -> C.RunReport:
        return C.RunReport(
            run_id=self.run_id, mode="benchmark", state=state, dataset=self.dataset.info,
            profile=self.profile.info, processed=sum(self._bench_revealed.values()),
            bouncer=None, detective=None, actions={}, latency=[], log_entries=0, chain=None,
            bench=[self._bench_done[lane] for lane in self._bench_lanes
                   if lane in self._bench_done],
            caveats=self.caveats)

    async def _stop(self) -> None:
        """Final report first, then close the session; the run then ends."""
        async with self.lock:
            if isinstance(self.session, LiveSession):
                self.emit("tick", self.session.tick())
                self.report = await self._live_report("stopped")
                summary = {"processed": self.session.processed,
                           "windows": self.session.windows,
                           "actions": dict(self.session.actions)}
            elif self.mode == "benchmark":
                self.report = self._bench_report("stopped") if self.session else None
                summary = {"revealed": sum(getattr(self, "_bench_revealed", {}).values())}
            else:
                summary = {"processed": 0}
            self.emit("run_finished", C.RunFinished(state="stopped", summary=summary))
            await self._close_session()
            self.set_state("stopped")

    async def _live_report(self, state: str) -> C.RunReport:
        session: LiveSession = self.session
        tick = session.tick_snapshot([])
        return C.RunReport(
            run_id=self.run_id, mode="live", state=state, dataset=self.dataset.info,
            profile=self.profile.info, processed=tick.processed, bouncer=tick.bouncer,
            detective=tick.detective, actions=tick.actions, latency=tick.latency,
            log_entries=tick.log_entries, chain=await session.verify(), bench=[],
            caveats=self.caveats)

    async def _error_report(self) -> None:
        """Keeps what the run had reached, so the report still answers after a failure."""
        try:
            if isinstance(self.session, LiveSession) and self.session.logbook is not None:
                self.report = await self._live_report("error")
            elif isinstance(self.session, BenchmarkRun):
                self.report = self._bench_report("error")
        except Exception:
            log.exception("Run %s: could not build the report after the failure", self.run_id)

    async def _close_session(self) -> None:
        close = getattr(self.session, "close", None)
        if close is not None:
            try:
                await close()
            except Exception:
                log.exception("Run %s: closing the session failed", self.run_id)

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    # --- commands from HTTP handlers (called from other threads) ----------------------

    def submit(self, factory: Callable[[], Awaitable], timeout: float = COMMAND_TIMEOUT):
        """Runs a coroutine on the run loop and waits for its result."""
        if self.loop.is_closed() or not self._thread.is_alive():
            raise RunConflict("This run has ended.")
        future = asyncio.run_coroutine_threadsafe(factory(), self.loop)
        try:
            return future.result(timeout)
        except TimeoutError:
            future.cancel()
            raise

    def call(self, action: Callable[[LiveSession], Awaitable], *, live_only: bool = True):
        """Runs `action(session)` between two steps, holding the step lock. A command that
        arrives before the session has started waits for it briefly."""
        if live_only and self.mode != "live":
            raise RunConflict("That needs a live run; this is a benchmark.")
        if self.ended:
            raise RunConflict(f"This run has {self.state}.")

        async def run():
            await asyncio.wait_for(self._started.wait(), START_WAIT_SECONDS)
            async with self.lock:
                if self.ended or self.session is None:
                    raise RunConflict(f"This run has {self.state}.")
                return await action(self.session)

        return self.submit(run)

    def control(self, action: str, value: float | None = None) -> tuple[str, float]:
        if self.ended:
            raise RunConflict(f"This run has {self.state}.")
        if action == "speed":
            low, high = SPEED_RANGE[self.mode]
            if value is None or not (low <= value <= high):
                raise InvalidCommand(f"Speed must be between {low:g} and {high:g}.")
        if action == "stop":
            # Answer only once the run has really stopped (report cached, session closed).
            self.submit(self._request_stop)
            self.join(STOP_WAIT_SECONDS)
            if self._thread.is_alive():
                raise TimeoutError(f"Run {self.run_id} did not stop within {STOP_WAIT_SECONDS} s")
            return self.state, self.speed
        return self.submit(lambda: self._control(action, value))

    async def _request_stop(self) -> None:
        self._stop_requested = True
        self._wake.set()

    async def _control(self, action: str, value: float | None) -> tuple[str, float]:
        await asyncio.wait_for(self._started.wait(), START_WAIT_SECONDS)
        async with self.lock:
            if self.ended:
                raise RunConflict(f"This run has {self.state}.")
            if action == "speed":
                self.speed = float(value)
                self.set_state(self.state)
            elif self.state == "idle":
                raise RunConflict("The stream has finished; only stop and the live actions "
                                  "still apply.")
            elif action == "pause":
                if self.state == "running":
                    self._pause_tick()
                    self.set_state("paused")
            elif action == "resume":
                if self.state == "paused":
                    self.set_state("running")
            elif action == "step":
                if self.state != "paused":
                    raise RunConflict("Step works only while paused.")
                await self._step_once()
            else:
                raise InvalidCommand(f"Unknown action {action!r}.")
            return self.state, self.speed

    def _pause_tick(self) -> None:
        """When pausing, send any flows not yet reported so the shown position is exact."""
        if isinstance(self.session, LiveSession) and self.session._flows:
            self.emit("tick", self.session.tick())

    async def _step_once(self) -> None:
        if isinstance(self.session, LiveSession):
            if await self._step_event(self.session) is not None:
                self.emit("tick", self.session.tick())
        else:
            for lane in self._bench_lanes:
                self._reveal(lane, self._bench_revealed[lane] + 1)

    def get_report(self) -> C.RunReport:
        """The run's report: cached once the run ended, else computed from its current state."""
        if self.report is not None and (self.ended or self.mode == "benchmark"):
            return self.report
        if self.mode == "benchmark":
            async def bench():
                await asyncio.wait_for(self._started.wait(), START_WAIT_SECONDS)
                return self._bench_report(self.state)
            return self.submit(bench)

        async def live():
            await asyncio.wait_for(self._started.wait(), START_WAIT_SECONDS)
            async with self.lock:
                if self.report is not None and self.ended:
                    return self.report
                return await self._live_report(self.state)
        return self.submit(live)

    def stop(self, timeout: float = 15.0) -> None:
        """Stops the run (if it has not ended) and waits for its thread."""
        if not self.ended and self._thread.is_alive():
            try:
                self.control("stop")
            except (RunConflict, TimeoutError, RuntimeError):
                log.exception("Run %s: stop did not complete cleanly", self.run_id)
        self.join(timeout)
