"""The order in which live mode replays rows: the guided scenario or plain file order.

Rows are never shuffled. Each event gets a replay timestamp SPACING after the previous one,
so the featurizer's rate windows and the graph builder's 2 second windows see a steady clock.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from dashboard.server import contract as C

T0 = datetime(2026, 1, 1, tzinfo=UTC)
SPACING = timedelta(milliseconds=20)
CHAPTER_GAP = timedelta(seconds=120)
FILE_CAP = 5000


@dataclass
class Step:
    kind: Literal["chapter", "event"]
    chapter: C.Chapter | None = None
    row: object | None = None
    ts: datetime | None = None


FILE_CHAPTER = ("file", "File order", "Rows replayed in the order they are stored.")


def _file_order(rows: list, cap: int) -> list[Step]:
    chapter_id, title, caption = FILE_CHAPTER
    steps = [Step("chapter", chapter=C.Chapter(index=0, id=chapter_id, title=title,
                                               caption=caption))]
    for i, row in enumerate(rows[:cap]):
        steps.append(Step("event", row=row, ts=T0 + i * SPACING))
    return steps


# (id, rows taken from: a category or "file", slice start, slice end, title, caption)
SEGMENTS = [
    ("calm", "normal", 0, 200, "Ordinary traffic",
     "Only benign flows. Both lanes should stay quiet."),
    ("flood", "dos", 0, 250, "Flood",
     "Denial-of-service flows. Watch the fast lane and the circuit breaker."),
    ("scan", "probe", 0, 400, "Port scan",
     "Probe flows. The graph lane judges each 2 second window."),
    ("calm2", "normal", 200, 400, "Quiet again", "Benign flows after the attacks."),
    ("flood2", "dos", 250, 500, "Second flood",
     "Pick a blocked host and mark it a false positive."),
    ("mixed", "file", 0, 300, "File order", "The first 300 rows as stored, mixed together."),
    ("lull", "normal", 400, 500, "Lull",
     "Benign flows. The block limit resets, ready for the honeypot."),
]


def _scenario(rows: list) -> list[Step]:
    by_category: dict[str, list] = {}
    for row in rows:
        by_category.setdefault(row.category, []).append(row)
    steps: list[Step] = []
    ts: datetime | None = None
    for segment_id, source, start, end, title, caption in SEGMENTS:
        pool = rows if source == "file" else by_category.get(source, [])
        chosen = pool[start:end]
        if not chosen:
            continue
        index = sum(1 for s in steps if s.kind == "chapter")
        steps.append(Step("chapter", chapter=C.Chapter(index=index, id=segment_id, title=title,
                                                       caption=caption)))
        # A new chapter starts CHAPTER_GAP after the previous one ended, so the breaker's
        # one-minute window and the open graph window both close between chapters.
        ts = T0 if ts is None else ts + CHAPTER_GAP
        for i, row in enumerate(chosen):
            if i:
                ts += SPACING
            steps.append(Step("event", row=row, ts=ts))
    return steps


def build_stream(rows: list, order: str, cap: int = FILE_CAP) -> list[Step]:
    """The replay steps for these rows: chapter markers followed by their events.

    The scenario needs flood or port-scan rows; without either it falls back to file order."""
    categories = {row.category for row in rows}
    if order == "scenario" and categories & {"dos", "probe"}:
        return _scenario(rows)
    return _file_order(rows, cap)
