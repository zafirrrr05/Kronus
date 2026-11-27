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


def build_stream(rows: list, order: str, cap: int = FILE_CAP) -> list[Step]:
    """The replay steps for these rows: chapter markers followed by their events."""
    return _file_order(rows, cap)
