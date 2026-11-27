"""Loads a dataset file through the repository's own loaders, with honest provenance."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dashboard.server import contract as C

NSL_TEST_SHA256 = "fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84"
NSL_TRAIN_SHA256 = "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95"


class DatasetError(ValueError):
    """A file that cannot be used, with a message a presenter can act on."""


@dataclass
class LoadedDataset:
    info: C.DatasetInfo
    rows: list


def detect_format(path: Path) -> str:
    raise NotImplementedError


def load_dataset(path: Path, dataset_id: str, name: str,
                 max_rows: int = 200_000) -> LoadedDataset:
    raise NotImplementedError
