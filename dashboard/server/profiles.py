"""Model profiles: the default models and any experiment models found on disk."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dashboard.server import contract as C


@dataclass
class LoadedProfile:
    info: C.ProfileInfo
    bouncer: object | None
    detective: object | None


def discover_profiles(root: Path) -> list[C.ProfileInfo]:
    raise NotImplementedError


def load_profile(profile_id: str, root: Path) -> LoadedProfile:
    raise NotImplementedError


def run_caveats(ds_info: C.DatasetInfo, profile_info: C.ProfileInfo, mode: str,
                stream_order: str | None) -> list[str]:
    raise NotImplementedError
