from __future__ import annotations

import os
import time
from pathlib import Path

SHARED_CANDIDATES = (Path("/sdcard/nh_files/atwa-ng"),)


def resolve_outdir() -> Path:
    """Pick a writable output directory without consulting SUDO_USER or chown."""
    for candidate in SHARED_CANDIDATES:
        if candidate.is_dir() and os.access(candidate, os.W_OK):
            return candidate
    out = Path.home() / ".atwa-nh"
    out.mkdir(parents=True, exist_ok=True)
    return out


def unique_path(path: Path) -> Path:
    """Return ``path``, or a numbered variant if it already exists.

    Captures are timestamped to the second; two runs started in the same
    second used to overwrite each other. This keeps the caller's exact name
    when possible and only adds a suffix on collision (adapted from NG's
    storage.unique_path).
    """
    if not path.exists():
        return path
    for index in range(2, 1000):
        candidate = path.with_name(f"{path.stem}_{index}{path.suffix}")
        if not candidate.exists():
            return candidate
    return path.with_name(f"{path.stem}_{int(time.time())}{path.suffix}")
