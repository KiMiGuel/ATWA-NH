from __future__ import annotations

import os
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
