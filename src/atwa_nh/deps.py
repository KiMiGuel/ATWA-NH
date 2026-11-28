from __future__ import annotations

import shutil

REQUIRED_BINARIES = ("iw", "ip")


def check_deps() -> list[str]:
    """Return the required binaries that are not available on PATH."""
    return [name for name in REQUIRED_BINARIES if shutil.which(name) is None]
