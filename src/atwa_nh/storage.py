"""Capture storage conventions: where captures live on disk.

Organizes captures into per-target folders named ``<essid>_<bssid>`` so
captures for different APs don't collide and the target is recoverable from
the path. Adapted from ATWA-NG's storage.py, stdlib-only.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_BSSID_RE = re.compile(
    r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f])",
    re.IGNORECASE,
)

from .paths import resolve_outdir  # noqa: E402  (import after constants)


def user_home() -> Path:
    """Return the invoking user's home directory even when running under sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (KeyError, OSError):
            pass
    return Path.home()


def capture_root(create: bool = True) -> Path:
    """The capture root directory: the resolved outdir (~/atwa-nh or /sdcard/...)."""
    root = resolve_outdir()
    if create:
        root.mkdir(parents=True, exist_ok=True)
    return root


def sanitize_essid(essid: str, bssid: str) -> str:
    """Build a filesystem-safe per-target folder name: '<essid>_<bssid>'."""
    essid = (essid or "").strip()
    safe_bssid = bssid.replace(":", "-")
    if not essid or essid.lower().startswith("<length:"):
        return f"hidden_{safe_bssid}"
    safe = re.sub(r'[\\/:*?"<>|]', "", essid).replace(" ", "_")[:50]
    return f"{safe}_{safe_bssid}"


def target_capture_dir(essid: str | None, bssid: str, create: bool = True) -> Path:
    """Per-target capture folder: capture_root()/<essid>_<bssid>/."""
    path = capture_root(create=create) / sanitize_essid(essid or "", bssid)
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def normalize_bssid(value: str) -> str | None:
    """Return a canonical lowercase BSSID, or ``None`` if it is not one."""
    match = _BSSID_RE.search(value or "")
    return match.group(1).replace("-", ":").lower() if match else None


def bssid_from_path(path: str | Path) -> str | None:
    """Find the target BSSID encoded in a capture path or filename.

    Native captures are stored below ``<essid>_<BSSID>`` folders.  Inspects
    the filename and every parent component.  Returns ``None`` when no BSSID
    is found, which is intentional for user-supplied legacy paths.
    """
    parts = str(path).replace("\\", "/").split("/")
    for part in reversed(parts):
        match = _BSSID_RE.search(part)
        if match:
            return match.group(1).replace("-", ":").lower()
    return None
