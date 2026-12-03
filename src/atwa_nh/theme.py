from __future__ import annotations

import os
from typing import TextIO

# Reused verbatim from ATWA-NG's src/atwa/gui/theme.py (electric blue on
# near-black). Terminal output uses truecolor escape codes; NO_COLOR and
# non-TTY streams fall back to plain text.
PALETTE: dict[str, str] = {
    "bg": "#0a0e14",
    "panel": "#0f141c",
    "panel_alt": "#11161f",
    "border": "#e8f4ff",
    "border_dim": "#5c7a94",
    "fg": "#33bbff",
    "bright": "#ffffff",
    "accent": "#00e5ff",
    "accent_dim": "#0d94c9",
    "warn": "#ffe600",
    "error": "#ff3366",
    "info": "#7df9ff",
    "muted": "#3d7fa3",
    "go": "#39ff6a",
}


def style(
    text: object,
    color: str,
    *,
    enabled: bool = True,
    bold: bool = False,
    dim: bool = False,
) -> str:
    value = str(text)
    if not enabled:
        return value
    rgb = PALETTE[color].lstrip("#")
    red, green, blue = (int(rgb[i : i + 2], 16) for i in (0, 2, 4))
    attributes = ("\x1b[1m" if bold else "") + ("\x1b[2m" if dim else "")
    return f"{attributes}\x1b[38;2;{red};{green};{blue}m{value}\x1b[0m"


def color_enabled(stream: TextIO | None = None) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if stream is None:
        return False
    try:
        return stream.isatty()
    except (AttributeError, OSError):
        return False
