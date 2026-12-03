"""Width-aware rendering for terminal output.

Every AP occupies exactly one terminal row, even when its SSID is long, so
callers that redraw a live view can count rows reliably with ANSI cursor moves.
"""

from __future__ import annotations

import shutil
from collections.abc import Sequence

from .models import AccessPoint

# Smallest usable width for a single-line AP summary. Below this we fall back
# to BSSID + channel + signal only.
_MIN_AP_LINE = 40

# header, minimum width, right-aligned, index into the value tuple
_FULL_COLUMNS: tuple[tuple[str, int, bool, int], ...] = (
    ("#", 1, True, 0),
    ("BSSID", 6, False, 1),
    ("SSID", 3, False, 2),
    ("CH", 2, True, 3),
    ("SEC", 3, False, 4),
    ("SIGNAL", 5, True, 5),
)
# On narrow screens channel/security are dropped so the BSSID stays readable.
_COMPACT_COLUMNS: tuple[tuple[str, int, bool, int], ...] = (
    ("#", 1, True, 0),
    ("BSSID", 17, False, 1),
    ("SSID", 3, False, 2),
    ("SIGNAL", 5, True, 5),
)
_COMPACT_BELOW = 60
_MIN_TOTAL = 39


def terminal_width() -> int:
    """Best-effort terminal width, with a sane floor for very small screens."""
    try:
        return max(20, shutil.get_terminal_size().columns)
    except (AttributeError, OSError, ValueError):
        return 80


def fit_text(text: str, width: int) -> str:
    """Truncate *text* to *width* columns, appending ``…`` when truncated."""
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


def _fit(text: str, width: int) -> str:
    return fit_text(text, width)


def _values(aps: Sequence[AccessPoint], start: int):
    for index, ap in enumerate(aps, start):
        yield (
            f"{index})",
            ap.bssid,
            ap.ssid or "<hidden>",
            str(ap.channel) if ap.channel is not None else "-",
            ap.security or "-",
            f"{ap.signal} dBm" if ap.signal is not None else "-",
        )


def format_ap_line(ap: AccessPoint, width: int, show_clients: bool = False) -> str:
    """Render one AP as a single line, clamped to *width* columns.

    Always shows BSSID, channel and signal.  SSID and security are added only
    when there is room, with the SSID truncated first.  When *show_clients* is
    set and the AP has known associated clients, a client count is appended.
    No tabs are emitted so output stays aligned regardless of terminal tab-stop
    settings.
    """
    bssid = ap.bssid
    channel = str(ap.channel) if ap.channel is not None else "?"
    signal = str(ap.signal) if ap.signal is not None else "?"
    security = ap.security or "?"
    ssid = ap.ssid or "<hidden>"

    parts = [bssid, f"ch={channel}", f"{signal} dBm"]
    line = "  ".join(parts)

    sec_part = security
    if len(line) + 2 + len(sec_part) <= width:
        line += f"  {sec_part}"

    remaining = width - len(line) - 2
    if remaining >= 3:
        ssid_fit = _fit(ssid, remaining)
        line += f"  {ssid_fit}"

    if show_clients and ap.clients:
        client_part = f"(*{len(ap.clients)} client{'s' if len(ap.clients) > 1 else ''})"
        if len(line) + 2 + len(client_part) <= width:
            line += f"  {client_part}"

    return _fit(line, width)


def ap_table(
    aps: Sequence[AccessPoint], width: int, start: int = 1
) -> list[str]:
    """Return bordered table lines for *aps*, clamped to *width* columns."""
    columns = _COMPACT_COLUMNS if width < _COMPACT_BELOW else _FULL_COLUMNS
    rows = list(_values(aps, start))
    widths = [len(column[0]) for column in columns]
    for row in rows:
        for position, column in enumerate(columns):
            widths[position] = max(widths[position], len(row[column[3]]))

    budget = max(_MIN_TOTAL, width)
    minimums = [column[1] for column in columns]
    while True:
        total = sum(value + 2 for value in widths) + len(widths) + 1
        if total <= budget:
            break
        candidates = [
            (widths[position] - minimums[position], position)
            for position in range(len(widths))
            if widths[position] > minimums[position]
        ]
        if not candidates:
            break
        _, position = max(candidates)
        widths[position] -= 1

    def border(left: str, middle: str, right: str) -> str:
        return left + middle.join("─" * (value + 2) for value in widths) + right

    def render(values: tuple[str, ...], header: bool = False) -> str:
        cells = []
        for position, column in enumerate(columns):
            text = column[0] if header else values[column[3]]
            text = _fit(text, widths[position])
            cells.append(
                text.rjust(widths[position])
                if column[2]
                else text.ljust(widths[position])
            )
        return "│ " + " │ ".join(cells) + " │"

    lines = [border("┌", "┬", "┐"), render((), header=True)]
    if rows:
        lines.append(border("├", "┼", "┤"))
        lines.extend(render(row) for row in rows)
    lines.append(border("└", "┴", "┘"))
    return lines
