from __future__ import annotations

import argparse
import sys
import threading
import time

from ..display import format_ap_line, terminal_width
from ..models import AccessPoint
from ..radio import set_monitor
from ..scan import (
    channels_for_band,
    parse_channel_range,
    scan_managed,
    scan_monitor,
    sort_by_signal,
)
from ._common import resolve_capability


def _format(ap: AccessPoint, show_clients: bool = False, width: int = 80) -> str:
    line = format_ap_line(ap, width, show_clients=show_clients)
    if show_clients and ap.clients:
        clients = "  clients: " + " ".join(f"*{c}" for c in sorted(ap.clients))
        if len(line) + len(clients) <= width:
            line += clients
    return line


def _header(show_clients: bool = False, width: int = 80) -> None:
    # Keep the column order identical to format_ap_line(): BSSID, channel,
    # signal, security, then SSID. Rows use two spaces between fields.
    header = f"{'BSSID':<17}  {'CH':>4}  {'SIGNAL':>7}  {'SEC':<8}  SSID"
    if show_clients and len(header) + 10 <= width:
        header += "  CLIENTS"
    print(header[:width], flush=True)
    print("-" * min(len(header), width), flush=True)


def _channels_from_args(args: argparse.Namespace) -> list[int] | None:
    """Resolve the channel list from --channels or --band, or None for all."""
    if getattr(args, "channels", None):
        return parse_channel_range(args.channels)
    band = getattr(args, "band", "Both") or "Both"
    return channels_for_band(band)


def main(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    managed = getattr(args, "managed", False)
    if not managed and cap.current_mode != "monitor":
        # The adapter resolve_capability picked is monitor-capable but is still
        # in managed mode (the real AR9271 starting state). Enable monitor so the
        # live 802.11 scan actually runs, instead of silently falling back to a
        # managed `iw dev scan` that an unassociated card returns empty (bug #1).
        # Fall back to managed only when monitor genuinely cannot be enabled.
        if "monitor" in cap.modes:
            try:
                set_monitor(cap)
                if verbose >= 1:
                    print(
                        f"[verbose] enabled monitor mode on {cap.iface}",
                        file=sys.stderr,
                        flush=True,
                    )
            except Exception as exc:  # driver/permission dependent
                managed = True
                print(
                    f"note: could not enable monitor mode on {cap.iface} "
                    f"({exc}); falling back to managed-mode scan",
                    file=sys.stderr,
                    flush=True,
                )
        else:
            managed = True
    channels = None if managed else _channels_from_args(args)
    width = terminal_width()

    if managed:
        if verbose >= 1:
            print(
                f"[verbose] managed-mode scan on {cap.iface}",
                file=sys.stderr,
                flush=True,
            )
        aps = sort_by_signal(scan_managed(cap.iface))
        if not aps:
            print(
                f"note: no APs seen on {cap.iface} (managed-mode scan returned nothing)",
                file=sys.stderr,
            )
            return 1
        _header(getattr(args, "clients", False), width)
        for ap in aps:
            print(_format(ap, show_clients=getattr(args, "clients", False), width=width))
        return 0

    printed = False
    _emit_lock = threading.Lock()
    _pending: list[AccessPoint] = []
    _last_flush = 0.0
    EMIT_INTERVAL = 0.25  # seconds between flushes on mobile terminals

    def _flush_pending() -> None:
        nonlocal printed, _last_flush
        if not _pending:
            return
        if not printed:
            _header(getattr(args, "clients", False), width)
            printed = True
        for ap in _pending:
            print(_format(ap, show_clients=getattr(args, "clients", False), width=width))
        _pending.clear()
        _last_flush = time.monotonic()
        sys.stdout.flush()

    def emit(ap: AccessPoint) -> None:
        nonlocal printed
        with _emit_lock:
            _pending.append(ap)
            now = time.monotonic()
            if not printed or now - _last_flush >= EMIT_INTERVAL:
                _flush_pending()

    aps, blocked = scan_monitor(
        cap, args.duration, on_ap=emit, channels=channels, verbose=verbose,
    )
    _flush_pending()
    if blocked:
        print(
            f"note: regulatory domain blocks {len(blocked)} channel(s) -- "
            f"NOT scanned: {','.join(str(c) for c in blocked)}",
            file=sys.stderr,
        )
    if not printed:
        spec = args.channels if args.channels else args.band
        print(
            f"note: no APs seen on {cap.iface} in {args.duration:g}s "
            f"(channel spec: {spec}) "
            "(check monitor mode, channel plan and proximity)",
            file=sys.stderr,
        )
        return 1
    return 0
