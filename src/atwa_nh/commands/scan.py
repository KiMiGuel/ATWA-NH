from __future__ import annotations

import argparse
import sys

from ..models import AccessPoint
from ..scan import (
    channels_for_band,
    parse_channel_range,
    scan_managed,
    scan_monitor,
    sort_by_signal,
)
from ._common import resolve_capability

_BASE_HEADER = f"{'BSSID':<18}  {'SSID':<24}  {'CH':>3}  {'SECURITY':<8}  {'SIGNAL':>8}"


def _format(ap: AccessPoint, show_clients: bool = False) -> str:
    signal = "?" if ap.signal is None else str(ap.signal)
    channel = "?" if ap.channel is None else str(ap.channel)
    clients = ""
    if show_clients and ap.clients:
        clients = "  clients: " + " ".join(
            f"*{c}" for c in sorted(ap.clients)
        )
    return (
        f"{ap.bssid:<18}  {(ap.ssid or '<hidden>'):<24}  {channel:>3}  "
        f"{(ap.security or '?'):<8}  {signal:>7} dBm{clients}"
    )

def _header(show_clients: bool = False) -> None:
    header = _BASE_HEADER
    if show_clients:
        header += "  CLIENTS"
    print(header, flush=True)
    print("-" * len(header), flush=True)


def _channels_from_args(args: argparse.Namespace) -> list[int] | None:
    """Resolve the channel list from --channels or --band, or None for all."""
    if getattr(args, "channels", None):
        return parse_channel_range(args.channels)
    band = getattr(args, "band", "Both") or "Both"
    return channels_for_band(band)


def main(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    channels = None if managed else _channels_from_args(args)
    verbose = getattr(args, "verbose", 0)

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
        _header(getattr(args, "clients", False))
        for ap in aps:
            print(_format(ap, show_clients=getattr(args, "clients", False)))
        return 0

    printed = False

    def emit(ap: AccessPoint) -> None:
        nonlocal printed
        if not printed:
            _header(getattr(args, "clients", False))
            printed = True
        print(_format(ap, show_clients=getattr(args, "clients", False)), flush=True)

    aps, blocked = scan_monitor(
        cap, args.duration, on_ap=emit, channels=channels, verbose=verbose,
    )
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
