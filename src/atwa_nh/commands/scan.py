from __future__ import annotations

import argparse

from ..models import AccessPoint
from ..scan import scan_managed, scan_monitor, sort_by_signal
from ._common import resolve_capability


def _format(ap: AccessPoint) -> str:
    return (
        f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tch={ap.channel}"
        f"\t{ap.security}\t{ap.signal} dBm"
    )


def main(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    if managed:
        for ap in sort_by_signal(scan_managed(cap.iface)):
            print(_format(ap))
        return 0

    def emit(ap: AccessPoint) -> None:
        print(_format(ap), flush=True)

    scan_monitor(cap, args.duration, on_ap=emit)
    return 0
