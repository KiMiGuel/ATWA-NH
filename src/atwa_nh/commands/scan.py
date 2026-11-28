from __future__ import annotations

import argparse

from ..scan import scan_managed, scan_monitor
from ._common import resolve_capability


def main(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    aps = scan_managed(cap.iface) if managed else scan_monitor(cap, args.duration)
    for ap in aps:
        print(f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tch={ap.channel}\t{ap.security}\t{ap.signal} dBm")
    return 0
