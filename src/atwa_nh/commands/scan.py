from __future__ import annotations

import argparse

from ..scan import scan_managed, scan_monitor
from ._common import resolve_capability


def main(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    aps = scan_managed(cap.iface) if "monitor" not in cap.modes else scan_monitor(cap, 10.0)
    for ap in aps:
        print(f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tch={ap.channel}\t{ap.security}\t{ap.signal} dBm")
    return 0
