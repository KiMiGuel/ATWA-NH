from __future__ import annotations

import argparse

from ..scan import eapol_hunt, scan_managed, scan_monitor, wps_recon
from ._common import resolve_capability


def wps_recon(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or "monitor" not in cap.modes
    aps = scan_managed(cap.iface) if managed else scan_monitor(cap, args.duration)
    for ap in wps_recon(aps):
        print(f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tWPS={ap.wps}")
    return 0


def eapol_hunt(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    for frame in eapol_hunt(cap, 10.0):
        print(frame.hex())
    return 0
