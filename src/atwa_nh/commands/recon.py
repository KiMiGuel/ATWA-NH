from __future__ import annotations

import argparse

from ..scan import eapol_hunt as hunt_eapol
from ..scan import scan_managed, scan_monitor, sort_by_signal, wps_recon
from ._common import resolve_capability


def wps_recon(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    if managed:
        for ap in sort_by_signal(wps_recon(scan_managed(cap.iface))):
            print(f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tWPS={ap.wps}")
        return 0

    def emit(ap) -> None:
        if ap.wps == "enabled":
            print(f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tWPS={ap.wps}", flush=True)

    scan_monitor(cap, args.duration, on_ap=emit)
    return 0


def eapol_hunt(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    for frame in hunt_eapol(cap, args.duration):
        print(frame.hex())
    return 0
