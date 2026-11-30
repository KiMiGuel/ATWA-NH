from __future__ import annotations

import argparse

from ..display import ap_table, terminal_width
from ..models import AccessPoint
from ..scan import eapol_hunt as hunt_eapol
from ..scan import scan_managed, scan_monitor, sort_by_signal, wps_recon
from ._common import resolve_capability


def wps_recon(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    width = terminal_width()
    if managed:
        for line in ap_table(sort_by_signal(wps_recon(scan_managed(cap.iface))), width):
            print(line)
        return 0

    found: dict[str, AccessPoint] = {}

    def emit(ap: AccessPoint) -> None:
        if ap.wps == "enabled":
            found[ap.bssid] = ap

    scan_monitor(cap, args.duration, on_ap=emit)
    for line in ap_table(sort_by_signal(found.values()), width):
        print(line)
    return 0


def eapol_hunt(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    for frame in hunt_eapol(cap, args.duration):
        print(frame.hex())
    return 0
