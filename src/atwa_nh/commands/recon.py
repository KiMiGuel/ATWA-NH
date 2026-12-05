from __future__ import annotations

import argparse
import sys

from ..capture import _classify_eapol_key, _extract_eapol_key, _strip_radiotap
from ..models import AccessPoint
from ..scan import eapol_hunt as hunt_eapol
from ..scan import scan_managed, scan_monitor, sort_by_signal
from ..scan import wps_recon as filter_wps
from ._common import resolve_capability

_WPS_HEADER = f"{'BSSID':<18}  {'SSID':<24}  WPS"
_WPS_RULE = "-" * len(_WPS_HEADER)


def _wps_row(ap) -> str:
    return f"{ap.bssid:<18}  {(ap.ssid or '<hidden>'):<24}  {ap.wps}"


def wps_recon(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    if managed:
        if verbose >= 1:
            print(
                f"[verbose] managed-mode WPS recon on {cap.iface} "
                f"({args.duration:g}s)",
                file=sys.stderr,
                flush=True,
            )
        aps = [ap for ap in sort_by_signal(filter_wps(scan_managed(cap.iface))) if ap.wps == "enabled"]
    else:
        seen: dict[str, AccessPoint] = {}

        def emit(ap) -> None:
            if ap.wps == "enabled":
                seen[ap.bssid] = ap
                print(_wps_row(ap), flush=True)
                if verbose >= 2:
                    print(
                        f"[verbose] WPS AP found: {ap.bssid}  ssid={ap.ssid or '<hidden>'}  "
                        f"ch={ap.channel}  signal={ap.signal}",
                        file=sys.stderr,
                        flush=True,
                    )

        if verbose >= 1:
            print(
                f"[verbose] monitor-mode WPS recon on {cap.iface} "
                f"({args.duration:g}s)",
                file=sys.stderr,
                flush=True,
            )
        scan_monitor(cap, args.duration, on_ap=emit)
        aps = list(seen.values())
    if not aps:
        print(
            f"note: no WPS-enabled APs seen on {cap.iface} in {args.duration:g}s",
            file=sys.stderr,
        )
        return 1
    if managed:
        print(_WPS_HEADER)
        print(_WPS_RULE)
        for ap in aps:
            print(_wps_row(ap))
    return 0


def eapol_hunt(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    if verbose >= 1:
        print(
            f"[verbose] listening for EAPOL on {cap.iface} "
            f"({args.duration:g}s)",
            file=sys.stderr,
            flush=True,
        )
    print(f"listening for EAPOL on {cap.iface} for {args.duration:g}s...", file=sys.stderr, flush=True)

    seen: dict[str, int] = {}  # message -> count
    pmkid_seen = False
    count = 0
    for frame in hunt_eapol(cap, args.duration, verbose=verbose):
        count += 1
        body = _strip_radiotap(frame)
        if len(body) >= 24:
            sta = ":".join(f"{b:02x}" for b in body[4:10])
            ap = ":".join(f"{b:02x}" for b in body[10:16])
        else:
            sta = ap = "?"
        key = _extract_eapol_key(frame)
        msg: str | None = "EAPOL"
        pmkid = False
        if key is not None:
            msg, pmkid = _classify_eapol_key(key, None)
            if msg is None:
                msg = "EAPOL-Key"
            if pmkid:
                pmkid_seen = True
        print(
            f"  {msg:8s}  sta={sta}  ap={ap}"
            + ("  PMKID" if pmkid else ""),
            flush=True,
        )
        if msg and msg != "EAPOL" and msg != "EAPOL-Key":
            seen[msg] = seen.get(msg, 0) + 1

    if not count:
        print("note: no EAPOL frames seen (are clients associating?)", file=sys.stderr)
        return 1
    print(f"{count} EAPOL frame(s) seen", file=sys.stderr)
    if seen:
        summary = ", ".join(f"{k}={v}" for k, v in sorted(seen.items()))
        print(f"  handshake messages: {summary}", file=sys.stderr)
    if pmkid_seen:
        print("  PMKID detected", file=sys.stderr)
    if verbose >= 2:
        print(
            f"[verbose] total EAPOL frames captured: {count}",
            file=sys.stderr,
            flush=True,
        )
    return 0
