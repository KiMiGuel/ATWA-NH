from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..capture import (
    capture_handshake,
    capture_pmkid,
    pcap_has_eapol,
    summarize_capture,
    verify_capture,
)
from ._common import resolve_capability


def _describe(summary, kind: str) -> int:
    messages = ",".join(summary.messages) or "none"
    print(
        f"  {summary.eapol_key_frames} EAPOL-Key frame(s); messages: {messages}; "
        f"PMKID: {'yes' if summary.pmkid else 'no'}"
    )
    if kind == "handshake" and not summary.handshake_complete:
        print(
            f"warning: handshake incomplete (need M1-M4, saw {messages})",
            file=sys.stderr,
        )
    if kind == "pmkid" and not summary.pmkid:
        print("warning: no PMKID found in the capture", file=sys.stderr)
        return 1
    return 0


def _capture(args: argparse.Namespace, kind: str) -> int:
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    print(
        f"capturing {kind} traffic on {cap.iface} for {args.duration:g}s...",
        file=sys.stderr,
        flush=True,
    )
    if verbose >= 1:
        print(
            f"[verbose] interface={cap.iface}  duration={args.duration:g}s  "
            f"kind={kind}  outfile={getattr(args, 'outfile', None) or '<auto>'}",
            file=sys.stderr,
            flush=True,
        )
    handler = capture_handshake if kind == "handshake" else capture_pmkid
    path = handler(
        cap, args.duration, getattr(args, "outfile", None), verbose=verbose,
        bssid=getattr(args, "bssid", None),
        client=getattr(args, "client", None),
    )
    summary = summarize_capture(path)
    print(path)
    if not summary.has_eapol:
        print(
            f"note: no EAPOL frames captured on {cap.iface} "
            "(client association may be required)",
            file=sys.stderr,
        )
        return 1
    if getattr(args, "hashcat", False):
        hc = summary.hashcat_22000()
        if hc:
            print(hc)
        elif summary.pmkid:
            print(
                "note: PMKID detected but no ESSID in the capture for a hashcat line",
                file=sys.stderr,
            )
    return _describe(summary, kind)


def handshake(args: argparse.Namespace) -> int:
    return _capture(args, "handshake")


def pmkid(args: argparse.Namespace) -> int:
    return _capture(args, "pmkid")


def verify(args: argparse.Namespace) -> int:
    path = Path(args.file).expanduser()
    if not path.is_file():
        print(f"error: no such capture file: {path}", file=sys.stderr)
        return 2
    if not verify_capture(path):
        print("invalid")
        return 1
    print("valid")
    if not pcap_has_eapol(path):
        print("note: no EAPOL frames in this capture", file=sys.stderr)
    if getattr(args, "detail", False):
        summary = summarize_capture(path)
        print(
            f"  frames={summary.frames}  eapol_key={summary.eapol_key_frames}  "
            f"messages={','.join(summary.messages) or 'none'}  "
            f"pmkid={'yes' if summary.pmkid else 'no'}"
        )
        print(
            f"  bssids={','.join(sorted(summary.bssids)) or 'none'}  "
            f"essid={summary.essid or 'none'}  "
            f"handshake={'complete' if summary.handshake_complete else 'incomplete'}"
        )
        pairs = ",".join(summary.message_pairs) or "none"
        print(
            f"  crackable={'yes' if summary.handshake_crackable or summary.pmkid else 'no'}"
            f"  message-pairs={pairs}"
            f"  pmkid={'yes' if summary.pmkid else 'no'}"
        )
        if summary.krack_suspicious:
            print(
                f"  KRACK pre-condition: handshake-message retransmission "
                f"(M3x{summary.retransmitted_m3}, M1x{summary.retransmitted_m1}) "
                "— key-reinstallation precondition, NOT proof of an attack"
            )
        if getattr(args, "hashcat", False):
            hc = summary.hashcat_22000()
            if hc:
                print(f"  hashcat-22000: {hc}")
            elif summary.pmkid:
                print(
                    "  note: PMKID detected but no ESSID in the capture for a hashcat line",
                    file=sys.stderr,
                )
    return 0
