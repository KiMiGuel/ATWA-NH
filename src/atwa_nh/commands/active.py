from __future__ import annotations

import argparse
import sys

from ..capture import deauth as send_deauth
from ..capture import injection_test as run_injection_test
from ._common import resolve_capability


def deauth(args: argparse.Namespace) -> int:
    if args.count <= 0:
        print("error: --count must be greater than zero", file=sys.stderr)
        return 2
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    if verbose >= 1:
        print(
            f"[verbose] deauthenticating {args.bssid} -> {args.client} "
            f"on {cap.iface} ({args.count} frame(s))",
            file=sys.stderr,
            flush=True,
        )
    result = send_deauth(cap, args.bssid, args.client, args.count)
    print(f"sent {result.sent} frame(s)")
    print(f"WARNING: delivery UNVERIFIED - {result.evidence}")
    if verbose >= 2:
        print(
            f"[verbose] frames accepted by kernel: {result.sent}/{args.count}; "
            f"evidence: {result.evidence}",
            file=sys.stderr,
            flush=True,
        )
    return 0 if result.sent else 1


def injection_test(args: argparse.Namespace) -> int:
    cap = resolve_capability(args)
    verbose = getattr(args, "verbose", 0)
    if verbose >= 1:
        print(
            f"[verbose] probing on {cap.iface} "
            f"({args.count} probe request(s)"
            + (f", bssid={args.bssid}" if args.bssid else "")
            + ")",
            file=sys.stderr,
            flush=True,
        )
    result = run_injection_test(
        cap,
        count=args.count,
        bssid=args.bssid,
        progress_fn=lambda message: print(message, file=sys.stderr, flush=True),
    )
    print(f"{result.replies}/{result.sent} probe(s) answered")
    stream = sys.stdout if result.verified else sys.stderr
    print(result.evidence, file=stream)
    if verbose >= 2:
        print(
            f"[verbose] probes sent: {result.sent}; replies: {result.replies}; "
            f"verified: {result.verified}",
            file=sys.stderr,
            flush=True,
        )
    return 0 if result.verified else 1
