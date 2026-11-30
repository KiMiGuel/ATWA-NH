from __future__ import annotations

import argparse
import sys

from ..capture import capture_handshake, capture_pmkid, verify_capture
from ._common import resolve_capability


def handshake(args: argparse.Namespace) -> int:
    path = capture_handshake(
        resolve_capability(args),
        args.duration,
        args.bssid,
        args.client,
    )
    print(path if path is not None else "no EAPOL frames captured - nothing saved")
    return 0


def pmkid(args: argparse.Namespace) -> int:
    path = capture_pmkid(
        resolve_capability(args),
        args.duration,
        args.bssid,
        args.client,
    )
    print(path if path is not None else "no EAPOL frames captured - nothing saved")
    return 0


def verify(args: argparse.Namespace) -> int:
    try:
        valid = verify_capture(args.file)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        print(f"cannot read capture file {args.file}: {reason}", file=sys.stderr)
        return 2
    print("valid" if valid else "invalid")
    return 0
