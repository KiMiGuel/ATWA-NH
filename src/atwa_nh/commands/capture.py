from __future__ import annotations

import argparse

from ..capture import capture_handshake, capture_pmkid, verify_capture
from ._common import resolve_capability


def handshake(args: argparse.Namespace) -> int:
    path = capture_handshake(resolve_capability(args), args.duration)
    print(path if path is not None else "no EAPOL frames captured - nothing saved")
    return 0


def pmkid(args: argparse.Namespace) -> int:
    path = capture_pmkid(resolve_capability(args), args.duration)
    print(path if path is not None else "no EAPOL frames captured - nothing saved")
    return 0


def verify(args: argparse.Namespace) -> int:
    print("valid" if verify_capture(args.file) else "invalid")
    return 0
