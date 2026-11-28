from __future__ import annotations

import argparse

from ..capture import deauth as send_deauth
from ._common import resolve_capability


def deauth(args: argparse.Namespace) -> int:
    send_deauth(resolve_capability(args), args.bssid, args.client, args.count)
    return 0
