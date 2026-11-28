from __future__ import annotations

import argparse

from ..capture import deauth
from ._common import resolve_capability


def deauth(args: argparse.Namespace) -> int:
    deauth_fn = deauth
    deauth_fn(resolve_capability(args), args.bssid, args.client, args.count)
    return 0
