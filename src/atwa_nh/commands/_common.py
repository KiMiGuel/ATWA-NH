from __future__ import annotations

import argparse

from ..radio import Capability


def resolve_capability(args: argparse.Namespace) -> Capability:
    from ..radio import detect_iface

    return detect_iface(
        getattr(args, "iface", None), getattr(args, "allow_sta", False)
    )
