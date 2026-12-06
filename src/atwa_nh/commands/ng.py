"""Bridge to the vendored ATWA-NG engine.

``atwa-nh ng <ng-subcommand> ...`` hands the remaining argv straight to the
vendored ATWA-NG CLI (``atwa_nh.ng.cli:main``), which has its own argparse,
help, and error handling. This exposes NG's full scapy attack suite (active
PMKID, deauth/beacon/auth/eapol floods, WEP, WPS-pixie, omni, rogue-AP, …)
without reimplementing any of it in NH's stdlib core.
"""

from __future__ import annotations

import argparse


def main(args: argparse.Namespace) -> int:
    from ..ng.cli import main as ng_main

    argv = list(getattr(args, "args", None) or [])
    return int(ng_main(argv))
