from __future__ import annotations

import argparse
import importlib
import sys

from .radio import UnsupportedInterfaceError

COMMANDS: dict[str, tuple[str, str]] = {
    "scan": ("atwa_nh.commands.scan:main", "Scan access points"),
    "wps-recon": ("atwa_nh.commands.recon:wps_recon", "WPS reconnaissance"),
    "eapol-hunt": ("atwa_nh.commands.recon:eapol_hunt", "Hunt EAPOL frames"),
    "handshake": ("atwa_nh.commands.capture:handshake", "Capture a 4-way handshake"),
    "pmkid": ("atwa_nh.commands.capture:pmkid", "Capture PMKIDs"),
    "deauth": ("atwa_nh.commands.active:deauth", "Deauthenticate a station"),
    "verify-capture": ("atwa_nh.commands.capture:verify", "Verify a capture file"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="atwa-nh")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, (_, help_text) in COMMANDS.items():
        sub = subparsers.add_parser(name, help=help_text)
        sub.add_argument("--iface", default=None, help="monitor-capable interface")
        sub.add_argument(
            "--allow-sta",
            action="store_true",
            help="allow the protected STA interface (use only if it supports monitor mode)",
        )
        if name == "deauth":
            sub.add_argument("--bssid", required=True)
            sub.add_argument("--client", required=True)
            sub.add_argument("--count", type=int, default=1)
        elif name == "verify-capture":
            sub.add_argument("--file", required=True)
        else:
            sub.add_argument("--duration", type=float, default=10.0)
            if name in ("scan", "wps-recon"):
                sub.add_argument("--managed", action="store_true")
    return parser


def _dispatch(args: argparse.Namespace) -> int:
    target = COMMANDS[args.command][0]
    module_name, attribute = target.split(":")
    handler = getattr(importlib.import_module(module_name), attribute)
    return int(handler(args))


def main(argv: list[str] | None = None) -> int:
    requested = list(sys.argv[1:] if argv is None else argv)
    if not requested and sys.stdin.isatty():
        from .menu import run_menu

        return run_menu()
    args = build_parser().parse_args(requested)
    try:
        return _dispatch(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
