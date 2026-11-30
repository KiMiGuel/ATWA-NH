from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import sys

from .radio import UnsupportedInterfaceError
from .rawsock import CaptureSocketError

COMMANDS: dict[str, tuple[str, str]] = {
    "scan": ("atwa_nh.commands.scan:main", "Scan access points"),
    "wps-recon": ("atwa_nh.commands.recon:wps_recon", "WPS reconnaissance"),
    "eapol-hunt": ("atwa_nh.commands.recon:eapol_hunt", "Hunt EAPOL frames"),
    "handshake": ("atwa_nh.commands.capture:handshake", "Capture a 4-way handshake"),
    "pmkid": ("atwa_nh.commands.capture:pmkid", "Capture PMKIDs"),
    "deauth": ("atwa_nh.commands.active:deauth", "Deauthenticate a station"),
    "verify-capture": ("atwa_nh.commands.capture:verify", "Verify a capture file"),
}


def _version() -> str:
    try:
        return importlib.metadata.version("atwa-nh")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _common_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "-i",
        "--iface",
        default=None,
        help="monitor-capable interface (auto-detected when omitted)",
    )
    parser.add_argument(
        "--allow-sta",
        action="store_true",
        help="include protected Android STA (wlan0); only if it supports monitor mode",
    )
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atwa-nh",
        description="Lightweight CLI-only WiFi test suite for Kali NetHunter.",
    )
    parser.add_argument(
        "--version", action="version", version=f"atwa-nh {_version()}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    common = _common_parser()
    for name, (_, help_text) in COMMANDS.items():
        parents = [] if name == "verify-capture" else [common]
        sub = subparsers.add_parser(name, help=help_text, parents=parents)
        if name in ("handshake", "pmkid"):
            sub.add_argument(
                "--duration",
                type=float,
                default=5.0,
                metavar="SECONDS",
                help="scan/listen time in seconds (default: 5.0)",
            )
            sub.add_argument(
                "--bssid",
                help="target AP to deauthenticate to force a re-association",
            )
            sub.add_argument(
                "--client",
                help="station MAC to target (default: broadcast to all stations)",
            )
        elif name == "deauth":
            sub.add_argument("--bssid", required=True, help="target access point BSSID")
            sub.add_argument("--client", required=True, help="target station MAC address")
            sub.add_argument(
                "--count",
                type=int,
                default=1,
                metavar="N",
                help="number of frames to send (default: 1)",
            )
        elif name == "verify-capture":
            sub.add_argument("--file", required=True, help="capture file to inspect")
        else:
            sub.add_argument(
                "--duration",
                type=float,
                default=5.0,
                metavar="SECONDS",
                help="scan/listen time in seconds (default: 5.0)",
            )
            if name in ("scan", "wps-recon"):
                sub.add_argument(
                    "--managed",
                    action="store_true",
                    help=(
                        "use managed-mode iw scan (auto-selected when the "
                        "interface is not in monitor mode)"
                    ),
                )
    return parser


def _dispatch(args: argparse.Namespace) -> int:
    target = COMMANDS[args.command][0]
    module_name, attribute = target.split(":")
    handler = getattr(importlib.import_module(module_name), attribute)
    return int(handler(args))


CAPTURE_SOCKET_HINT = (
    "Run with sudo (CAP_NET_RAW is required for capture/injection) or grant the "
    "interface capability to the user."
)


def _report_error(message: str, hint: str = "") -> None:
    print(f"error: {message}" + (f". {hint}" if hint else ""), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    requested = list(sys.argv[1:] if argv is None else argv)
    if not requested:
        if sys.stdin.isatty():
            from .menu import run_menu

            return run_menu()
        build_parser().print_help()
        return 0
    args = build_parser().parse_args(requested)
    try:
        return _dispatch(args)
    except CaptureSocketError as exc:
        _report_error(str(exc), CAPTURE_SOCKET_HINT)
        return 2
    except Exception as exc:
        _report_error(str(exc))
        return 2
