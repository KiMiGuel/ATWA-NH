"""Command-line entry point for ATWA-NH.

The command surface is declared once in ``COMMANDS`` and the handler modules
are imported lazily by ``_dispatch`` — importing ``atwa-nh --help`` must not
pull in dpkt/pyroute2 or any command engine. Help *presentation* is adapted
from ATWA-NG's stdlib-only formatter: nothing here needs click, rich or any
other third-party library.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import os
import re
import shutil
import sys
import textwrap

from .radio import UnsupportedInterfaceError as UnsupportedInterfaceError
from .rawsock import CaptureSocketError

COMMANDS: dict[str, tuple[str, str]] = {
    "scan": ("atwa_nh.commands.scan:main", "Scan access points"),
    "injection-test": ("atwa_nh.commands.active:injection_test", "Check whether the adapter can really inject"),
    "wps-recon": ("atwa_nh.commands.recon:wps_recon", "WPS reconnaissance"),
    "wps-attack": ("atwa_nh.commands.wps_attack:main", "WPS PIN brute-force attack"),
    "eapol-hunt": ("atwa_nh.commands.recon:eapol_hunt", "Hunt EAPOL frames"),
    "handshake": ("atwa_nh.commands.capture:handshake", "Capture a 4-way handshake"),
    "pmkid": ("atwa_nh.commands.capture:pmkid", "Capture PMKIDs"),
    "deauth": ("atwa_nh.commands.active:deauth", "Deauthenticate a station"),
    "verify-capture": ("atwa_nh.commands.capture:verify", "Verify a capture file"),
    "ng": ("atwa_nh.commands.ng:main", "ATWA-NG engine: active PMKID, deauth/beacon/auth floods, WEP, WPS-pixie, omni, rogue-AP"),
}

# name -> (one-line help, longer description shown by `<command> --help`)
_DESCRIPTIONS: dict[str, str] = {
    "scan": "Passive monitor-mode scan with channel hopping. Auto-enables monitor mode on a capable adapter; use --managed to force a managed 'iw dev scan'.",
    "injection-test": "Send probe requests on the selected adapter and count replies. Delivery is reported honestly: syscall acceptance is not proof of over-the-air transmission.",
    "wps-recon": "List access points that advertise WPS. Uses the same scan paths as 'scan'.",
    "wps-attack": "Brute-force WPS PIN against a target AP. The supplicant engine temporarily "
                  "switches the adapter to managed mode and restores it on exit; killing "
                  "conflicting processes is opt-in with --free-interface.",
    "eapol-hunt": "Passively sniff for EAPOL frames on the selected adapter for a bounded time.",
    "handshake": "Capture EAPOL frames to a pcap under the resolved output directory. Use --outfile to choose an exact destination.",
    "pmkid": "Capture EAPOL frames to a pcap under the resolved output directory. Use --outfile to choose an exact destination.",
    "deauth": "Send 802.11 disassociation frames to one client. Delivery is never claimed as verified without ACK/TX-status evidence.",
    "verify-capture": "Check that a pcap is well formed and contains EAPOL traffic. --detail also reports handshake message classes and PMKIDs.",
    "ng": "Run a command from the vendored ATWA-NG scapy engine, e.g. 'atwa-nh ng pmkid <iface> <bssid> <client> --essid NAME', 'atwa-nh ng deauth ...', 'atwa-nh ng omni ...'. Run 'atwa-nh ng --help' for the full list. Needs the 'active' extra (scapy, cryptography, pycryptodome).",
}

_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")


def _mac(value: str) -> str:
    if not _MAC_RE.fullmatch(value or ""):
        raise argparse.ArgumentTypeError(
            f"invalid MAC address {value!r} (expected aa:bb:cc:dd:ee:ff)"
        )
    return value.lower()


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError("duration must be greater than zero")
    return parsed


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from None
    if parsed <= 0:
        raise argparse.ArgumentTypeError("count must be greater than zero")
    return parsed


def _band(value: str) -> str:
    if value not in ("2.4GHz", "5GHz", "Both"):
        raise argparse.ArgumentTypeError(
            f"invalid band {value!r} (expected 2.4GHz, 5GHz, or Both)"
        )
    return value


# --- help presentation -------------------------------------------------
# Chased from ATWA-NG: argparse's stock help crams every subcommand into one
# metavar and buries the command list below the option rows. This formatter
# fixes layout only; colour is left to argparse's own TTY-aware handling.
# Python 3.14 applies colour via formatter._set_color(), which does not exist
# on 3.10 -- use getattr so both are supported.


def _term_width() -> int:
    try:
        cols = shutil.get_terminal_size().columns
    except OSError:
        cols = 80
    return max(60, min(cols, 100))


class _NhHelpFormatter(argparse.HelpFormatter):
    """Two-column help layout with a column sized to the widest entry."""

    def __init__(self, prog: str, width: int | None = None) -> None:
        super().__init__(prog, width=_term_width() if width is None else width)
        self._desc_col = 22

    def set_desc_col(self, column: int) -> None:
        self._desc_col = max(12, min(column, 28))

    def _row(self, inv: str, help_text: str | None) -> str:
        if not help_text or not help_text.strip():
            return f"  {inv}\n"
        pad = " " * max(self._desc_col - 2 - len(inv), 2)
        help_width = max(self._width - self._desc_col, 24)
        lines = textwrap.wrap(" ".join(help_text.split()), help_width) or [""]
        head = f"  {inv}{pad}{lines[0]}\n"
        tail = "".join(f"{' ' * self._desc_col}{line}\n" for line in lines[1:])
        return head + tail

    def _format_action(self, action: argparse.Action) -> str:
        subactions = list(self._iter_indented_subactions(action))
        if isinstance(action, argparse._SubParsersAction):
            # The bare COMMAND metavar is a placeholder, not real content.
            out = self._row("COMMAND", action.help) if action.help else ""
            return out + "".join(self._format_action(s) for s in subactions)
        help_text = action.help and self._expand_help(action)
        return self._row(self._format_action_invocation(action), help_text)


class _NhParser(argparse.ArgumentParser):
    """Parser that routes both top-level and per-command help through the formatter."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs.setdefault("formatter_class", _NhHelpFormatter)
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]

    def format_help(self) -> str:
        for group in self._action_groups:
            if group.title == "positional arguments":
                group.title = "ARGUMENTS"
            elif group.title == "options":
                group.title = "OPTIONS"
        return super().format_help()

    def _get_formatter(self) -> _NhHelpFormatter:
        formatter = _NhHelpFormatter(prog=self.prog)
        set_color = getattr(formatter, "_set_color", None)
        if set_color is not None:
            set_color(getattr(self, "color", None))
        widest = 0
        for action in self._actions:
            if action.help is argparse.SUPPRESS:
                continue
            get_subactions = getattr(action, "_get_subactions", None)
            if get_subactions is not None:
                for sub in get_subactions():
                    widest = max(widest, len(formatter._format_action_invocation(sub)))
            else:
                widest = max(widest, len(formatter._format_action_invocation(action)))
        formatter.set_desc_col(widest + 4)
        return formatter


def _add_common(p: argparse.ArgumentParser, *, hidden: bool = False) -> None:
    help_mode = argparse.SUPPRESS if hidden else "monitor-capable interface (auto-detected if omitted)"
    p.add_argument("--iface", default=None, help=help_mode)
    p.add_argument(
        "--allow-sta",
        action="store_true",
        help=(
            argparse.SUPPRESS
            if hidden
            else "allow the protected Android STA interface (wlan0); only if it supports monitor mode"
        ),
    )
    p.add_argument(
        "-v", "--verbose",
        action="count", default=0,
        help="verbose logging (-v basic, -vv per-frame, -vvv raw hex dumps)",
    )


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
    from . import __version__

    parser = _NhParser(
        prog="atwa-nh",
        description="ATWA-NH — CLI-only WiFi test suite for Kali NetHunter",
        epilog="Run 'atwa-nh <command> --help' for the options of one command.",
    )
    parser._optionals.title = "OPTIONS"
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(
        dest="command", required=True, metavar="COMMAND", title="COMMANDS"
    )

    def command(name: str, **kwargs: object) -> argparse.ArgumentParser:
        return sub.add_parser(
            name,
            help=COMMANDS[name][1],
            description=_DESCRIPTIONS.get(name),
            **kwargs,  # type: ignore[arg-type]
        )

    p = command("scan")
    _add_common(p)
    p.add_argument(
        "--duration", type=_positive_float, default=10.0, metavar="SECONDS",
        help="sniffing time per monitor-mode scan (default: 10)",
    )
    p.add_argument(
        "--managed", action="store_true",
        help="force a managed-mode 'iw dev scan' even if the adapter is in monitor mode",
    )
    p.add_argument(
        "--band", type=_band, default="Both", metavar="BAND",
        help="band to scan: 2.4GHz, 5GHz, or Both (default: Both)",
    )
    p.add_argument(
        "--channels", type=str, metavar="SPEC",
        help="exact channel spec, e.g. '1,6,11' or '1-7,11' -- overrides --band",
    )
    p.add_argument(
        "--clients", action="store_true",
        help="show associated clients (*mac) detected from data frames",
    )

    p = command("injection-test")
    _add_common(p)
    p.add_argument("--bssid", type=_mac, help="probe a specific AP instead of any AP in range")
    p.add_argument(
        "--count", type=_positive_int, default=30, metavar="N",
        help="probe requests to send (default: 30)",
    )

    p = command("wps-recon")
    _add_common(p)
    p.add_argument("--duration", type=_positive_float, default=15.0, metavar="SECONDS",
                   help="sniffing time (default: 15)")
    p.add_argument("--managed", action="store_true", help="force a managed-mode scan")

    p = command("wps-attack")
    _add_common(p)
    p.add_argument("--bssid", type=_mac, required=True, help="target AP MAC address")
    p.add_argument(
        "--duration", type=_positive_float, default=60.0, metavar="SECONDS",
        help="attack duration in seconds (default: 60)",
    )
    p.add_argument(
        "--pins", type=str, metavar="FILE",
        help="file with one PIN per line (default: BSSID-derived candidates)",
    )
    p.add_argument(
        "--delay", type=_positive_float, default=0.5, metavar="SECONDS",
        help="delay between PIN attempts (default: 0.5)",
    )
    p.add_argument(
        "--engine", choices=("supplicant", "inhouse"), default="supplicant",
        help="supplicant: drive wpa_supplicant WPS_REG (default, verified); "
             "inhouse: pure-Python monitor-mode transport (experimental)",
    )
    p.add_argument(
        "--channel", type=_positive_int, metavar="N",
        help="target channel; retunes the adapter for the in-house engine, "
             "which does not tune itself",
    )
    p.add_argument(
        "--free-interface", action="store_true",
        help="opt in to airmon-ng check kill before WPS; WARNING: this may stop "
             "Android's own wpa_supplicant and drop the phone's Wi-Fi",
    )

    p = command("eapol-hunt")
    _add_common(p)
    p.add_argument("--duration", type=_positive_float, default=300.0, metavar="SECONDS",
                   help="sniffing time (default: 300)")

    for name in ("handshake", "pmkid"):
        p = command(name)
        _add_common(p)
        p.add_argument("--duration", type=_positive_float, default=60.0, metavar="SECONDS",
                       help="sniffing time (default: 60)")
        p.add_argument("--outfile", help="exact output path (default: generated under the output directory)")
        p.add_argument(
            "--hashcat", action="store_true",
            help="also print the capture as a hashcat mode 16800 (PMKID) line when a PMKID is found",
        )
        p.add_argument(
            "--bssid", type=_mac,
            help="target AP: send periodic deauth during capture to force re-association",
        )
        p.add_argument(
            "--client", type=_mac,
            help="client to deauth (default: broadcast)",
        )

    p = command("deauth")
    _add_common(p)
    p.add_argument("--bssid", type=_mac, required=True, help="target AP MAC address")
    p.add_argument("--client", type=_mac, required=True, help="target client MAC address")
    p.add_argument("--count", type=_positive_int, default=64, metavar="N",
                   help="frames to send (default: 64)")

    p = command("verify-capture")
    p.add_argument("--file", required=True, help="pcap file to check")
    p.add_argument("--detail", action="store_true", help="report handshake classes and PMKIDs found")
    p.add_argument(
        "--hashcat", action="store_true",
        help="with --detail, also print the capture as a hashcat mode 16800 (PMKID) line",
    )
    # Kept for backwards compatibility with the NetHunter Custom Commands and
    # the menu, which pass --iface/--allow-sta to every subcommand.
    _add_common(p, hidden=True)

    # `ng` is a raw passthrough to the vendored ATWA-NG CLI; main() intercepts it
    # before argparse runs (see there). This registration only lists it in
    # `atwa-nh --help`; the REMAINDER captures the forwarded argv if ever reached.
    p = command("ng", add_help=False)
    p.add_argument(
        "args", nargs=argparse.REMAINDER,
        help="ATWA-NG subcommand and its arguments (run 'atwa-nh ng --help')",
    )

    # argparse prints OPTIONS before COMMANDS, which buries the list users came
    # for. Parsing reads _actions, so reordering the help groups is harmless.
    if parser._action_groups and parser._action_groups[-1] is not parser._optionals:
        parser._action_groups.remove(parser._optionals)
        parser._action_groups.append(parser._optionals)

    return parser


def _dispatch(args: argparse.Namespace) -> int:
    target = COMMANDS[args.command][0]
    module_name, _, attribute = target.partition(":")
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
        print(
            "error: no command given (use a TTY for the menu, or 'atwa-nh --help')",
            file=sys.stderr,
        )
        return 2
    # `ng` is a raw passthrough to the vendored ATWA-NG CLI. Intercept it before
    # NH's argparse so flags like `--help` reach NG intact (argparse.REMAINDER
    # drops a leading '-' token: bugs.python.org/issue17050). NG owns its own
    # parsing, help, and error handling.
    if requested[0] == "ng":
        from .commands.ng import main as ng_main

        return ng_main(argparse.Namespace(args=requested[1:]))
    args = build_parser().parse_args(requested)
    try:
        return _dispatch(args)
    except KeyboardInterrupt:
        if os.environ.get("ATWA_NH_DEBUG"):
            raise
        print("interrupted", file=sys.stderr, flush=True)
        return 130
    except CaptureSocketError as exc:
        _report_error(str(exc), CAPTURE_SOCKET_HINT)
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        # Set ATWA_NH_DEBUG=1 to see the traceback instead of a one-liner.
        if os.environ.get("ATWA_NH_DEBUG"):
            raise
        _report_error(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
