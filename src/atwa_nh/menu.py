from __future__ import annotations

import sys
from typing import Callable, TextIO

from . import cli
from .radio import detect_iface
from .theme import color_enabled, style

OPTIONS = [
    ("1", "scan", "Scan access points"),
    ("2", "wps-recon", "WPS reconnaissance"),
    ("3", "handshake", "Capture a 4-way handshake"),
    ("4", "pmkid", "Capture PMKIDs"),
    ("5", "eapol-hunt", "Hunt EAPOL frames"),
    ("6", "deauth", "Deauthenticate a station"),
    ("7", "verify-capture", "Verify a capture file"),
]


def _default_iface() -> str:
    try:
        return detect_iface(None).iface
    except Exception:
        return "wlan1"


def _render(stream: TextIO, color: bool) -> None:
    print(style("ATWA-NH  wireless test menu", "accent", enabled=color), file=stream)
    print(style("-" * 28, "border_dim", enabled=color), file=stream)
    for key, _, label in OPTIONS:
        print(f" {style(key + ')', 'fg', enabled=color)} {label}", file=stream)
    print(f" {style('0)', 'muted', enabled=color)} Exit", file=stream)
    print(file=stream)


def _ask(input_fn: Callable[[str], str], prompt: str) -> str:
    return input_fn(prompt).strip()


def _collect(
    name: str,
    input_fn: Callable[[str], str],
    stream: TextIO,
    color: bool,
    iface: str,
) -> list[str] | None:
    selected = _ask(input_fn, f"iface [{iface}]: ") or iface
    argv = [name, "--iface", selected]

    if name == "verify-capture":
        path = _ask(input_fn, "capture file: ")
        if not path:
            print(style("a capture file is required", "warn", enabled=color), file=stream)
            return None
        argv += ["--file", path]
    elif name == "deauth":
        bssid = _ask(input_fn, "BSSID: ")
        client = _ask(input_fn, "client MAC: ")
        if not bssid or not client:
            print(style("BSSID and client are required", "warn", enabled=color), file=stream)
            return None
        count = _ask(input_fn, "frames [1]: ") or "1"
        argv += ["--bssid", bssid, "--client", client, "--count", count]
    else:
        duration = _ask(input_fn, "duration (s) [10]: ") or "10.0"
        argv += ["--duration", duration]
        if name in ("scan", "wps-recon"):
            if _ask(input_fn, "managed scan? [y/N]: ").lower() in ("y", "yes"):
                argv += ["--managed"]

    return argv


def run_menu(
    input_fn: Callable[[str], str] | None = None,
    output: TextIO | None = None,
    color: bool | None = None,
) -> int:
    stream = sys.stdout if output is None else output
    use_color = color_enabled(stream) if color is None else color
    ask = input_fn or (lambda prompt: input(prompt))
    iface = _default_iface()

    while True:
        _render(stream, use_color)
        try:
            choice = _ask(ask, "select> ")
            if choice == "0":
                return 0
            entry = next((item for item in OPTIONS if item[0] == choice), None)
            if entry is None:
                print(style("Invalid selection.", "error", enabled=use_color), file=stream)
                continue
            argv = _collect(entry[1], ask, stream, use_color, iface)
            if argv is None:
                continue
            try:
                cli.main(argv)
            except SystemExit:
                pass
            except Exception as exc:
                print(style(f"error: {exc}", "error", enabled=use_color), file=stream)
            ask("press Enter to continue... ")
            print(file=stream)
        except (EOFError, KeyboardInterrupt):
            print(file=stream)
            return 0
