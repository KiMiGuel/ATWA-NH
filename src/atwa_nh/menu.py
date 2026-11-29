from __future__ import annotations

import subprocess
import sys
import threading
from dataclasses import replace
from typing import Callable, TextIO

from . import cli
from .models import AccessPoint
from .radio import (
    Capability,
    MissingDependenciesError,
    list_interfaces,
    set_channel,
    set_monitor,
)
from .scan import scan_managed, scan_monitor, sort_by_signal
from .theme import color_enabled, style

SCAN_DURATION = 60.0

OPTIONS = [
    ("1", "scan", "Scan access points"),
    ("2", "wps-recon", "WPS reconnaissance"),
    ("3", "handshake", "Capture a 4-way handshake"),
    ("4", "pmkid", "Capture PMKIDs"),
    ("5", "eapol-hunt", "Hunt EAPOL frames"),
    ("6", "deauth", "Deauthenticate a station"),
    ("7", "verify-capture", "Verify a capture file"),
]


def _ask(input_fn: Callable[[str], str], prompt: str) -> str:
    return input_fn(prompt).strip()


def _capabilities_label(cap: Capability) -> str:
    parts = ["monitor" if "monitor" in cap.modes else "no-monitor"]
    parts.append("inject" if cap.can_inject else "no-inject")
    band_names = {2: "2.4GHz", 5: "5GHz", 6: "6GHz"}
    bands = "/".join(band_names.get(band, f"{band}GHz") for band in sorted(cap.bands))
    parts.append(bands or "no-bands")
    return ", ".join(parts)


def _render_interfaces(
    stream: TextIO, caps: list[Capability], color: bool, allow_sta: bool
) -> None:
    print(style("ATWA-NH  interface selection", "accent", enabled=color), file=stream)
    print(style("-" * 28, "border_dim", enabled=color), file=stream)
    print("Detected wireless interfaces:", file=stream)
    if caps:
        header = f" {'#':<3}{'IFACE':<10}{'PHY':<8}{'MODE':<10}CAPABILITIES"
        print(style(header, "muted", enabled=color), file=stream)
        for index, cap in enumerate(caps, 1):
            row = (
                f" {index:<3}{cap.iface:<10}{cap.phy:<8}"
                f"{cap.current_mode:<10}{_capabilities_label(cap)}"
            )
            print(style(row, "fg", enabled=color), file=stream)
    else:
        print(style("  (none found)", "warn", enabled=color), file=stream)
    if not allow_sta:
        print(
            style("  protected Android STA (wlan0) hidden", "muted", enabled=color),
            file=stream,
        )
    hints = ["r) rescan", "q) quit"]
    hints.insert(0, "a) include protected STA" if not allow_sta else "a) hide protected STA")
    print("  " + "   ".join(hints), file=stream)
    print(file=stream)


def select_interface(
    ask: Callable[[str], str], stream: TextIO, color: bool
) -> Capability | None:
    """Show the interface chooser and switch the picked adapter to monitor mode.

    Returns the selected capability (with its mode updated) or ``None`` when
    the user quits or the interfaces cannot be enumerated.
    """
    allow_sta = False
    while True:
        try:
            caps = list_interfaces(allow_sta=allow_sta)
        except (MissingDependenciesError, OSError, subprocess.SubprocessError) as exc:
            print(style(f"cannot enumerate interfaces: {exc}", "error", enabled=color), file=stream)
            return None

        _render_interfaces(stream, caps, color, allow_sta)
        choice = _ask(ask, "iface> ").lower()
        if not choice:
            continue
        if choice in ("q", "quit", "exit", "0"):
            return None
        if choice == "a":
            allow_sta = not allow_sta
            continue
        if choice == "r":
            continue
        if not choice.isdigit():
            print(style("Invalid selection.", "error", enabled=color), file=stream)
            continue
        index = int(choice) - 1
        if index < 0 or index >= len(caps):
            print(style("Invalid selection.", "error", enabled=color), file=stream)
            continue

        cap = caps[index]
        if "monitor" not in cap.modes:
            print(
                style(f"{cap.iface} does not support monitor mode", "warn", enabled=color),
                file=stream,
            )
            continue
        try:
            set_monitor(cap)
        except (OSError, subprocess.SubprocessError) as exc:
            print(style(f"failed to set monitor mode: {exc}", "error", enabled=color), file=stream)
            continue
        print(style(f"{cap.iface} is now in monitor mode", "go", enabled=color), file=stream)
        print(file=stream)
        return replace(cap, current_mode="monitor")


def _render(
    stream: TextIO, color: bool, target: AccessPoint | None = None
) -> None:
    print(style("ATWA-NH  wireless test menu", "accent", enabled=color), file=stream)
    print(style("-" * 28, "border_dim", enabled=color), file=stream)
    if target is None:
        target_line = "Target: none (scan to pick one)"
    else:
        channel = f" ch={target.channel}" if target.channel is not None else ""
        signal = f" {target.signal} dBm" if target.signal is not None else ""
        ssid = target.ssid or "<hidden>"
        target_line = f"Target: {ssid} [{target.bssid}]{channel}{signal}"
    print(style(target_line, "info" if target else "muted", enabled=color), file=stream)
    print(file=stream)
    for key, _, label in OPTIONS:
        print(f" {style(key + ')', 'fg', enabled=color)} {label}", file=stream)
    print(f" {style('i)', 'muted', enabled=color)} Change interface", file=stream)
    print(f" {style('0)', 'muted', enabled=color)} Exit", file=stream)
    print(file=stream)


def _format_ap(ap: AccessPoint) -> str:
    return (
        f"{ap.bssid}\t{ap.ssid or '<hidden>'}\tch={ap.channel}"
        f"\t{ap.security}\t{ap.signal} dBm"
    )


def _interactive_scan(
    ask: Callable[[str], str],
    stream: TextIO,
    color: bool,
    cap: Capability,
    wps_only: bool = False,
) -> AccessPoint | None:
    """Scan until Enter or the timeout, then let the user pick a target AP."""
    found: dict[str, AccessPoint] = {}
    stop = threading.Event()
    printed = 0
    try:
        live = bool(stream.isatty())
    except (AttributeError, OSError):
        live = False

    def on_ap(ap: AccessPoint) -> None:
        nonlocal printed
        if wps_only and ap.wps != "enabled":
            return
        found[ap.bssid] = ap
        entries = sort_by_signal(found.values())
        if live:
            # Redraw the live view in signal order instead of arrival order.
            if printed:
                stream.write(f"\x1b[{printed}A")
            for entry in entries:
                stream.write("\x1b[2K" + _format_ap(entry) + "\n")
            stream.flush()
            printed = len(entries)
        else:
            print(_format_ap(ap), file=stream, flush=True)

    def worker() -> None:
        try:
            if cap.current_mode != "monitor":
                for ap in scan_managed(cap.iface):
                    on_ap(ap)
            else:
                scan_monitor(cap, SCAN_DURATION, on_ap=on_ap, stop=stop.is_set)
        except Exception as exc:
            print(style(f"scan error: {exc}", "error", enabled=color), file=stream)

    print(
        style(
            f"press Enter to stop and choose a target (auto-stop in {int(SCAN_DURATION)}s)",
            "muted",
            enabled=color,
        ),
        file=stream,
    )
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    ask("scanning... Enter to stop> ")
    stop.set()
    thread.join(timeout=2)

    if not found:
        print(style("no access points found", "warn", enabled=color), file=stream)
        return None
    print(file=stream)
    print(
        style("access points (strongest signal first)", "muted", enabled=color),
        file=stream,
    )
    entries = sort_by_signal(found.values())
    for index, ap in enumerate(entries, 1):
        print(f" {index}) {_format_ap(ap)}", file=stream)
    print(file=stream)

    choice = _ask(ask, "target AP [q to skip]: ").lower()
    if not choice.isdigit() or not 1 <= int(choice) <= len(entries):
        return None
    return entries[int(choice) - 1]


def _collect(
    name: str,
    input_fn: Callable[[str], str],
    stream: TextIO,
    color: bool,
    iface: str,
    target: AccessPoint | None = None,
) -> list[str] | None:
    argv = [name, "--iface", iface]

    if name == "verify-capture":
        path = _ask(input_fn, "capture file: ")
        if not path:
            print(style("a capture file is required", "warn", enabled=color), file=stream)
            return None
        argv += ["--file", path]
    elif name == "deauth":
        hint = target.bssid if target is not None else None
        prompt = f"BSSID [{hint}]: " if hint else "BSSID: "
        bssid = _ask(input_fn, prompt) or hint or ""
        client = _ask(input_fn, "client MAC: ")
        if not bssid or not client:
            print(style("BSSID and client are required", "warn", enabled=color), file=stream)
            return None
        count = _ask(input_fn, "frames [1]: ") or "1"
        argv += ["--bssid", bssid, "--client", client, "--count", count]
    else:
        duration = _ask(input_fn, "duration (s) [5]: ") or "5.0"
        argv += ["--duration", duration]

    return argv


def run_menu(
    input_fn: Callable[[str], str] | None = None,
    output: TextIO | None = None,
    color: bool | None = None,
) -> int:
    stream = sys.stdout if output is None else output
    use_color = color_enabled(stream) if color is None else color
    ask = input_fn or (lambda prompt: input(prompt))

    try:
        from .capture import prune_empty_captures

        prune_empty_captures()
    except Exception:
        pass

    try:
        selected = select_interface(ask, stream, use_color)
    except (EOFError, KeyboardInterrupt):
        print(file=stream)
        return 0
    if selected is None:
        return 0
    iface = selected.iface
    target: AccessPoint | None = None

    while True:
        _render(stream, use_color, target)
        try:
            choice = _ask(ask, "select> ").lower()
            if choice == "0":
                return 0
            if choice == "i":
                selected = select_interface(ask, stream, use_color)
                if selected is None:
                    return 0
                iface = selected.iface
                target = None
                continue
            if choice in ("1", "2"):
                target = _interactive_scan(
                    ask, stream, use_color, selected, wps_only=choice == "2"
                )
                if target is not None and target.channel is not None:
                    try:
                        set_channel(selected, target.channel)
                    except Exception as exc:
                        print(
                            style(f"could not set channel: {exc}", "warn", enabled=use_color),
                            file=stream,
                        )
                ask("press Enter to continue... ")
                print(file=stream)
                continue
            entry = next((item for item in OPTIONS if item[0] == choice), None)
            if entry is None:
                print(style("Invalid selection.", "error", enabled=use_color), file=stream)
                continue
            argv = _collect(entry[1], ask, stream, use_color, iface, target)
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
