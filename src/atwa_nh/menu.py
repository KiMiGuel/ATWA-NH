from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from dataclasses import replace
from typing import Callable, TextIO

from . import cli
from .display import ap_table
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
    ("1", "scan", "Scan and choose a target"),
    ("2", "wps-recon", "Find WPS networks (choose a target)"),
    ("3", "handshake", "Capture a 4-way handshake"),
    ("4", "pmkid", "Capture PMKIDs"),
    ("5", "eapol-hunt", "Hunt EAPOL frames"),
    ("6", "deauth", "Deauthenticate a station"),
    ("7", "verify-capture", "Verify a capture file"),
]


def _ask(input_fn: Callable[[str], str], prompt: str) -> str:
    return input_fn(prompt).strip()


def _terminal_width() -> int:
    try:
        return max(20, shutil.get_terminal_size().columns)
    except (AttributeError, OSError, ValueError):
        return 80


def _fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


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
    print(
        style("ATWA-NH  interface selection", "accent", enabled=color, bold=True),
        file=stream,
    )
    print(
        style("-" * min(28, _terminal_width()), "border_dim", enabled=color, dim=True),
        file=stream,
    )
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
    width = _terminal_width()
    print(
        style("ATWA-NH  wireless test menu", "accent", enabled=color, bold=True),
        file=stream,
    )
    print(
        style("-" * min(28, width), "border_dim", enabled=color, dim=True),
        file=stream,
    )
    if target is None:
        target_line = "Target: none (scan to pick one)"
    else:
        channel = f" ch={target.channel}" if target.channel is not None else ""
        signal = f" {target.signal} dBm" if target.signal is not None else ""
        ssid = target.ssid or "<hidden>"
        target_line = f"Target: {ssid} [{target.bssid}]{channel}{signal}"
    print(
        style(_fit(target_line, width), "info" if target else "muted", enabled=color),
        file=stream,
    )
    print(file=stream)
    for key, _, label in OPTIONS:
        print(f" {style(key + ')', 'fg', enabled=color)} {label}", file=stream)
    print(
        f" {style('t)', 'muted', enabled=color)} Choose target from last scan",
        file=stream,
    )
    print(f" {style('i)', 'muted', enabled=color)} Change interface", file=stream)
    print(f" {style('0)', 'muted', enabled=color)} Exit", file=stream)
    print(file=stream)


def _choose_target(
    ask: Callable[[str], str],
    stream: TextIO,
    color: bool,
    entries: list[AccessPoint],
) -> AccessPoint | None:
    while True:
        choice = _ask(ask, f"target AP [1-{len(entries)}, q to skip]: ").lower()
        if choice in ("q", "quit", "skip", ""):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(entries):
            return entries[int(choice) - 1]
        print(
            style(
                f"Invalid target. Choose 1-{len(entries)} or q to skip.",
                "error",
                enabled=color,
            ),
            file=stream,
        )


def _interactive_scan(
    ask: Callable[[str], str],
    stream: TextIO,
    color: bool,
    cap: Capability,
    wps_only: bool = False,
    results: list[AccessPoint] | None = None,
) -> AccessPoint | None:
    """Scan until Enter or the timeout, then let the user pick a target AP."""
    found: dict[str, AccessPoint] = {}
    stop = threading.Event()
    printed = 0
    width = _terminal_width()
    try:
        live = bool(stream.isatty())
    except (AttributeError, OSError):
        live = False

    def on_ap(ap: AccessPoint) -> None:
        nonlocal printed
        if wps_only and ap.wps != "enabled":
            return
        found[ap.bssid] = ap
        if not live:
            return
        # Redraw the whole table in signal order; every AP is one row.
        lines = ap_table(sort_by_signal(found.values()), width)
        if printed:
            stream.write(f"\x1b[{printed}A")
        for line in lines:
            stream.write("\x1b[2K" + line + "\n")
        stream.flush()
        printed = len(lines)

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
    if results is not None:
        results[:] = entries
    for line in ap_table(entries, width):
        print(line, file=stream)
    print(file=stream)

    return _choose_target(ask, stream, color, entries)


def _collect(
    name: str,
    input_fn: Callable[[str], str],
    stream: TextIO,
    color: bool,
    iface: str,
    target: AccessPoint | None = None,
) -> list[str] | None:
    argv = [name]
    if name != "verify-capture":
        argv += ["--iface", iface]

    if name == "verify-capture":
        path = _ask(input_fn, "capture file: ")
        if not path:
            print(style("a capture file is required", "warn", enabled=color), file=stream)
            return None
        argv += ["--file", path]
    elif name in ("handshake", "pmkid") and target is not None:
        answer = _ask(input_fn, "force re-association? [y/N]: ").lower()
        if answer in ("y", "yes"):
            client = _ask(input_fn, "client MAC [broadcast]: ") or "ff:ff:ff:ff:ff:ff"
            argv += ["--bssid", target.bssid, "--client", client]
        duration = _ask(input_fn, "duration (s) [5]: ") or "5.0"
        argv += ["--duration", duration]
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
    last_aps: list[AccessPoint] = []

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
                last_aps.clear()
                continue
            if choice in ("1", "2"):
                target = _interactive_scan(
                    ask,
                    stream,
                    use_color,
                    selected,
                    wps_only=choice == "2",
                    results=last_aps,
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
            if choice == "t":
                if not last_aps:
                    print(
                        style("scan first to build a target list", "warn", enabled=use_color),
                        file=stream,
                    )
                    ask("press Enter to continue... ")
                    print(file=stream)
                    continue
                target = _choose_target(ask, stream, use_color, last_aps)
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
                print(
                    style(
                        f"Invalid selection. Choose 1-{len(OPTIONS)}, t, i, or 0.",
                        "error",
                        enabled=use_color,
                    ),
                    file=stream,
                )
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
