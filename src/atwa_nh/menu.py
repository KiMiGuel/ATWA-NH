from __future__ import annotations

import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import replace
from typing import TextIO

from . import cli
from .display import fit_text, format_ap_line, terminal_width
from .models import AccessPoint
from .paths import resolve_outdir
from .radio import (
    Capability,
    MissingDependenciesError,
    list_interfaces,
    set_channel,
    set_monitor,
)
from .scan import scan_managed, scan_monitor, sort_by_signal
from .theme import color_enabled, style

SCAN_DURATION = 30.0

OPTIONS = [
    ("1", "scan", "Scan and choose a target"),
    ("2", "wps-recon", "Find WPS networks (choose a target)"),
    ("3", "handshake", "Capture a 4-way handshake"),
    ("4", "pmkid", "Capture PMKIDs"),
    ("5", "eapol-hunt", "Hunt EAPOL frames"),
    ("6", "deauth", "Deauthenticate a station"),
    ("7", "verify-capture", "Verify a capture file"),
]

# WPS attacks offered once a WPS-enabled target is picked via option 2.
_WPS_OPTIONS = [
    ("1", "supplicant", "Brute-force WPS PIN (wpa_supplicant engine)"),
    ("2", "inhouse", "Brute-force WPS PIN (in-house engine, experimental)"),
]
_CAPTURE_SUFFIXES = (".pcap", ".cap", ".22000")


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
    width = terminal_width()
    print(style("ATWA-NH  interface selection", "accent", enabled=color), file=stream)
    border = "─" * min(28, width - 2)
    print(style(border, "border_dim", enabled=color), file=stream)
    print("Detected wireless interfaces:", file=stream)
    if caps:
        header = f" {'#':<3}{'IFACE':<10}{'PHY':<8}{'MODE':<10}CAPABILITIES"
        print(style(fit_text(header, width), "muted", enabled=color), file=stream)
        for index, cap in enumerate(caps, 1):
            row = (
                f" {index:<3}{cap.iface:<10}{cap.phy:<8}"
                f"{cap.current_mode:<10}{_capabilities_label(cap)}"
            )
            print(style(fit_text(row, width), "fg", enabled=color), file=stream)
    else:
        print(style("  (none found)", "warn", enabled=color), file=stream)
    if not allow_sta:
        print(
            style(fit_text("  protected Android STA (wlan0) hidden", width), "muted", enabled=color),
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
    width = terminal_width()
    print(style("ATWA-NH  wireless test menu", "accent", enabled=color), file=stream)
    print(style("-" * 28, "border_dim", enabled=color), file=stream)
    if target is None:
        target_line = "Target: none (scan to pick one)"
    else:
        channel = f" ch={target.channel}" if target.channel is not None else ""
        signal = f" {target.signal} dBm" if target.signal is not None else ""
        ssid = target.ssid or "<hidden>"
        wps = " WPS" if target.wps == "enabled" else ""
        clients = f" ({len(target.clients)} client{'s' if len(target.clients) != 1 else ''})" if target.clients else ""
        target_line = f"Target: {ssid} [{target.bssid}]{channel}{signal}{wps}{clients}"
    print(style(fit_text(target_line, width), "info" if target else "muted", enabled=color), file=stream)
    print(file=stream)
    for key, _, label in OPTIONS:
        print(f" {style(key + ')', 'fg', enabled=color)} {label}", file=stream)
    print(f" {style('i)', 'muted', enabled=color)} Change interface", file=stream)
    print(f" {style('0)', 'muted', enabled=color)} Exit", file=stream)
    print(file=stream)


def _render_wps(stream: TextIO, color: bool, target: AccessPoint) -> None:
    print(style("ATWA-NH  WPS attack menu", "accent", enabled=color), file=stream)
    print(style("-" * 28, "border_dim", enabled=color), file=stream)
    ssid = target.ssid or "<hidden>"
    line = f"Target: {ssid} [{target.bssid}]"
    print(style(fit_text(line, terminal_width()), "info", enabled=color), file=stream)
    print(file=stream)
    for key, _, label in _WPS_OPTIONS:
        print(f" {style(key + ')', 'fg', enabled=color)} {label}", file=stream)
    print(f" {style('q)', 'muted', enabled=color)} Back to main menu", file=stream)
    print(file=stream)


def _format_ap(ap: AccessPoint, width: int, show_clients: bool = False) -> str:
    return format_ap_line(ap, width, show_clients=show_clients)


def _interactive_scan(
    ask: Callable[[str], str],
    stream: TextIO,
    color: bool,
    cap: Capability,
    wps_only: bool = False,
    results: list[AccessPoint] | None = None,
) -> AccessPoint | None:
    """Scan until Enter or the timeout, then let the user pick a target AP.

    Newly discovered APs are printed live on their own lines so the operator
    sees targets appear in real time.  The "scanning…" header is printed as a
    full line *before* the input wait, and the input wait itself uses an empty
    prompt — this avoids the prompt-string/print interleaving that previously
    broke lines on narrow mobile terminals.
    """
    found: dict[str, AccessPoint] = {}
    stop = threading.Event()
    width = terminal_width()

    def on_ap(ap: AccessPoint) -> None:
        if wps_only and ap.wps != "enabled":
            return
        found[ap.bssid] = ap
        # Live line per discovered AP so targets are visible during the scan.
        print(_format_ap(ap, width, show_clients=True), file=stream, flush=True)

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
            f"scanning... press Enter to stop and choose a target (auto-stop in {int(SCAN_DURATION)}s)",
            "muted",
            enabled=color,
        ),
        file=stream,
        flush=True,
    )
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    # Empty prompt: nothing is printed inline, so live AP lines above are not
    # corrupted by a lingering prompt string on the same terminal line.
    ask("")
    stop.set()
    thread.join(timeout=2)

    if results is not None:
        results[:] = list(found.values())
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
        print(f" {index}) {_format_ap(ap, width, show_clients=True)}", file=stream)
    if wps_only:
        print(
            style(
                "Select one to open the WPS attack menu (or use it with handshake/PMKID/deauth).",
                "muted",
                enabled=color,
            ),
            file=stream,
        )
    print(file=stream)

    choice = _ask(ask, "target AP [q to skip]: ").lower()
    if not choice.isdigit() or not 1 <= int(choice) <= len(entries):
        return None
    return entries[int(choice) - 1]


# Researched optimal per-operation defaults (seconds, or frame/probe counts).
# Baked in so the menu never prompts for timing/count values on a small screen.
_DURATIONS: dict[str, float] = {
    "scan": 10.0,
    "wps-recon": 15.0,
    "eapol-hunt": 300.0,
    "handshake": 60.0,
    "pmkid": 60.0,
}
_DEAUTH_FRAMES = 64
_WPS_ATTACK_DURATION = 120.0


def _pick_capture(
    input_fn: Callable[[str], str], stream: TextIO, color: bool
) -> str | None:
    """List the captures saved in the output directory and return the chosen file."""
    root = resolve_outdir()
    files = (
        sorted(path for path in root.iterdir() if path.suffix in _CAPTURE_SUFFIXES)
        if root.is_dir()
        else []
    )
    if not files:
        print(style(f"no capture files in {root}", "warn", enabled=color), file=stream)
        return None
    print(style(f"capture files in {root}:", "muted", enabled=color), file=stream)
    for index, path in enumerate(files, 1):
        print(f" {index}) {path.name}", file=stream)
    while True:
        choice = _ask(input_fn, f"capture file [1-{len(files)}, q to cancel]: ").lower()
        if choice in ("q", "quit", ""):
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(files):
            return str(files[int(choice) - 1])
        print(
            style(
                f"Invalid selection. Choose 1-{len(files)} or q to cancel.",
                "error",
                enabled=color,
            ),
            file=stream,
        )


_BROADCAST = "ff:ff:ff:ff:ff:ff"


def _discover_clients(
    cap: Capability,
    channel: int,
    bssid: str,
    stream: TextIO,
    color: bool,
    dwell: float = 8.0,
) -> list[str]:
    """Dwell on *channel* to find stations associated with *bssid*.

    Target selection runs a channel-hopping scan that catches beacons but
    rarely a station's data frames, so ``target.clients`` is usually empty.
    A short single-channel sniff on the AP's own channel is where associated
    stations actually show up.
    """
    print(
        style(
            f"no clients known -- sniffing ch {channel} for stations ({int(dwell)}s)...",
            "muted",
            enabled=color,
        ),
        file=stream,
        flush=True,
    )
    try:
        aps, _ = scan_monitor(cap, dwell, channels=[channel], hop=False)
    except Exception as exc:
        print(style(f"client sniff failed: {exc}", "warn", enabled=color), file=stream)
        return []
    for ap in aps:
        if ap.bssid == bssid:
            return sorted(ap.clients)
    return []


def _pick_client(
    input_fn: Callable[[str], str],
    stream: TextIO,
    color: bool,
    clients: list[str],
) -> str:
    """Offer a numbered station pick-list and return the chosen client MAC.

    A number picks a discovered station; 'b' or an empty line is the broadcast
    address; anything else is taken as a manually entered MAC.
    """
    if clients:
        print(style("stations:", "muted", enabled=color), file=stream)
        for index, mac in enumerate(clients, 1):
            print(f"  {index}) {mac}", file=stream)
    else:
        print(style("no stations found", "muted", enabled=color), file=stream)
    print(f"  b) broadcast ({_BROADCAST})", file=stream)
    choice = _ask(input_fn, "choose [number/b/MAC]: ").strip()
    if choice == "" or choice.lower() in ("b", "broadcast"):
        return _BROADCAST
    if choice.isdigit():
        index = int(choice)
        if 1 <= index <= len(clients):
            return clients[index - 1]
        print(
            style(f"no station {index}; using broadcast", "warn", enabled=color),
            file=stream,
        )
        return _BROADCAST
    return choice  # typed MAC


def _collect(
    name: str,
    input_fn: Callable[[str], str],
    stream: TextIO,
    color: bool,
    cap: Capability,
    target: AccessPoint | None = None,
) -> list[str] | None:
    argv = [name, "--iface", cap.iface]

    if name == "verify-capture":
        path = _pick_capture(input_fn, stream, color)
        if path is None:
            return None
        argv += ["--file", path]
    elif name in ("handshake", "pmkid") and target is None:
        print(
            style(
                f"no target selected — {name} will capture passively without "
                f"targeted deauth; scan first to pick a target",
                "warn",
                enabled=color,
            ),
            file=stream,
        )
        argv += ["--duration", str(_DURATIONS[name])]
    elif name in ("handshake", "pmkid") and target is not None:
        answer = _ask(
            input_fn,
            "force re-association (deauth client to capture handshake)? [y/N]: ",
        ).lower()
        if answer in ("y", "yes"):
            clients = sorted(target.clients)
            if not clients and target.channel is not None and cap.current_mode == "monitor":
                clients = _discover_clients(cap, target.channel, target.bssid, stream, color)
            client = _pick_client(input_fn, stream, color, clients)
            argv += ["--bssid", target.bssid, "--client", client]
        argv += ["--duration", str(_DURATIONS[name])]
    elif name == "deauth":
        hint = target.bssid if target is not None else None
        prompt = f"BSSID [{hint}]: " if hint else "BSSID: "
        bssid = _ask(input_fn, prompt) or hint or ""
        if not bssid:
            print(
                style("BSSID is required", "warn", enabled=color),
                file=stream,
            )
            return None
        clients = sorted(target.clients) if target is not None else []
        channel = target.channel if target is not None else None
        if not clients and channel is not None and cap.current_mode == "monitor":
            clients = _discover_clients(cap, channel, bssid, stream, color)
        client = _pick_client(input_fn, stream, color, clients)
        argv += ["--bssid", bssid, "--client", client, "--count", str(_DEAUTH_FRAMES)]
    else:
        argv += ["--duration", str(_DURATIONS[name])]

    return argv


def _wps_menu(
    ask: Callable[[str], str], stream: TextIO, color: bool, cap: Capability, target: AccessPoint
) -> None:
    """Run WPS attacks against a picked WPS target until the user goes back.

    Interface mode handling belongs to the wps-attack command: it switches to
    managed mode for the supplicant engine and restores the original mode on
    exit. The menu only dispatches the CLI command.
    """
    while True:
        _render_wps(stream, color, target)
        choice = _ask(ask, "wps> ").lower()
        if choice in ("q", "quit", "", "0"):
            return
        engine = next((item[1] for item in _WPS_OPTIONS if item[0] == choice), None)
        if engine is None:
            print(
                style(
                    f"Invalid selection. Choose 1-{len(_WPS_OPTIONS)} or q.",
                    "error",
                    enabled=color,
                ),
                file=stream,
            )
            continue
        argv = [
            "wps-attack", "--iface", cap.iface, "--bssid", target.bssid,
            "--duration", str(_WPS_ATTACK_DURATION),
        ]
        # The in-house engine does not tune the adapter itself, so hand it the
        # target channel; the supplicant engine tunes via wpa_supplicant and
        # must not receive --channel. Keep --engine last.
        if engine == "inhouse" and target.channel is not None:
            argv += ["--channel", str(target.channel)]
        argv += ["--engine", engine]
        try:
            cli.main(argv)
        except SystemExit:
            pass
        except Exception as exc:
            print(style(f"error: {exc}", "error", enabled=color), file=stream)
        ask("press Enter to continue... ")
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
                if choice == "2":
                    # Picking a WPS target leads straight into the WPS menu.
                    if target is not None:
                        _wps_menu(ask, stream, use_color, selected, target)
                    continue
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
            argv = _collect(entry[1], ask, stream, use_color, selected, target)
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
