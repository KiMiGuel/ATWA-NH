from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import TextIO

from . import cli
from .display import fit_text, format_ap_line, terminal_width
from .models import AccessPoint
from .paths import resolve_outdir
from .radio import (
    Capability,
    MissingDependenciesError,
    add_ap_vif,
    del_vif,
    list_interfaces,
    set_channel,
    set_monitor,
    supports_ap_monitor,
)
from .scan import scan_managed, scan_monitor, sort_by_signal
from .theme import color_enabled, style

SCAN_DURATION = 30.0
_CAPTURE_SUFFIXES = (".pcap", ".cap", ".22000")
_BROADCAST = "ff:ff:ff:ff:ff:ff"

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

# Wordlists tried (in order) as the default for crack/dragonblood prompts.
_DEFAULT_WORDLISTS = (
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/fasttrack.txt",
)


def _ask(input_fn: Callable[[str], str], prompt: str) -> str:
    return input_fn(prompt).strip()


# ---------------------------------------------------------------------------
# Interface selection (unchanged behaviour: airgeddon-style chooser + monitor)
# ---------------------------------------------------------------------------
def _capabilities_label(cap: Capability) -> str:
    parts = ["monitor" if "monitor" in cap.modes else "no-monitor"]
    parts.append("inject" if cap.can_inject else "no-inject")
    band_names = {2: "2.4GHz", 5: "5GHz", 6: "6GHz"}
    bands = "/".join(band_names.get(band, f"{band}GHz") for band in sorted(cap.bands))
    parts.append(bands or "no-bands")
    return ", ".join(parts)


def _band_label(cap: Capability) -> str:
    band_names = {2: "2.4", 5: "5", 6: "6"}
    bands = "/".join(band_names.get(band, str(band)) for band in sorted(cap.bands))
    return f"{bands}GHz" if bands else "no-band"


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


def _pick_from_interfaces(
    ask: Callable[[str], str], stream: TextIO, color: bool, exclude: str
) -> str | None:
    """Pick a *second* interface (for rogue-AP attacks), excluding *exclude*.

    Returns the chosen interface name, or ``None`` if the user cancels or no
    other adapter is present.
    """
    try:
        caps = [c for c in list_interfaces(allow_sta=False) if c.iface != exclude]
    except (MissingDependenciesError, OSError, subprocess.SubprocessError) as exc:
        print(style(f"cannot enumerate interfaces: {exc}", "error", enabled=color), file=stream)
        return None
    if not caps:
        print(
            style(
                "rogue-AP attacks need a SECOND adapter (one serves the fake AP, "
                "one stays in monitor); only the selected interface is present",
                "warn",
                enabled=color,
            ),
            file=stream,
        )
        return None
    print(style("second interface (for the rogue AP):", "muted", enabled=color), file=stream)
    for index, cap in enumerate(caps, 1):
        print(f"  {index}) {cap.iface}  [{_capabilities_label(cap)}]", file=stream)
    choice = _ask(ask, f"AP interface [1-{len(caps)}, q to cancel]: ").lower()
    if choice.isdigit() and 1 <= int(choice) <= len(caps):
        return caps[int(choice) - 1].iface
    return None


# ---------------------------------------------------------------------------
# Scanning + target / client selection (unchanged behaviour)
# ---------------------------------------------------------------------------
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


def _pick_wordlist(ask: Callable[[str], str], stream: TextIO, color: bool) -> str | None:
    """Prompt for a wordlist path, defaulting to the first installed SecLists-style list."""
    default = next((w for w in _DEFAULT_WORDLISTS if os.path.exists(w)), None)
    prompt = f"wordlist path [{default}]: " if default else "wordlist path: "
    value = _ask(ask, prompt) or (default or "")
    if not value:
        print(style("a wordlist is required", "warn", enabled=color), file=stream)
        return None
    if not os.path.exists(value):
        print(style(f"wordlist not found: {value}", "warn", enabled=color), file=stream)
        return None
    return value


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


# ---------------------------------------------------------------------------
# Attack dispatch: argv builders + the sectioned airgeddon-style menu tree
# ---------------------------------------------------------------------------
@dataclass
class Ctx:
    """Everything an argv-builder needs: the I/O seams and the current state."""

    ask: Callable[[str], str]
    stream: TextIO
    color: bool
    cap: Capability
    target: AccessPoint | None
    # vifs created for this attack (single-adapter evil-twin), torn down after.
    created_vifs: list[str] = field(default_factory=list)


# An item's builder returns the argv to run (native command or ``ng <sub>``),
# or ``None`` to abort (missing target, user cancelled, unmet precondition).
Builder = Callable[[Ctx], "list[str] | None"]


@dataclass(frozen=True)
class Item:
    key: str
    label: str
    build: Builder


def _need_target(ctx: Ctx) -> AccessPoint | None:
    if ctx.target is None:
        print(
            style("select a target first (main menu: Scan for targets)", "warn", enabled=ctx.color),
            file=ctx.stream,
        )
        return None
    return ctx.target


def _channel_opt(target: AccessPoint) -> list[str]:
    return ["--channel", str(target.channel)] if target.channel is not None else []


def _resolve_client(ctx: Ctx, target: AccessPoint) -> str:
    clients = sorted(target.clients)
    if not clients and target.channel is not None and ctx.cap.current_mode == "monitor":
        clients = _discover_clients(ctx.cap, target.channel, target.bssid, ctx.stream, ctx.color)
    return _pick_client(ctx.ask, ctx.stream, ctx.color, clients)


def _make_outfile(prefix: str, ssid: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", ssid) or "ap"
    return str(resolve_outdir() / f"{prefix}-{safe}.pcap")


# --- native capture builders (passive vs active is explicit, no hidden prompt)
def _capture_builder(name: str, active: bool) -> Builder:
    def build(ctx: Ctx) -> list[str] | None:
        argv = [name, "--iface", ctx.cap.iface]
        if active:
            target = _need_target(ctx)
            if target is None:
                return None
            client = _resolve_client(ctx, target)
            argv += ["--bssid", target.bssid, "--client", client]
        argv += ["--duration", str(_DURATIONS[name])]
        return argv

    return build


def _build_eapol_hunt(ctx: Ctx) -> list[str] | None:
    return ["eapol-hunt", "--iface", ctx.cap.iface, "--duration", str(_DURATIONS["eapol-hunt"])]


def _build_verify(ctx: Ctx) -> list[str] | None:
    path = _pick_capture(ctx.ask, ctx.stream, ctx.color)
    if path is None:
        return None
    return ["verify-capture", "--file", path]


def _build_deauth_targeted(ctx: Ctx) -> list[str] | None:
    target = ctx.target
    hint = target.bssid if target is not None else None
    prompt = f"BSSID [{hint}]: " if hint else "BSSID: "
    bssid = _ask(ctx.ask, prompt) or hint or ""
    if not bssid:
        print(style("BSSID is required", "warn", enabled=ctx.color), file=ctx.stream)
        return None
    clients = sorted(target.clients) if target is not None else []
    channel = target.channel if target is not None else None
    if not clients and channel is not None and ctx.cap.current_mode == "monitor":
        clients = _discover_clients(ctx.cap, channel, bssid, ctx.stream, ctx.color)
    client = _pick_client(ctx.ask, ctx.stream, ctx.color, clients)
    return ["deauth", "--iface", ctx.cap.iface, "--bssid", bssid,
            "--client", client, "--count", str(_DEAUTH_FRAMES)]


def _wps_native_builder(engine: str) -> Builder:
    def build(ctx: Ctx) -> list[str] | None:
        target = _need_target(ctx)
        if target is None:
            return None
        argv = ["wps-attack", "--iface", ctx.cap.iface, "--bssid", target.bssid,
                "--duration", str(_WPS_ATTACK_DURATION)]
        # In-house engine does not tune the adapter itself; hand it the channel.
        # Supplicant engine tunes via wpa_supplicant and must not get --channel.
        if engine == "inhouse" and target.channel is not None:
            argv += ["--channel", str(target.channel)]
        argv += ["--engine", engine]
        return argv

    return build


def _build_injection_test(ctx: Ctx) -> list[str] | None:
    return ["injection-test", "--iface", ctx.cap.iface]


# --- ng (ATWA-NG scapy engine) builders -----------------------------------
def _ng_target_builder(sub: str) -> Builder:
    """ng subcommand taking `iface bssid [--channel]` from the selected target."""

    def build(ctx: Ctx) -> list[str] | None:
        target = _need_target(ctx)
        if target is None:
            return None
        return ["ng", sub, ctx.cap.iface, target.bssid, *_channel_opt(target)]

    return build


def _build_ng_pmkid(ctx: Ctx) -> list[str] | None:
    target = _need_target(ctx)
    if target is None:
        return None
    client = _resolve_client(ctx, target)
    argv = ["ng", "pmkid", ctx.cap.iface, target.bssid, client, *_channel_opt(target)]
    if target.ssid:
        argv += ["--essid", target.ssid]
    return argv


def _ng_ssid_builder(sub: str) -> Builder:
    """ng subcommand taking `iface bssid ssid [--channel]` (WEP, WPS pixie)."""

    def build(ctx: Ctx) -> list[str] | None:
        target = _need_target(ctx)
        if target is None:
            return None
        if not target.ssid:
            print(
                style(f"{sub} needs a visible ESSID; target is hidden", "warn", enabled=ctx.color),
                file=ctx.stream,
            )
            return None
        return ["ng", sub, ctx.cap.iface, target.bssid, target.ssid, *_channel_opt(target)]

    return build


def _build_ng_wep_hirte(ctx: Ctx) -> list[str] | None:
    target = _need_target(ctx)
    if target is None:
        return None
    client = _resolve_client(ctx, target)
    return ["ng", "wep-hirte", ctx.cap.iface, client, *_channel_opt(target)]


def _build_ng_crack(ctx: Ctx) -> list[str] | None:
    hashfile = _pick_capture(ctx.ask, ctx.stream, ctx.color)
    if hashfile is None:
        return None
    wordlist = _pick_wordlist(ctx.ask, ctx.stream, ctx.color)
    if wordlist is None:
        return None
    return ["ng", "crack", hashfile, wordlist]


def _build_ng_crack_cap(ctx: Ctx) -> list[str] | None:
    capfile = _pick_capture(ctx.ask, ctx.stream, ctx.color)
    if capfile is None:
        return None
    wordlist = _pick_wordlist(ctx.ask, ctx.stream, ctx.color)
    if wordlist is None:
        return None
    argv = ["ng", "crack-cap", capfile, wordlist]
    if ctx.target is not None:
        argv += ["--bssid", ctx.target.bssid]
    return argv


def _build_ng_dragonblood(ctx: Ctx) -> list[str] | None:
    target = _need_target(ctx)
    if target is None:
        return None
    wordlist = _pick_wordlist(ctx.ask, ctx.stream, ctx.color)
    if wordlist is None:
        return None
    return ["ng", "dragonblood", ctx.cap.iface, target.bssid, wordlist, *_channel_opt(target)]


@dataclass(frozen=True)
class RogueParams:
    """Narrowed, validated inputs for a rogue-AP attack (channel/ssid known)."""

    ap_iface: str
    bssid: str
    ssid: str
    channel: int


def _acquire_ap_iface(ctx: Ctx) -> str | None:
    """Get an interface to serve the rogue AP.

    Prefers single-adapter mode: if the selected radio advertises an AP+monitor
    combination, spin up an ``ap0`` vif on the same PHY (the selected interface
    keeps doing the monitor/deauth half). The vif is registered on ``ctx`` so the
    dispatcher tears it down after the attack. Otherwise fall back to asking for a
    second physical adapter.
    """
    if supports_ap_monitor(ctx.cap.phy):
        try:
            vif = add_ap_vif(ctx.cap.phy)
        except (OSError, subprocess.SubprocessError) as exc:
            print(style(f"could not create AP vif ({exc}); need a 2nd adapter",
                        "warn", enabled=ctx.color), file=ctx.stream)
        else:
            ctx.created_vifs.append(vif)
            print(style(f"single-adapter mode: AP vif {vif} on {ctx.cap.phy}",
                        "muted", enabled=ctx.color), file=ctx.stream)
            return vif
    return _pick_from_interfaces(ctx.ask, ctx.stream, ctx.color, exclude=ctx.cap.iface)


def _rogue_preamble(ctx: Ctx) -> RogueParams | None:
    """Shared checks for rogue-AP attacks: known channel, ESSID, and an AP iface."""
    target = _need_target(ctx)
    if target is None:
        return None
    if target.channel is None:
        print(
            style("rogue-AP attacks need a known channel; scan the target first",
                  "warn", enabled=ctx.color),
            file=ctx.stream,
        )
        return None
    if not target.ssid:
        print(
            style("rogue-AP attacks need a visible ESSID; target is hidden",
                  "warn", enabled=ctx.color),
            file=ctx.stream,
        )
        return None
    ap_iface = _acquire_ap_iface(ctx)
    if ap_iface is None:
        return None
    return RogueParams(ap_iface, target.bssid, target.ssid, target.channel)


def _build_ng_downgrade_twin(ctx: Ctx) -> list[str] | None:
    pre = _rogue_preamble(ctx)
    if pre is None:
        return None
    outfile = _make_outfile("downgrade", pre.ssid)
    return ["ng", "downgrade-twin", pre.ap_iface, ctx.cap.iface, pre.bssid,
            pre.ssid, str(pre.channel), outfile]


def _build_ng_owe_downgrade(ctx: Ctx) -> list[str] | None:
    pre = _rogue_preamble(ctx)
    if pre is None:
        return None
    return ["ng", "owe-downgrade", pre.ap_iface, ctx.cap.iface, pre.bssid,
            pre.ssid, str(pre.channel)]


def _build_ng_pmf_bypass(ctx: Ctx) -> list[str] | None:
    pre = _rogue_preamble(ctx)
    if pre is None:
        return None
    outfile = _make_outfile("pmf", pre.ssid)
    return ["ng", "pmf-bypass", pre.ap_iface, ctx.cap.iface, pre.ssid,
            str(pre.channel), outfile]


def _build_raw_ng(ctx: Ctx) -> list[str] | None:
    line = _ask(ctx.ask, "ng> ")
    if not line:
        return None
    return ["ng", *line.split()]


# --- the sectioned submenus -------------------------------------------------
_CAPTURE_ITEMS: tuple[Item, ...] = (
    Item("1", "Passive handshake capture", _capture_builder("handshake", active=False)),
    Item("2", "Active handshake (deauth to force re-assoc)", _capture_builder("handshake", active=True)),
    Item("3", "Passive PMKID capture", _capture_builder("pmkid", active=False)),
    Item("4", "Clientless PMKID (active, scapy)", _build_ng_pmkid),
    Item("5", "EAPOL hunt (passive)", _build_eapol_hunt),
    Item("6", "Smart chain (pmkid -> deauth+handshake)", _ng_target_builder("smart")),
    Item("7", "Omni chain (profile -> pmkid -> handshake -> crack)", _ng_target_builder("omni")),
)

_CRACK_ITEMS: tuple[Item, ...] = (
    Item("1", "Crack a 22000/cap with John", _build_ng_crack),
    Item("2", "Crack a cap directly (aircrack)", _build_ng_crack_cap),
)

_DOS_ITEMS: tuple[Item, ...] = (
    Item("1", "Targeted deauth (pick a station)", _build_deauth_targeted),
    Item("2", "Deauth flood (scapy)", _ng_target_builder("deauth")),
    Item("3", "Chaos (coordinated multi-vector flood)", _ng_target_builder("chaos")),
)

_WPS_ITEMS: tuple[Item, ...] = (
    Item("1", "PIN brute (wpa_supplicant engine, verified)", _wps_native_builder("supplicant")),
    Item("2", "PIN brute (in-house engine, experimental)", _wps_native_builder("inhouse")),
    Item("3", "Pixie-dust (scapy monitor mode)", _ng_ssid_builder("wps-pixie")),
    Item("4", "Oneshot (wpa_supplicant managed mode)", _ng_target_builder("wps-oneshot")),
)

_WEP_ITEMS: tuple[Item, ...] = (
    Item("1", "Fake-auth + ARP replay + PTW", _ng_ssid_builder("wep")),
    Item("2", "Hirte clientless attack (IBSS)", _build_ng_wep_hirte),
)

_ROGUE_ITEMS: tuple[Item, ...] = (
    Item("1", "WPA2 downgrade evil twin", _build_ng_downgrade_twin),
    Item("2", "OWE downgrade evil twin", _build_ng_owe_downgrade),
    Item("3", "PMF-bypass forced reconnect", _build_ng_pmf_bypass),
    Item("4", "Dragonblood SAE side-channel (wordlist)", _build_ng_dragonblood),
)

# Main-menu categories that open a submenu: (key, label, items).
_CATEGORIES: dict[str, tuple[str, tuple[Item, ...]]] = {
    "3": ("Capture & crack", _CAPTURE_ITEMS),
    "5": ("Crack a capture", _CRACK_ITEMS),
    "6": ("DoS attacks", _DOS_ITEMS),
    "7": ("WPS attacks", _WPS_ITEMS),
    "8": ("WEP attacks", _WEP_ITEMS),
    "9": ("Rogue AP / downgrade", _ROGUE_ITEMS),
}


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def _target_line(target: AccessPoint | None) -> str:
    if target is None:
        return "Target: none (Scan for targets to pick one)"
    channel = f" ch{target.channel}" if target.channel is not None else ""
    signal = f" {target.signal}dBm" if target.signal is not None else ""
    ssid = target.ssid or "<hidden>"
    wps = " WPS" if target.wps == "enabled" else ""
    clients = f" ({len(target.clients)} sta)" if target.clients else ""
    return f"Target: {ssid} [{target.bssid}]{channel}{signal}{wps}{clients}"


# ATWA-NH wordmark (Calvin S box-drawing figlet). ~20 cols wide, shown only
# when the terminal is wide enough; narrow mobile terminals fall back to text.
_BANNER = (
    "╔═╗╔╦╗╦ ╦╔═╗  ╔╗╔╦ ╦",
    "╠═╣ ║ ║║║╠═╣  ║║║╠═╣",
    "╩ ╩ ╩ ╚╩╝╩ ╩  ╝╚╝╩ ╩",
)
_BANNER_WIDTH = max(len(row) for row in _BANNER)


def _render_banner(stream: TextIO, color: bool) -> None:
    """Print the ATWA-NH wordmark + tagline, or a compact title on narrow screens."""
    if terminal_width() < _BANNER_WIDTH + 1:
        print(style("ATWA-NH", "accent", enabled=color, bold=True)
              + style("  ·  NetHunter", "muted", enabled=color), file=stream)
        return
    for row in _BANNER:
        print(style(row, "accent", enabled=color, bold=True), file=stream)
    print(style("Airwave Takedown Wireless Auditing · NetHunter", "muted", enabled=color),
          file=stream)
    print(style("ATWA-NG engine", "muted", enabled=color), file=stream)


def _render_header(stream: TextIO, color: bool, cap: Capability, target: AccessPoint | None) -> None:
    width = terminal_width()
    status = f"iface {cap.iface} · {cap.current_mode} · {_band_label(cap)}"
    print(style("ATWA-NH", "accent", enabled=color, bold=True)
          + "  " + style(status, "info", enabled=color), file=stream)
    print(style(fit_text(_target_line(target), width), "info" if target else "muted",
                enabled=color), file=stream)
    print(style("─" * min(44, max(10, width - 2)), "border_dim", enabled=color, dim=True),
          file=stream)


def _divider(stream: TextIO, color: bool, label: str) -> None:
    print(style(f"── {label} ", "muted", enabled=color)
          + style("─" * max(2, min(30, terminal_width() - len(label) - 6)), "border_dim",
                  enabled=color, dim=True), file=stream)


def _opt(stream: TextIO, color: bool, key: str, label: str, muted: bool = False) -> None:
    token = style(f" {key})", "muted" if muted else "fg", enabled=color)
    print(f"{token} {label}", file=stream)


def _render_main(stream: TextIO, color: bool, cap: Capability, target: AccessPoint | None) -> None:
    _render_banner(stream, color)
    _render_header(stream, color, cap, target)
    _opt(stream, color, "1", "Interface & mode")
    _opt(stream, color, "2", "Scan for targets")
    _divider(stream, color, "Capture & crack")
    _opt(stream, color, "3", "Capture  (handshake / PMKID / chains) ▶")
    _opt(stream, color, "4", "Verify a capture")
    _opt(stream, color, "5", "Crack a capture ▶")
    _divider(stream, color, "Attacks")
    _opt(stream, color, "6", "DoS  (deauth / flood / chaos) ▶")
    _opt(stream, color, "7", "WPS  (brute / pixie / oneshot) ▶")
    _opt(stream, color, "8", "WEP  (ARP / PTW / Hirte) ▶")
    _opt(stream, color, "9", "Rogue AP  (twins / PMF / dragonblood) ▶")
    _divider(stream, color, "Tools")
    _opt(stream, color, "i", "Injection test", muted=True)
    _opt(stream, color, "t", "Re-pick target from last scan", muted=True)
    _opt(stream, color, "x", "Advanced: raw ATWA-NG CLI", muted=True)
    _opt(stream, color, "0", "Exit", muted=True)
    print(file=stream)


def _render_submenu(
    stream: TextIO, color: bool, cap: Capability, target: AccessPoint | None,
    title: str, items: tuple[Item, ...],
) -> None:
    _render_header(stream, color, cap, target)
    print(style(title, "accent", enabled=color), file=stream)
    for item in items:
        _opt(stream, color, item.key, item.label)
    _opt(stream, color, "q", "Back to main menu", muted=True)
    print(file=stream)


# ---------------------------------------------------------------------------
# Dispatch + loop
# ---------------------------------------------------------------------------
def _teardown_vifs(ctx: Ctx) -> None:
    """Remove any vifs created for this attack (single-adapter evil-twin)."""
    for vif in ctx.created_vifs:
        try:
            del_vif(vif)
        except (OSError, subprocess.SubprocessError):
            pass
    ctx.created_vifs.clear()


def _dispatch(ctx: Ctx, argv: list[str] | None) -> None:
    if argv is None:
        _teardown_vifs(ctx)
        return
    try:
        cli.main(argv)
    except SystemExit:
        pass
    except Exception as exc:
        print(style(f"error: {exc}", "error", enabled=ctx.color), file=ctx.stream)
    finally:
        _teardown_vifs(ctx)
    ctx.ask("press Enter to continue... ")
    print(file=ctx.stream)


def _run_submenu(ctx: Ctx, title: str, items: tuple[Item, ...]) -> None:
    while True:
        _render_submenu(ctx.stream, ctx.color, ctx.cap, ctx.target, title, items)
        choice = _ask(ctx.ask, "attack> ").lower()
        if choice in ("q", "quit", "exit", "0", ""):
            return
        item = next((entry for entry in items if entry.key == choice), None)
        if item is None:
            keys = ", ".join(entry.key for entry in items)
            print(
                style(f"Invalid selection. Choose {keys} or q.", "error", enabled=ctx.color),
                file=ctx.stream,
            )
            continue
        _dispatch(ctx, item.build(ctx))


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
        _render_main(stream, use_color, selected, target)
        try:
            choice = _ask(ask, "select> ").lower()
            if choice == "0":
                return 0
            ctx = Ctx(ask, stream, use_color, selected, target)
            if choice == "1":
                picked = select_interface(ask, stream, use_color)
                if picked is None:
                    return 0
                selected, target = picked, None
                last_aps.clear()
                continue
            if choice == "2":
                target = _interactive_scan(ask, stream, use_color, selected, results=last_aps)
                if target is not None and target.channel is not None:
                    try:
                        set_channel(selected, target.channel)
                    except Exception as exc:
                        print(style(f"could not set channel: {exc}", "warn", enabled=use_color),
                              file=stream)
                ask("press Enter to continue... ")
                print(file=stream)
                continue
            if choice == "t":
                if not last_aps:
                    print(style("scan first to build a target list", "warn", enabled=use_color),
                          file=stream)
                    ask("press Enter to continue... ")
                    print(file=stream)
                    continue
                target = _choose_target(ask, stream, use_color, last_aps)
                if target is not None and target.channel is not None:
                    try:
                        set_channel(selected, target.channel)
                    except Exception as exc:
                        print(style(f"could not set channel: {exc}", "warn", enabled=use_color),
                              file=stream)
                ask("press Enter to continue... ")
                print(file=stream)
                continue
            if choice == "4":
                _dispatch(ctx, _build_verify(ctx))
                continue
            if choice == "i":
                _dispatch(ctx, _build_injection_test(ctx))
                continue
            if choice == "x":
                _dispatch(ctx, _build_raw_ng(ctx))
                continue
            if choice in _CATEGORIES:
                title, items = _CATEGORIES[choice]
                _run_submenu(ctx, title, items)
                continue
            print(
                style("Invalid selection. Choose 1-9, i, t, x, or 0.", "error", enabled=use_color),
                file=stream,
            )
        except (EOFError, KeyboardInterrupt):
            print(file=stream)
            return 0
