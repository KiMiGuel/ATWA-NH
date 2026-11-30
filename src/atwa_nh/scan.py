from __future__ import annotations

import struct
import subprocess
import threading
import time
from typing import Callable

import dpkt
from dpkt import ieee80211

from .models import AccessPoint
from .radio import Capability, IW, set_channel
from .radiotap import parse_radiotap


def _run_iw(iface: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [IW, "dev", iface, "scan"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _freq_to_channel(freq: int) -> int | None:
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5180 <= freq <= 5885:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def scan_managed(iface: str, run_iw=None) -> list[AccessPoint]:
    run_iw = _run_iw if run_iw is None else run_iw
    try:
        output = run_iw(iface).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return []

    blocks: list[list[str]] = []
    current: list[str] = []
    for line in output.splitlines():
        if line.startswith("BSS "):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        blocks.append(current)

    now = time.time()
    aps: list[AccessPoint] = []
    for block in blocks:
        bssid = block[0].split()[1].split("(")[0].strip().lower()
        if ":" not in bssid:
            continue
        frequency: int | None = None
        signal: int | None = None
        ssid: str | None = None
        channel: int | None = None
        rsn = wpa = privacy = False
        wps: str | None = None
        for line in block:
            s = line.strip()
            if s.startswith("freq:"):
                try:
                    frequency = int(float(s.split(":", 1)[1].strip()))
                except ValueError:
                    frequency = None
            elif s.startswith("signal:"):
                try:
                    signal = int(float(s.split(":", 1)[1].split()[0]))
                except (ValueError, IndexError):
                    signal = None
            elif s.startswith("SSID:"):
                value = s.split(":", 1)[1].strip()
                ssid = value if value and "\\x" not in value else None
            elif s.startswith("DS Parameter set:"):
                try:
                    channel = int(s.split(":", 1)[1].strip().split()[0])
                except (ValueError, IndexError):
                    channel = None
            elif s.startswith("capability:") and "Privacy" in s:
                privacy = True
            elif s.startswith("RSN:"):
                rsn = True
            elif s.startswith("WPA:"):
                wpa = True
            elif s.startswith("WPS:"):
                wps = "enabled"
        if channel is None and frequency is not None:
            channel = _freq_to_channel(frequency)
        security = (
            "WPA2" if rsn else "WPA" if wpa else "WEP" if privacy else "open"
        )
        aps.append(
            AccessPoint(
                bssid=bssid,
                ssid=ssid,
                channel=channel,
                security=security,
                signal=signal,
                wps=wps,
                beacon_count=1,
                first_seen=now,
                last_seen=now,
            )
        )
    return aps


def _strip_radiotap(raw: bytes) -> bytes:
    info = parse_radiotap(raw)
    return raw[info.length :] if info is not None else raw


def parse_beacon(raw: bytes) -> AccessPoint | None:
    info = parse_radiotap(raw)
    frame = raw[info.length :] if info is not None else raw
    try:
        # dpkt stops its IE loop when exactly four bytes remain, which hides a
        # final RSN/WPA IE on short frames. A small pad keeps it visible.
        dot = ieee80211.IEEE80211(frame + b"\x00" * 4)
    except (dpkt.NeedData, dpkt.UnpackError, dpkt.Error, IndexError, struct.error, ValueError):
        return None
    if dot.type != 0 or dot.subtype not in (0x08, 0x05):
        return None
    mgmt = getattr(dot, "mgmt", None)
    beacon = getattr(dot, "beacon", None) or getattr(dot, "probe_resp", None)
    if mgmt is None or beacon is None:
        return None
    bssid = ":".join(f"{byte:02x}" for byte in mgmt.bssid)
    privacy = bool(beacon.capability & 0x10)

    ssid: str | None = None
    channel: int | None = None
    signal: int | None = None
    if info is not None:
        if info.channel is not None:
            channel = _freq_to_channel(info.channel) or info.channel
        signal = info.signal
    wps: str | None = None
    rsn = wpa = False
    for ie in getattr(dot, "ies", []):
        value = ie.data
        if ie.id == 0:
            ssid = value.decode("utf-8", "replace") if value else None
        elif ie.id == 3 and value and channel is None:
            channel = value[0]
        elif ie.id == 221 and value.startswith(b"\x00\x50\xf2\x04"):
            # WPS lives in a vendor-specific IE, not in IE 4 (FH parameters).
            wps = "enabled"
        elif ie.id == 48:
            rsn = True
        elif ie.id == 221 and value.startswith(b"\x00\x50\xf2\x01"):
            wpa = True

    security = "WPA2" if rsn else "WPA" if wpa else "WEP" if privacy else "open"
    now = time.time()
    return AccessPoint(
        bssid=bssid,
        ssid=ssid,
        channel=channel,
        security=security,
        signal=signal,
        wps=wps,
        beacon_count=1,
        first_seen=now,
        last_seen=now,
    )


def _stream(iface: str):
    """Open the single raw socket used for a whole scan."""
    from .rawsock import packet_socket

    return packet_socket(iface)


def _sniff_frames(iface: str, on_frame, duration: float, stop=None, sock=None) -> None:
    from . import rawsock

    if sock is None:
        rawsock.sniff_frames(iface, on_frame, duration, stop=stop)
    else:
        rawsock.read_frames(sock, duration, on_frame, stop=stop)


MAX_EAPOL_FRAMES = 256
EAPOL_ETHERTYPE = b"\x88\x8e"
LLC_SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00" + EAPOL_ETHERTYPE


def is_eapol_frame(raw: bytes) -> bool:
    """True only for a real 802.11 frame carrying EAPOL.

    A bare ``88 8e`` byte pair also occurs at random inside SSIDs and radiotap
    fields, so it is not enough on its own.
    """
    info = parse_radiotap(raw)
    body = raw[info.length :] if info is not None else raw
    if LLC_SNAP_EAPOL in body:
        return True
    return (
        len(body) >= 24
        and body[0] & 0x0C == 0x08  # data frame
        and EAPOL_ETHERTYPE in body
    )


def sort_by_signal(aps) -> list[AccessPoint]:
    """Strongest signal first; unknown signals last, BSSID breaks ties."""
    return sorted(
        aps,
        key=lambda ap: (ap.signal is None, -(ap.signal or 0), ap.bssid),
    )


CHANNELS_2G = (1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13)
CHANNELS_5G = (36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165)
MIN_CHANNEL_DWELL = 0.25


def _scan_channels(cap: Capability) -> list[int]:
    channels: list[int] = []
    if 2 in cap.bands:
        channels.extend(CHANNELS_2G)
    if 5 in cap.bands:
        channels.extend(CHANNELS_5G)
    return channels


def scan_monitor(
    cap: Capability,
    dwell_s: float,
    on_ap: Callable[[AccessPoint], None] | None = None,
    hop: bool = True,
    stop: Callable[[], bool] | None = None,
    *,
    stream=None,
    channel_setter=None,
    sniffer=None,
    clock=None,
) -> list[AccessPoint]:
    """Sniff beacons for *dwell_s* seconds.

    When *on_ap* is supplied it is called once per newly discovered BSSID, as
    soon as its beacon is seen, so a command can display results live instead
    of waiting for the full dwell time. Channels are hopped when *hop* is set,
    so the dwell time covers more than the current channel. *stop* can end the
    capture early.
    """
    stream = _stream if stream is None else stream
    channel_setter = set_channel if channel_setter is None else channel_setter
    sniffer = _sniff_frames if sniffer is None else sniffer
    clock = time.monotonic if clock is None else clock
    aps: dict[str, AccessPoint] = {}

    def on_frame(raw: bytes) -> None:
        ap = parse_beacon(raw)
        if ap is None or ap.bssid in aps:
            return
        aps[ap.bssid] = ap
        if on_ap is not None:
            on_ap(ap)

    def stopped() -> bool:
        return stop is not None and stop()

    channels = _scan_channels(cap) if hop else []
    if not channels:
        with stream(cap.iface) as sock:
            sniffer(cap.iface, on_frame, dwell_s, stop=stop, sock=sock)
        return sort_by_signal(aps.values())

    deadline = clock() + max(float(dwell_s), 0.0)
    per_channel = max(MIN_CHANNEL_DWELL, dwell_s / (len(channels) * 2))
    with stream(cap.iface) as sock:
        while not stopped() and clock() < deadline:
            for channel in channels:
                if stopped():
                    break
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                try:
                    channel_setter(cap, channel)
                except Exception:
                    pass
                sniffer(
                    cap.iface,
                    on_frame,
                    min(per_channel, remaining),
                    stop=stop,
                    sock=sock,
                )
    return sort_by_signal(aps.values())


def eapol_hunt(cap: Capability, duration: float, sniff=None) -> list[bytes]:
    sniff = _sniff_frames if sniff is None else sniff
    found: list[bytes] = []
    full = threading.Event()

    def on_frame(raw: bytes) -> None:
        if len(found) < MAX_EAPOL_FRAMES and is_eapol_frame(raw):
            found.append(raw)
            if len(found) >= MAX_EAPOL_FRAMES:
                full.set()

    sniff(cap.iface, on_frame, duration, stop=full.is_set)
    return found


def wps_recon(aps: list[AccessPoint]) -> list[AccessPoint]:
    return [ap for ap in aps if ap.wps == "enabled"]
