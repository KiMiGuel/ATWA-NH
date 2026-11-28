from __future__ import annotations

import subprocess
import time

from .models import AccessPoint
from .radio import Capability, IW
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


def scan_managed(iface: str) -> list[AccessPoint]:
    try:
        output = _run_iw(iface).stdout or ""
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
    if len(frame) < 36 or frame[0] & 0x0C != 0 or (frame[0] >> 4) & 0x0F not in (0x08, 0x05):
        return None
    bssid = ":".join(f"{byte:02x}" for byte in frame[10:16])
    capability = int.from_bytes(frame[34:36], "little")
    privacy = bool(capability & 0x10)

    ssid: str | None = None
    channel: int | None = None
    signal: int | None = None
    if info is not None:
        if info.channel is not None:
            channel = _freq_to_channel(info.channel) or info.channel
        signal = info.signal
    wps: str | None = None
    rsn = wpa = False
    offset = 36
    while offset + 2 <= len(frame):
        ie_id, ie_len = frame[offset], frame[offset + 1]
        value = frame[offset + 2 : offset + 2 + ie_len]
        if ie_id == 0:
            ssid = value.decode("utf-8", "replace") if value else None
        elif ie_id == 3 and value and channel is None:
            channel = value[0]
        elif ie_id == 4:
            wps = "enabled"
        elif ie_id == 48:
            rsn = True
        elif ie_id == 221 and value.startswith(b"\x00\x50\xf2\x01"):
            wpa = True
        offset += 2 + ie_len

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


def _sniff_frames(iface: str, on_frame, duration: float) -> None:
    from scapy.sendrecv import sniff

    sniff(iface=iface, prn=lambda packet: on_frame(bytes(packet)), timeout=duration)


def scan_monitor(cap: Capability, dwell_s: float) -> list[AccessPoint]:
    aps: dict[str, AccessPoint] = {}

    def on_frame(raw: bytes) -> None:
        ap = parse_beacon(raw)
        if ap is not None:
            aps[ap.bssid] = ap

    _sniff_frames(cap.iface, on_frame, dwell_s)
    return list(aps.values())


def eapol_hunt(cap: Capability, duration: float) -> list[bytes]:
    found: list[bytes] = []

    def on_frame(raw: bytes) -> None:
        if b"\x88\x8e" in raw:
            found.append(raw)

    _sniff_frames(cap.iface, on_frame, duration)
    return found


def wps_recon(aps: list[AccessPoint]) -> list[AccessPoint]:
    return [ap for ap in aps if ap.wps == "enabled"]
