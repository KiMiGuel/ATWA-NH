from __future__ import annotations

import re
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable

import dpkt
from dpkt import ieee80211

from .models import AccessPoint
from .radio import IW, Capability, set_channel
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
    if len(frame) < 24:
        return None
    # Fast path: check the 802.11 frame control field before constructing a
    # dpkt object.  We only care about management frames (type 0) that are
    # beacons (subtype 0x08) or probe responses (subtype 0x05).  Data, control
    # and other management frames are rejected here, avoiding the dpkt parse
    # cost on every frame under busy traffic.
    fc = frame[0] | (frame[1] << 8)
    if (fc >> 2) & 0x3 != 0:  # not a management frame
        return None
    if (fc >> 4) & 0xF not in (0x08, 0x05):  # not beacon or probe response
        return None
    try:
        # dpkt stops its IE loop when exactly four bytes remain, which hides a
        # final RSN/WPA IE on short frames. A small pad keeps it visible.
        dot = ieee80211.IEEE80211(frame + b"\x00" * 4)
    except (dpkt.NeedData, dpkt.UnpackError, dpkt.Error, IndexError, struct.error, ValueError):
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


def _is_unicast_mac(mac: str) -> bool:
    """True if the MAC is unicast (not broadcast/multicast)."""
    try:
        first_byte = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return first_byte % 2 == 0 and mac != "ff:ff:ff:ff:ff:ff"


def parse_data_clients(raw: bytes) -> tuple[str, set[str]] | None:
    """Extract ``(bssid, {client_macs})`` from an 802.11 data frame.

    Looks at data frames (type 2) and treats Addr3 as the BSSID.  Any
    unicast, non-broadcast MAC in Addr1 or Addr2 that is not the BSSID
    itself is reported as an associated client.  This catches most
    infrastructure-mode client<->AP traffic.
    """
    body = _strip_radiotap(raw)
    if len(body) < 24:
        return None
    fc = body[0] | (body[1] << 8)
    if (fc >> 2) & 0x3 != 2:  # not a data frame
        return None
    addr1 = ":".join(f"{b:02x}" for b in body[4:10])
    addr2 = ":".join(f"{b:02x}" for b in body[10:16])
    addr3 = ":".join(f"{b:02x}" for b in body[16:22])
    if not _is_unicast_mac(addr3):
        return None
    clients: set[str] = set()
    for mac in (addr1, addr2):
        if _is_unicast_mac(mac) and mac != addr3:
            clients.add(mac)
    return addr3, clients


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
_LLC_SNAP_EAPOL_KEY = b"\xaa\xaa\x03\x00\x00\x00\x00\x00" + EAPOL_ETHERTYPE


def is_eapol_frame(raw: bytes) -> bool:
    """True only for a data frame carrying EAPOL at the LLC/SNAP offset.

    A bare ``88 8e`` pair also occurs at random inside SSIDs, radiotap fields
    and payloads, so searching the whole body produces false positives.
    """
    info = parse_radiotap(raw)
    body = raw[info.length :] if info is not None else raw
    if len(body) < 32:
        return False
    fc = body[0] | (body[1] << 8)
    if (fc >> 2) & 0x3 != 2:  # 802.11 data frame
        return False
    # QoS data carries a 2-byte QoS field before the LLC/SNAP header.
    offset = 26 if (fc >> 4) & 0x8 else 24
    return (
        body[offset : offset + len(LLC_SNAP_EAPOL)] == LLC_SNAP_EAPOL
        or body[offset : offset + len(_LLC_SNAP_EAPOL_KEY)] == _LLC_SNAP_EAPOL_KEY
    )


def _station_label(mac: bytes) -> str:
    """Describe a MAC, or ``n/a`` for multicast/broadcast/unspecified addresses."""
    if len(mac) != 6 or not any(mac) or mac[0] & 1:
        return "n/a"
    return ":".join(f"{byte:02x}" for byte in mac)


def sort_by_signal(aps) -> list[AccessPoint]:
    """Strongest signal first; unknown signals last, BSSID breaks ties."""
    return sorted(
        aps,
        key=lambda ap: (ap.signal is None, -(ap.signal or 0), ap.bssid),
    )


CHANNELS_2G: tuple[int, ...] = (1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13)
CHANNELS_5G: tuple[int, ...] = (36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165)
MIN_CHANNEL_DWELL = 0.25

_CHANNEL_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def parse_channel_range(value: str) -> list[int]:
    """Parse a channel spec like ``'1,6,11'`` or ``'1-7,11'`` into a channel list.

    Raises :class:`ValueError` on malformed input so the CLI can surface a
    clear error instead of silently scanning nothing.
    """
    value = value.strip()
    if not value:
        raise ValueError(f"invalid channel spec: {value!r}")
    channels: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        match = _CHANNEL_RANGE_RE.match(part)
        if not match:
            raise ValueError(f"invalid channel spec: {value!r}")
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else start
        if start < 1 or end > 165 or start > end:
            raise ValueError(f"invalid channel range: {part!r}")
        channels.extend(range(start, end + 1))
    # Dedupe while preserving order.
    seen: set[int] = set()
    result: list[int] = []
    for ch in channels:
        if ch not in seen:
            seen.add(ch)
            result.append(ch)
    return result


def channels_for_band(band: str) -> list[int]:
    """Return channels for a band: ``'2.4GHz'``, ``'5GHz'``, or ``'Both'``."""
    if band == "2.4GHz":
        return list(CHANNELS_2G)
    if band == "5GHz":
        return list(CHANNELS_5G)
    if band == "Both":
        return list(CHANNELS_2G) + list(CHANNELS_5G)
    raise ValueError(f"invalid band: {band!r}")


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
    channels: list[int] | None = None,
    verbose: int = 0,
) -> tuple[list[AccessPoint], list[int]]:
    """Sniff beacons for *dwell_s* seconds.

    Returns ``(aps, blocked)`` where ``blocked`` are channels the adapter
    could not be tuned to (regulatory domain blocks them). Channels are
    hopped when *hop* is set, so the dwell time covers more than the current
    channel. *stop* can end the capture early.
    """
    aps: dict[str, AccessPoint] = {}
    blocked: list[int] = []

    def on_frame(raw: bytes) -> None:
        ap = parse_beacon(raw)
        if ap is not None:
            if ap.bssid in aps:
                # Update signal/last_seen for a re-seen AP.
                existing = aps[ap.bssid]
                if ap.signal is not None:
                    existing.signal = ap.signal
                existing.last_seen = ap.last_seen
                existing.beacon_count += 1
            else:
                aps[ap.bssid] = ap
                if on_ap is not None:
                    on_ap(ap)
            if verbose >= 2:
                body = _strip_radiotap(raw)
                if len(body) >= 24:
                    signal = "?"
                    info = parse_radiotap(raw)
                    if info is not None and info.signal is not None:
                        signal = str(info.signal)
                    print(
                        f"[verbose] beacon  bssid={ap.bssid}  ch={ap.channel}  "
                        f"signal={signal} dBm  ssid={ap.ssid or '<hidden>'}",
                        file=sys.stderr,
                        flush=True,
                    )
        # Always check data frames for associated clients, even on non-beacon
        # frames, so clients are recorded for APs we already know about.
        result = parse_data_clients(raw)
        if result is not None:
            bssid, clients = result
            if bssid in aps:
                for client in clients:
                    aps[bssid].clients.add(client)

    def stopped() -> bool:
        return stop is not None and stop()

    if channels is None:
        channels = _scan_channels(cap) if hop else []
    if not channels:
        if verbose >= 1:
            print(
                f"[verbose] single-channel scan on {cap.iface} "
                f"({dwell_s:g}s, no hopping)",
                file=sys.stderr,
                flush=True,
            )
        _sniff_frames(cap.iface, on_frame, dwell_s, stop=stop)
        return sort_by_signal(aps.values()), blocked

    deadline = time.monotonic() + max(float(dwell_s), 0.0)
    per_channel = max(MIN_CHANNEL_DWELL, dwell_s / (len(channels) * 2))
    while not stopped() and time.monotonic() < deadline:
        for channel in channels:
            if stopped():
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                hop_start = time.monotonic()
                set_channel(cap, channel)
                hop_ms = (time.monotonic() - hop_start) * 1000
            except Exception:
                if channel not in blocked:
                    blocked.append(channel)
                if verbose >= 2:
                    print(
                        f"[verbose] cannot tune to channel {channel} (blocked)",
                        file=sys.stderr,
                        flush=True,
                    )
                continue
            if verbose >= 2:
                print(
                    f"[verbose] channel {channel} tuned in {hop_ms:.0f}ms "
                    f"({min(per_channel, remaining):.2f}s dwell)",
                    file=sys.stderr,
                    flush=True,
                )
            if verbose >= 1:
                print(
                    f"[verbose] hopping to channel {channel} "
                    f"({min(per_channel, remaining):.2f}s dwell)",
                    file=sys.stderr,
                    flush=True,
                )
            _sniff_frames(cap.iface, on_frame, min(per_channel, remaining), stop=stop)
    return sort_by_signal(aps.values()), blocked


def eapol_hunt(cap: Capability, duration: float, verbose: int = 0, sniff=None) -> list[bytes]:
    sniff = _sniff_frames if sniff is None else sniff
    found: list[bytes] = []
    full = threading.Event()

    def on_frame(raw: bytes) -> None:
        if len(found) >= MAX_EAPOL_FRAMES or not is_eapol_frame(raw):
            return
        found.append(raw)
        if len(found) >= MAX_EAPOL_FRAMES:
            full.set()
        if verbose >= 2:
            body = _strip_radiotap(raw)
            if len(body) >= 24:
                sta = _station_label(body[4:10])
                ap = _station_label(body[10:16])
                print(
                    f"[verbose] EAPOL frame  sta={sta}  ap={ap}  ({len(raw)} bytes)",
                    file=sys.stderr,
                    flush=True,
                )
                if verbose >= 3:
                    print(f"[verbose] raw: {raw.hex()}", file=sys.stderr, flush=True)

    sniff(cap.iface, on_frame, duration, stop=full.is_set)
    return found


def wps_recon(aps: list[AccessPoint]) -> list[AccessPoint]:
    return [ap for ap in aps if ap.wps == "enabled"]
