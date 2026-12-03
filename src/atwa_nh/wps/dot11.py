"""802.11 management-frame builders/parsers for in-house association.

Pure byte-level helpers (no I/O) so they are unit-testable. The transport
prepends a radiotap header on TX and strips it on RX.

Frame control byte 0 = (subtype<<4)|(type<<2)|version. We use:
- Management (type 0): Auth (subtype 11 -> 0xB0), Assoc-Req (subtype 0 -> 0x00),
  Assoc-Resp (subtype 1 -> 0x10), Probe-Resp (subtype 5 -> 0x50),
  Beacon (subtype 8 -> 0x80), Deauth (subtype 12 -> 0xC0).
"""

from __future__ import annotations

import struct

_WFA_WPS_OUI = b"\x00\x50\xf2\x04"


def radiotap_tx() -> bytes:
    """Minimal radiotap header for injection (no fields)."""
    return b"\x00\x00\x08\x00\x00\x00\x00\x00"


def strip_radiotap(frame: bytes) -> bytes:
    """Strip the radiotap header using its little-endian length field."""
    if len(frame) < 4:
        return frame
    rt_len = struct.unpack_from("<H", frame, 2)[0]
    if rt_len < 4 or rt_len > len(frame):
        return frame
    return frame[rt_len:]


def _seq_ctl(seq: int) -> bytes:
    """Sequence Control: fragment 0, sequence number in the high 12 bits."""
    return struct.pack("<H", (seq & 0x0FFF) << 4)


def _mac_header(subtype_type: int, flags: int, a1: bytes, a2: bytes, a3: bytes, seq: int) -> bytes:
    return (
        bytes([subtype_type, flags])
        + b"\x00\x00"  # Duration
        + a1
        + a2
        + a3
        + _seq_ctl(seq)
    )


def build_auth_request(bssid: bytes, sta: bytes, seq: int = 0) -> bytes:
    """Open-system Authentication request (no radiotap)."""
    hdr = _mac_header(0xB0, 0x00, bssid, sta, bssid, seq)
    body = struct.pack("<HHH", 0, 1, 0)  # algo=open, auth-seq=1, status=0
    return hdr + body


def _ie(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def build_assoc_request(bssid: bytes, sta: bytes, ssid: str, seq: int = 1) -> bytes:
    """Association request advertising WPS (no radiotap)."""
    hdr = _mac_header(0x00, 0x00, bssid, sta, bssid, seq)
    capability = struct.pack("<H", 0x0411)  # ESS + Privacy + ShortSlot
    listen_interval = struct.pack("<H", 0x000A)
    ssid_ie = _ie(0, ssid.encode("utf-8"))
    rates_ie = _ie(1, bytes([0x82, 0x84, 0x8B, 0x96, 0x24, 0x30, 0x48, 0x6C]))
    ext_rates_ie = _ie(50, bytes([0x0C, 0x12, 0x18, 0x60]))
    # Minimal WPS IE: version(0x104A=1) is enough to mark us WPS-capable.
    wps_attrs = struct.pack("!HHB", 0x104A, 1, 0x10)
    wps_ie = _ie(221, _WFA_WPS_OUI + wps_attrs)
    return hdr + capability + listen_interval + ssid_ie + rates_ie + ext_rates_ie + wps_ie


def parse_mgmt(frame: bytes) -> dict | None:
    """Parse a radiotap-stripped 802.11 management frame.

    Returns {type, subtype, flags, addr1, addr2, addr3, status} or None if it
    is not a management frame / too short. ``status`` is the auth/assoc status
    code when present, else None.
    """
    if len(frame) < 24:
        return None
    fc0 = frame[0]
    ftype = (fc0 >> 2) & 0x3
    subtype = (fc0 >> 4) & 0xF
    if ftype != 0:  # management only
        return None
    info: dict = {
        "type": ftype,
        "subtype": subtype,
        "flags": frame[1],
        "addr1": frame[4:10],
        "addr2": frame[10:16],
        "addr3": frame[16:22],
        "status": None,
    }
    body = frame[24:]
    if subtype == 11 and len(body) >= 6:  # Auth: algo(2) seq(2) status(2)
        info["status"] = struct.unpack_from("<H", body, 4)[0]
    elif subtype == 1 and len(body) >= 4:  # Assoc-Resp: cap(2) status(2) aid(2)
        info["status"] = struct.unpack_from("<H", body, 2)[0]
    return info
