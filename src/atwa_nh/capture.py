from __future__ import annotations

import struct
import time
from pathlib import Path

from .models import InjectionResult
from .paths import resolve_outdir
from .radio import Capability
from .scan import _sniff_frames, is_eapol_frame

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_IEEE802_11 = 105
PCAP_HEADER_SIZE = 24
CAPTURE_PREFIXES = ("handshake-", "pmkid-")


class InjectionUnsupportedError(RuntimeError):
    """The selected adapter cannot inject frames."""


def _pcap_write(path: Path, frames: list[bytes]) -> None:
    with path.open("wb") as handle:
        handle.write(
            struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_IEEE802_11)
        )
        for raw in frames:
            now = time.time()
            seconds = int(now)
            microseconds = int((now - seconds) * 1_000_000)
            handle.write(struct.pack("<IIII", seconds, microseconds, len(raw), len(raw)))
            handle.write(raw)


def _pcap_frames(data: bytes):
    if len(data) < PCAP_HEADER_SIZE or struct.unpack_from("<I", data, 0)[0] != PCAP_MAGIC:
        return
    offset = PCAP_HEADER_SIZE
    while offset + 16 <= len(data):
        _, _, included, _ = struct.unpack_from("<IIII", data, offset)
        offset += 16
        if included <= 0 or offset + included > len(data):
            return
        yield data[offset : offset + included]
        offset += included


def pcap_has_eapol(data: bytes) -> bool:
    return any(is_eapol_frame(frame) for frame in _pcap_frames(data))


def verify_capture(path: Path | str) -> bool:
    return pcap_has_eapol(Path(path).read_bytes())


def prune_empty_captures(directory: Path | str | None = None) -> int:
    """Remove handshake/PMKID pcaps with no usable EAPOL frames."""
    root = Path(directory) if directory is not None else resolve_outdir()
    removed = 0
    if not root.is_dir():
        return removed
    for path in root.glob("*.pcap"):
        if not path.name.startswith(CAPTURE_PREFIXES):
            continue
        try:
            if not pcap_has_eapol(path.read_bytes()):
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def _capture_eapol(cap: Capability, duration: float, prefix: str) -> Path | None:
    frames: list[bytes] = []

    def on_frame(raw: bytes) -> None:
        if is_eapol_frame(raw):
            frames.append(raw)

    _sniff_frames(cap.iface, on_frame, duration)
    if not frames:
        return None
    path = resolve_outdir() / f"{prefix}-{cap.iface}-{int(time.time())}.pcap"
    _pcap_write(path, frames)
    return path


def capture_handshake(cap: Capability, duration: float) -> Path | None:
    return _capture_eapol(cap, duration, "handshake")


def capture_pmkid(cap: Capability, duration: float) -> Path | None:
    return _capture_eapol(cap, duration, "pmkid")


def build_deauth(bssid: str, client: str) -> bytes:
    bssid_bytes = bytes.fromhex(bssid.replace(":", ""))
    client_bytes = bytes.fromhex(client.replace(":", ""))
    reason_disassoc_inactivity = b"\x03\x00"
    return (
        b"\xc0\x00\x00\x00"
        + client_bytes
        + bssid_bytes
        + bssid_bytes
        + b"\x00\x00"
        + reason_disassoc_inactivity
    )


def _send_frame(iface: str, frame: bytes) -> None:
    from .rawsock import send_frame

    send_frame(iface, frame)


def deauth(cap: Capability, bssid: str, client: str, count: int = 1) -> InjectionResult:
    if not cap.can_inject:
        raise InjectionUnsupportedError(f"{cap.iface} cannot inject frames")
    frame = build_deauth(bssid, client)
    for _ in range(count):
        _send_frame(cap.iface, frame)
    return InjectionResult(sent=count)
