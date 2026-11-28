from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class RadiotapInfo:
    length: int
    flags: int | None = None
    channel: int | None = None
    signal: int | None = None


def _align(offset: int, alignment: int) -> int:
    return (offset + alignment - 1) // alignment * alignment


def parse_radiotap(raw: bytes) -> RadiotapInfo | None:
    """Parse the radiotap fields ATWA-NH needs, or return None if malformed."""
    if len(raw) < 8 or raw[0] != 0:
        return None
    length = int.from_bytes(raw[2:4], "little")
    if length < 8 or length > len(raw):
        return None

    words: list[int] = []
    offset = 4
    while True:
        if offset + 4 > length:
            return None
        word = int.from_bytes(raw[offset : offset + 4], "little")
        words.append(word)
        offset += 4
        if not word & 0x80000000:
            break
        if len(words) >= 8:
            return None

    def present(bit: int) -> bool:
        index, shift = divmod(bit, 32)
        return index < len(words) and bool(words[index] & (1 << shift))

    if present(0):  # TSFT, u64 aligned to 8
        offset = _align(offset, 8)
        if offset + 8 > length:
            return None
        offset += 8

    flags: int | None = None
    if present(1):  # Flags
        if offset + 1 > length:
            return None
        flags = raw[offset]
        offset += 1

    if present(2):  # Rate
        if offset + 1 > length:
            return None
        offset += 1

    channel: int | None = None
    if present(3):  # Channel: frequency u16 + flags u16, aligned to 2
        offset = _align(offset, 2)
        if offset + 4 > length:
            return None
        channel = int.from_bytes(raw[offset : offset + 2], "little")
        offset += 4

    if present(4):  # FHSS: u16 + u8
        if offset + 3 > length:
            return None
        offset += 3

    signal: int | None = None
    if present(5):  # Signal, signed dBm
        if offset + 1 > length:
            return None
        signal = int.from_bytes(raw[offset : offset + 1], "little", signed=True)
        offset += 1

    if present(6):  # Noise
        if offset + 1 > length:
            return None
        offset += 1

    return RadiotapInfo(length=length, flags=flags, channel=channel, signal=signal)
