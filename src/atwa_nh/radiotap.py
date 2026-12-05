from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import dpkt
from dpkt import radiotap


@dataclass(slots=True, frozen=True)
class RadiotapInfo:
    length: int
    flags: int | None = None
    channel: int | None = None
    signal: int | None = None


def parse_radiotap(raw: bytes) -> RadiotapInfo | None:
    """Parse the radiotap fields ATWA-NH needs, or return None if malformed.

    The header is validated here because dpkt accepts headers we must reject
    (wrong version, impossible length). Field decoding itself is delegated to
    ``dpkt.radiotap``.
    """
    if len(raw) < 8 or raw[0] != 0:
        return None
    length = int.from_bytes(raw[2:4], "little")
    if length < 8 or length > len(raw):
        return None

    # Hand dpkt only the radiotap header. If the 802.11 body is included, dpkt
    # tries to decode it too and rejects short/header-only fixtures.
    try:
        rt: Any = radiotap.Radiotap(raw[:length])
    except (dpkt.NeedData, dpkt.UnpackError, dpkt.Error, IndexError, ValueError):
        return None

    flags = rt.flags.val if hasattr(rt, "flags") else None
    channel = rt.channel.freq if hasattr(rt, "channel") else None
    signal = rt.ant_sig.db if hasattr(rt, "ant_sig") else None

    return RadiotapInfo(length=rt.length, flags=flags, channel=channel, signal=signal)
