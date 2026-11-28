import struct


def _header(presence: list[int], payload: bytes, version: int = 0, length: int | None = None) -> bytes:
    words = b"".join(struct.pack("<I", word) for word in presence)
    total = 4 + len(words) + len(payload)
    return struct.pack("<BBH", version, 0, total if length is None else length) + words + payload


def test_parse_radiotap_reads_flags_channel_and_signal() -> None:
    from atwa_nh.radiotap import parse_radiotap

    # bits 1 (flags), 3 (channel), 5 (signal) => 0x2a
    payload = struct.pack("<B", 0x10) + b"\x00" + struct.pack("<HH", 2412, 0) + struct.pack("<b", -55)
    info = parse_radiotap(_header([0x2A], payload))
    assert info is not None
    assert info.length == 4 + 4 + len(payload)
    assert info.flags == 0x10
    assert info.channel == 2412
    assert info.signal == -55


def test_parse_radiotap_walks_extended_presence_word() -> None:
    from atwa_nh.radiotap import parse_radiotap

    # bit 31 chains a second presence word; flags live in the first word.
    presence = [0x80000002, 0x00000000]
    info = parse_radiotap(_header(presence, struct.pack("<B", 0x00)))
    assert info is not None
    assert info.flags == 0x00
    assert info.channel is None


def test_parse_radiotap_rejects_invalid_headers() -> None:
    from atwa_nh.radiotap import parse_radiotap

    assert parse_radiotap(b"") is None
    assert parse_radiotap(b"\x00\x00\x08") is None
    assert parse_radiotap(_header([0x00], b"", version=1)) is None
    assert parse_radiotap(_header([0x00], b"", length=4)) is None
    assert parse_radiotap(_header([0x00], b"", length=99)) is None
    # bit 31 set with no following word
    assert parse_radiotap(_header([0x80000000], b"")) is None


def test_parse_radiotap_returns_none_for_plain_80211_frame() -> None:
    from atwa_nh.radiotap import parse_radiotap

    frame = b"\x80\x00\x00\x00" + b"\x00" * 40
    assert parse_radiotap(frame) is None
