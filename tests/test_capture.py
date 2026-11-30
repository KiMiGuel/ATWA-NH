import struct
from pathlib import Path

import pytest

from atwa_nh.scan import LLC_SNAP_EAPOL

EAPOL = b"\x00\x11\x22\x33\x44\x55" + LLC_SNAP_EAPOL + b"\x01\x00\x00\x00"


def _sniff_with(*frames):
    """A sniffer double that emits fixed frames without touching the network."""

    def sniff(iface, on_frame, duration, stop=None):
        for frame in frames:
            on_frame(frame)

    return sniff


def _cap(can_inject: bool):
    from atwa_nh.radio import Capability

    return Capability("wlan1", "phy1", {"monitor"}, {2}, can_inject)


def test_capture_handshake_writes_under_resolved_outdir(tmp_path: Path) -> None:
    from atwa_nh import capture

    path = capture.capture_handshake(
        _cap(True), 0.1, sniff=_sniff_with(EAPOL), outdir=tmp_path
    )
    assert path.parent == tmp_path
    assert path.exists()
    assert path.suffix == ".pcap"


def test_capture_pmkid_writes_under_resolved_outdir(tmp_path: Path) -> None:
    from atwa_nh import capture

    path = capture.capture_pmkid(
        _cap(True), 0.1, sniff=_sniff_with(EAPOL), outdir=tmp_path
    )
    assert path.parent == tmp_path


def test_capture_handshake_sends_deauth_when_trigger_requested(tmp_path: Path) -> None:
    from atwa_nh import capture

    sent: list[tuple[str, bytes]] = []

    def fake_sniff(iface, on_frame, duration, stop=None):
        on_frame(EAPOL)

    def fake_send(iface, frame):
        sent.append((iface, frame))

    path = capture.capture_handshake(
        _cap(True),
        0.1,
        bssid="aa:bb:cc:dd:ee:01",
        client="11:22:33:44:55:66",
        count=2,
        sniff=fake_sniff,
        send=fake_send,
        outdir=tmp_path,
    )

    assert path is not None and path.exists()
    assert len(sent) == 2
    assert all(iface == "wlan1" for iface, _ in sent)
    assert sent[0][1][:4] == b"\xc0\x00\x00\x00"


def test_build_deauth_rejects_malformed_mac_with_clear_message() -> None:
    from atwa_nh.capture import build_deauth

    with pytest.raises(ValueError, match="invalid MAC address: 'zz:gg'"):
        build_deauth("zz:gg", "11:22:33:44:55:66")
    with pytest.raises(ValueError, match="invalid MAC address: 'aabb'"):
        build_deauth("aabb", "11:22:33:44:55:66")


def test_capture_handshake_bounds_retained_frames(tmp_path: Path) -> None:
    from atwa_nh import capture

    def fake_sniff(iface, on_frame, duration, stop=None):
        for _ in range(1000):
            if stop is not None and stop():
                break
            on_frame(EAPOL)

    path = capture.capture_handshake(
        _cap(True),
        0.1,
        sniff=fake_sniff,
        outdir=tmp_path,
    )

    assert path is not None
    retained = list(capture._pcap_frames(path.read_bytes()))
    assert len(retained) == capture.MAX_EAPOL_FRAMES


def test_capture_handshake_rejects_trigger_without_injection() -> None:
    from atwa_nh import capture

    def unexpected(*args, **kwargs):
        raise AssertionError("sniffing must not start when the trigger is invalid")

    with pytest.raises(capture.InjectionUnsupportedError):
        capture.capture_handshake(
            _cap(False), 0.1, bssid="aa:bb:cc:dd:ee:01", sniff=unexpected
        )


def test_verify_capture_rejects_truncated_eapol(tmp_path: Path) -> None:
    from atwa_nh.capture import verify_capture

    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"\x88\x8e")
    assert verify_capture(bad) is False


def test_verify_capture_accepts_written_capture(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture

    path = capture.capture_handshake(
        _cap(True), 0.1, sniff=_sniff_with(EAPOL), outdir=tmp_path
    )
    assert capture.verify_capture(path) is True
    assert capture.verify_capture(str(path)) is True


def test_verify_capture_streams_large_files(tmp_path: Path) -> None:
    import tracemalloc

    from atwa_nh.capture import verify_capture

    path = tmp_path / "large.pcap"
    record = struct.pack("<IIII", 0, 0, 1500, 1500) + b"\x00" * 1500
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105))
        for _ in range(5000):
            handle.write(record)

    tracemalloc.start()
    result = verify_capture(path)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert result is False
    assert path.stat().st_size > 7 * 1024 * 1024
    assert peak < 512 * 1024


def test_verify_capture_rejects_beacon_with_eapol_bytes_in_ssid(tmp_path: Path) -> None:
    from atwa_nh.capture import verify_capture

    # A beacon whose SSID happens to contain 88 8e must not count as EAPOL.
    frame = b"\x80\x00\x00\x00" + b"\x00" * 30 + b"\x88\x8e" + b"\x00" * 20
    path = tmp_path / "beacon.pcap"
    path.write_bytes(
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
        + struct.pack("<IIII", 0, 0, len(frame), len(frame))
        + frame
    )
    assert verify_capture(path) is False


def test_capture_skips_writing_when_no_eapol(tmp_path: Path) -> None:
    from atwa_nh import capture
    from tests.test_scan import beacon_bytes

    assert capture.capture_handshake(
        _cap(True), 0.1, sniff=_sniff_with(beacon_bytes()), outdir=tmp_path
    ) is None
    assert list(tmp_path.glob("*.pcap")) == []


def test_prune_empty_captures_removes_unusable_files(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture
    from atwa_nh.scan import LLC_SNAP_EAPOL

    magic = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    (tmp_path / "handshake-empty.pcap").write_bytes(magic)
    (tmp_path / "pmkid-beacon.pcap").write_bytes(
        magic + struct.pack("<IIII", 0, 0, 4, 4) + b"\x88\x8e\x00\x00"
    )
    good = b"\x00" * 12 + LLC_SNAP_EAPOL + b"\x01"
    good_path = tmp_path / "handshake-good.pcap"
    good_path.write_bytes(magic + struct.pack("<IIII", 0, 0, len(good), len(good)) + good)
    other = tmp_path / "test-eapol.pcap"
    other.write_bytes(magic)

    monkeypatch.setattr(capture, "resolve_outdir", lambda: tmp_path)
    assert capture.prune_empty_captures() == 2
    assert good_path.exists() and other.exists()
    assert not (tmp_path / "handshake-empty.pcap").exists()
    assert not (tmp_path / "pmkid-beacon.pcap").exists()


def test_deauth_raises_when_injection_unsupported(monkeypatch) -> None:
    from atwa_nh import capture

    sent = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame: sent.append(frame))
    with pytest.raises(capture.InjectionUnsupportedError):
        capture.deauth(_cap(False), "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66")
    assert sent == []


def test_deauth_sends_frames_on_selected_adapter(monkeypatch) -> None:
    from atwa_nh import capture

    sent = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame: sent.append((iface, frame)))
    capture.deauth(_cap(True), "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", count=2)
    assert len(sent) == 2
    assert all(iface == "wlan1" for iface, _ in sent)
    frame = sent[0][1]
    assert len(frame) == 26
    assert frame[:2] == b"\xc0\x00"
    assert frame[4:10] == b"\x11\x22\x33\x44\x55\x66"  # Addr1 = client/broadcast
    assert frame[10:16] == b"\xaa\xbb\xcc\xdd\xee\xff"  # Addr2 = AP BSSID
    assert frame[16:22] == b"\xaa\xbb\xcc\xdd\xee\xff"  # Addr3 = AP BSSID
    assert frame[24:26] == b"\x03\x00"  # reason: disassociation due to inactivity


def test_capture_retains_radiotap_before_writing(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture

    radiotap = b"\x00\x00\x08\x00\x00\x00\x00\x00"
    monkeypatch.setattr(
        capture,
        "_sniff_frames",
        lambda iface, on_frame, duration, stop=None: on_frame(radiotap + EAPOL),
    )
    monkeypatch.setattr(capture, "resolve_outdir", lambda: tmp_path)
    path = capture.capture_handshake(_cap(True), 0.1)
    data = path.read_bytes()
    assert data[24 + 16 : 24 + 16 + len(radiotap)] == radiotap
    assert data[24 + 16 + len(radiotap) : 24 + 16 + len(radiotap) + 2] == EAPOL[:2]


def test_deauth_returns_fail_closed_result(monkeypatch) -> None:
    from atwa_nh import capture

    sent: list[bytes] = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame: sent.append(frame))
    result = capture.deauth(_cap(True), "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66")
    assert result.sent == 1
    assert result.verified is False
    assert "unverified" in result.evidence.lower()


def test_deauth_handler_forwards_to_capture_api(monkeypatch, capsys) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import active as command
    from atwa_nh.models import InjectionResult

    cap = _cap(True)
    seen: dict[str, object] = {}
    result = InjectionResult(sent=2, verified=False, evidence="unverified: syscall acceptance only")
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)
    def fake_send(*args):
        seen["args"] = args
        return result

    monkeypatch.setattr(command, "send_deauth", fake_send)
    args = build_parser().parse_args(
        ["deauth", "--bssid", "aa:bb:cc:dd:ee:ff", "--client", "11:22:33:44:55:66", "--count", "2"]
    )
    assert command.deauth(args) == 0
    assert seen["args"][1:] == ("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", 2)
    output = capsys.readouterr().out.lower()
    assert "unverified" in output
