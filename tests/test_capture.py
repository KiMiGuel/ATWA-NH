from pathlib import Path

import pytest

EAPOL = b"\x00\x11\x22\x33\x44\x55" + b"\x88\x8e" + b"\x01\x00\x00\x00"


def _cap(can_inject: bool):
    from atwa_nh.radio import Capability

    return Capability("wlan1", "phy1", {"monitor"}, {2}, can_inject)


def test_capture_handshake_writes_under_resolved_outdir(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture

    monkeypatch.setattr(capture, "_sniff_frames", lambda iface, on_frame, duration, stop=None: on_frame(EAPOL))
    monkeypatch.setattr(capture, "resolve_outdir", lambda: tmp_path)
    path = capture.capture_handshake(_cap(True), 0.1)
    assert path.parent == tmp_path
    assert path.exists()
    assert path.suffix == ".pcap"


def test_capture_pmkid_writes_under_resolved_outdir(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture

    monkeypatch.setattr(capture, "_sniff_frames", lambda iface, on_frame, duration, stop=None: on_frame(EAPOL))
    monkeypatch.setattr(capture, "resolve_outdir", lambda: tmp_path)
    assert capture.capture_pmkid(_cap(True), 0.1).parent == tmp_path


def test_verify_capture_rejects_truncated_eapol(tmp_path: Path) -> None:
    from atwa_nh.capture import verify_capture

    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"\x88\x8e")
    assert verify_capture(bad) is False


def test_verify_capture_accepts_written_capture(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import capture

    monkeypatch.setattr(capture, "_sniff_frames", lambda iface, on_frame, duration, stop=None: on_frame(EAPOL))
    monkeypatch.setattr(capture, "resolve_outdir", lambda: tmp_path)
    path = capture.capture_handshake(_cap(True), 0.1)
    assert capture.verify_capture(path) is True
    assert capture.verify_capture(str(path)) is True


def test_deauth_raises_when_injection_unsupported(monkeypatch) -> None:
    from atwa_nh import capture

    sent = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame, verbose=0: sent.append(frame))
    with pytest.raises(capture.InjectionUnsupportedError):
        capture.deauth(_cap(False), "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66")
    assert sent == []


def test_deauth_sends_frames_on_selected_adapter(monkeypatch) -> None:
    from atwa_nh import capture

    sent = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame, verbose=0: sent.append((iface, frame)))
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
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame, verbose=0: sent.append(frame))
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
