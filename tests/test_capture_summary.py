import struct
from pathlib import Path

from atwa_nh import capture
from atwa_nh.models import CaptureSummary

ACK = 0x0080
MIC = 0x0100
INSTALL = 0x0040
PAIRWISE = 0x0008

M1 = ACK | PAIRWISE
M2 = MIC | PAIRWISE
M3 = ACK | MIC | INSTALL | PAIRWISE
M4 = MIC | PAIRWISE


def _eapol_key(key_info: int, key_data: bytes = b"") -> bytes:
    body = (
        b"\x02"
        + struct.pack(">H", key_info)
        + struct.pack(">H", 0)
        + b"\x00" * 8
        + b"\x11" * 32
        + b"\x00" * 16
        + b"\x00" * 8
        + b"\x22" * 16
        + struct.pack(">H", len(key_data))
        + key_data
    )
    eapol = b"\x02\x03" + struct.pack(">H", len(body)) + body
    mac = b"\x08\x00\x00\x00" + b"\x11" * 6 + b"\x22" * 6 + b"\x33" * 6 + b"\x00\x00"
    return capture.RADIOTAP_HEADER + mac + b"\xaa\xaa\x03\x00\x00\x00\x00\x00\x88\x8e" + eapol


def _pmkid_rsn_ie() -> bytes:
    value = (
        struct.pack(">H", 1) + b"\x00" * 4  # version + group cipher
        + struct.pack(">H", 1) + b"\x00\x0f\xac\x02"  # pairwise count + suite
        + struct.pack(">H", 1) + b"\x00\x0f\xac\x02"  # AKM count + suite
        + struct.pack(">H", 1) + b"\x33" * 16  # PMKID count + PMKID
    )
    return b"\x30" + bytes([len(value)]) + value


def _write(tmp_path: Path, frames: list[bytes]) -> Path:
    path = tmp_path / "capture.pcap"
    capture._pcap_write(path, frames)
    return path


def test_pcap_uses_radiotap_linktype(tmp_path: Path) -> None:
    path = _write(tmp_path, [])
    linktype = struct.unpack_from("<I", path.read_bytes(), 20)[0]
    assert linktype == 127


def test_summarize_detects_complete_handshake(tmp_path: Path) -> None:
    path = _write(tmp_path, [_eapol_key(info) for info in (M1, M2, M3, M4)])
    summary = capture.summarize_capture(path)
    assert summary.eapol_key_frames == 4
    assert summary.messages == ["M1", "M2", "M3", "M4"]
    assert summary.handshake_complete is True
    assert summary.pmkid is False
    assert "22:22:22:22:22:22" in summary.bssids  # Addr2 of the synthetic MAC header


def test_summarize_detects_pmkid(tmp_path: Path) -> None:
    path = _write(tmp_path, [_eapol_key(M1, _pmkid_rsn_ie())])
    summary = capture.summarize_capture(path)
    assert summary.pmkid is True
    assert summary.handshake_complete is False


def test_summarize_ignores_non_eapol_frames(tmp_path: Path) -> None:
    path = _write(tmp_path, [capture.RADIOTAP_HEADER + b"\x80\x00" + b"\x00" * 30])
    summary = capture.summarize_capture(path)
    assert summary.frames == 1
    assert summary.has_eapol is False


def test_probe_request_has_radiotap_and_ssid_ie() -> None:
    frame = capture.build_probe_request("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", "test")
    assert frame[:8] == capture.RADIOTAP_HEADER
    body = frame[8:]
    assert body[:2] == b"\x40\x00"  # probe request
    assert body[4:10] == bytes.fromhex("aabbccddeeff")
    assert body.endswith(b"\x00\x04test")


def test_injection_test_sends_probes_and_counts_responses(monkeypatch) -> None:
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    sent: list[tuple[str, bytes]] = []
    monkeypatch.setattr(capture, "_send_frame", lambda iface, frame: sent.append((iface, frame)))
    monkeypatch.setattr(capture, "local_mac", lambda iface: "11:22:33:44:55:66")
    probe_response = (
        capture.RADIOTAP_HEADER
        + b"\x50\x00\x00\x00"
        + b"\x11" * 6
        + b"\xaa\xbb\xcc\xdd\xee\xff"
        + b"\xaa\xbb\xcc\xdd\xee\xff"
        + b"\x00\x00"
    )

    def sniff(iface, on_frame, duration, stop=None):
        on_frame(probe_response)

    monkeypatch.setattr(capture, "_sniff_frames", sniff)
    progress: list[str] = []
    result = capture.injection_test(
        cap, count=2, progress_fn=progress.append
    )
    assert len(sent) == 2
    assert sent[0][0] == "wlan1"
    assert result.verified is True
    assert result.replies == 1
    assert "aa:bb:cc:dd:ee:ff" in result.bssids
    assert progress == ["sent 2/2 probe requests"]


def test_injection_test_requires_injection_support() -> None:
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, False)
    try:
        capture.injection_test(cap)
    except capture.InjectionUnsupportedError:
        pass
    else:
        raise AssertionError("injection should be refused on a non-injecting adapter")


def test_unique_path_avoids_overwrite(tmp_path: Path) -> None:
    from atwa_nh.paths import unique_path

    first = tmp_path / "capture.pcap"
    first.write_bytes(b"x")
    second = unique_path(first)
    assert second == tmp_path / "capture_2.pcap"
    assert second.exists() is False
