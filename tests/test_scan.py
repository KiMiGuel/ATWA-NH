import struct

IW_SCAN_OUTPUT = """BSS 6e:1f:20:75:bb:7b(on wlan0)
\tfreq: 2412
\tsignal: -54.00 dBm
SSID: Totalplay-CAAF
\tcapability: ESS Privacy ShortPreamble (0x0431)
\tRSN:     * Version: 1
BSS 44:94:fc:e8:6f:42(on wlan0)
\tfreq: 2462
\tsignal: -70.00 dBm
SSID: \\x00\\x01hidden
\tcapability: ESS (0x0421)
BSS aa:bb:cc:dd:ee:ff(on wlan0)
\tfreq: 5180
\tsignal: -60.00 dBm
SSID: NETGEAR79-5G
\tcapability: ESS Privacy
\tWPA:  * Version: 1
"""


def beacon_bytes(ssid=b"TestAP", channel=6, privacy=True, wps=False) -> bytes:
    header = b"\x80\x00\x00\x00" + b"\xff" * 6 + b"\x00\x11\x22\x33\x44\x55" * 2 + b"\x00\x00"
    capability = b"\x31\x04" if privacy else b"\x21\x04"
    fixed = b"\x00" * 8 + b"\x64\x00" + capability
    ies = bytes([0, len(ssid)]) + ssid + bytes([3, 1, channel])
    if wps:
        ies += bytes([4, 3, 0x00, 0x01, 0x02])
    if privacy:
        ies += bytes([48, 2, 0x01, 0x00])
    return header + fixed + ies


def test_scan_managed_parses_iw_output(monkeypatch) -> None:
    from atwa_nh import scan

    class Result:
        stdout = IW_SCAN_OUTPUT

    monkeypatch.setattr(scan, "_run_iw", lambda iface: Result())
    aps = scan.scan_managed("wlan0")
    assert len(aps) == 3
    assert aps[0].ssid == "Totalplay-CAAF"
    assert aps[0].channel == 1
    assert aps[0].security == "WPA2"
    assert aps[0].signal == -54
    assert aps[1].ssid is None
    assert aps[2].ssid == "NETGEAR79-5G"
    assert aps[2].channel == 36
    assert aps[2].security == "WPA"


def test_parse_beacon_extracts_ssid_channel_and_wps() -> None:
    from atwa_nh.scan import parse_beacon

    ap = parse_beacon(beacon_bytes(wps=True))
    assert ap is not None
    assert ap.ssid == "TestAP"
    assert ap.channel == 6
    assert ap.security == "WPA2"
    assert ap.wps == "enabled"


def test_parse_beacon_prefers_radiotap_channel_and_signal() -> None:
    from atwa_nh.scan import parse_beacon

    payload = struct.pack("<B", 0x00) + b"\x00" + struct.pack("<HH", 5180, 0) + struct.pack("<b", -42)
    words = struct.pack("<I", 0x2A)
    radiotap = struct.pack("<BBH", 0, 0, 4 + len(words) + len(payload)) + words + payload
    ap = parse_beacon(radiotap + beacon_bytes(channel=6))
    assert ap is not None
    assert ap.channel == 36
    assert ap.signal == -42


def test_scan_monitor_feeds_frames_through_sniffer(monkeypatch) -> None:
    from atwa_nh import scan

    raw = beacon_bytes()
    monkeypatch.setattr(
        scan,
        "_sniff_frames",
        lambda iface, on_frame, duration: on_frame(raw),
    )
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    aps = scan.scan_monitor(cap, 0.1)
    assert [ap.ssid for ap in aps] == ["TestAP"]


def test_eapol_hunt_detects_eapol_frames(monkeypatch) -> None:
    from atwa_nh import scan

    eapol = b"\x00\x11\x22\x33\x44\x55" + b"\x88\x8e" + b"\x01\x00"
    monkeypatch.setattr(
        scan,
        "_sniff_frames",
        lambda iface, on_frame, duration: on_frame(eapol),
    )
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    assert scan.eapol_hunt(cap, 0.1) == [eapol]


def test_wps_recon_filters_wps_enabled() -> None:
    from atwa_nh.models import AccessPoint
    from atwa_nh.scan import wps_recon

    enabled = AccessPoint(bssid="aa:bb:cc:dd:ee:01", wps="enabled")
    plain = AccessPoint(bssid="aa:bb:cc:dd:ee:02")
    assert wps_recon([enabled, plain]) == [enabled]


def test_parse_beacon_rejects_qos_data_frame() -> None:
    from atwa_nh.scan import parse_beacon

    qos = bytearray(beacon_bytes())
    qos[0] = 0x88  # type=data (0x08), subtype=8 (QoS data)
    assert parse_beacon(bytes(qos)) is None


def test_eapol_hunt_handler_uses_requested_duration(monkeypatch) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import recon as command
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    seen: dict[str, object] = {}
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)
    def fake_hunt(selected, duration):
        seen["duration"] = duration
        return []

    monkeypatch.setattr(command, "hunt_eapol", fake_hunt)
    args = build_parser().parse_args(["eapol-hunt", "--duration", "3"])
    assert command.eapol_hunt(args) == 0
    assert seen["duration"] == 3.0


def test_scan_command_accepts_managed_flag() -> None:
    from atwa_nh.cli import build_parser

    assert build_parser().parse_args(["scan", "--managed"]).managed is True


def test_scan_handler_uses_managed_scan_when_requested(monkeypatch) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import scan as command
    from atwa_nh.models import AccessPoint
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)
    monkeypatch.setattr(
        command,
        "scan_managed",
        lambda iface: [AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="ManagedAP")],
    )

    def unexpected(*args, **kwargs):
        pytest.fail("monitor scan should not run with --managed")

    monkeypatch.setattr(command, "scan_monitor", unexpected)
    assert command.main(build_parser().parse_args(["scan", "--managed"])) == 0


def test_scan_handler_auto_selects_managed_for_managed_interface(monkeypatch) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import scan as command
    from atwa_nh.models import AccessPoint
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True, "managed")
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)
    monkeypatch.setattr(
        command,
        "scan_managed",
        lambda iface: [AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="AutoManaged")],
    )

    def unexpected(*args, **kwargs):
        pytest.fail("monitor scan should not run while interface is managed")

    monkeypatch.setattr(command, "scan_monitor", unexpected)
    assert command.main(build_parser().parse_args(["scan"])) == 0
