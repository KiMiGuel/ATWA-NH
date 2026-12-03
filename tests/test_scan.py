import struct

IW_SCAN_OUTPUT = """BSS 02:00:00:00:00:01(on wlan0)
\tfreq: 2412
\tsignal: -54.00 dBm
SSID: TestNet
\tcapability: ESS Privacy ShortPreamble (0x0431)
\tRSN:     * Version: 1
BSS 02:00:00:00:00:02(on wlan0)
\tfreq: 2462
\tsignal: -70.00 dBm
SSID: \\x00\\x01hidden
\tcapability: ESS (0x0421)
BSS aa:bb:cc:dd:ee:ff(on wlan0)
\tfreq: 5180
\tsignal: -60.00 dBm
SSID: TestNet-5G
\tcapability: ESS Privacy
\tWPA:  * Version: 1
"""


def beacon_bytes(ssid=b"TestAP", channel=6, privacy=True, wps=False) -> bytes:
    header = b"\x80\x00\x00\x00" + b"\xff" * 6 + b"\x00\x11\x22\x33\x44\x55" * 2 + b"\x00\x00"
    capability = b"\x31\x04" if privacy else b"\x21\x04"
    fixed = b"\x00" * 8 + b"\x64\x00" + capability
    ies = bytes([0, len(ssid)]) + ssid + bytes([3, 1, channel])
    if wps:
        # WPS is a vendor-specific IE: id 221, OUI 00:50:F2, type 04.
        ies += bytes([221, 4, 0x00, 0x50, 0xF2, 0x04])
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
    assert aps[0].ssid == "TestNet"
    assert aps[0].channel == 1
    assert aps[0].security == "WPA2"
    assert aps[0].signal == -54
    assert aps[1].ssid is None
    assert aps[2].ssid == "TestNet-5G"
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
        lambda iface, on_frame, duration, stop=None: on_frame(raw),
    )
    monkeypatch.setattr(scan, "set_channel", lambda cap, channel: None)
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    aps, _ = scan.scan_monitor(cap, 0.1)
    assert [ap.ssid for ap in aps] == ["TestAP"]


def test_scan_monitor_emits_each_bssid_once_as_seen(monkeypatch) -> None:
    from atwa_nh import scan

    first = beacon_bytes(ssid=b"One")
    other = bytearray(beacon_bytes(ssid=b"Two"))
    other[16:22] = b"\xaa\xbb\xcc\xdd\xee\x01"
    frames = [first, first, bytes(other)]
    monkeypatch.setattr(scan, "_sniff_frames", lambda iface, on_frame, duration, stop=None: [on_frame(f) for f in frames])
    monkeypatch.setattr(scan, "set_channel", lambda cap, channel: None)
    seen = []
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    aps, _ = scan.scan_monitor(cap, 0.1, on_ap=seen.append)
    assert [ap.ssid for ap in seen] == ["One", "Two"]
    assert [ap.ssid for ap in aps] == ["One", "Two"]


def test_scan_monitor_hops_channels_when_enabled(monkeypatch) -> None:
    from atwa_nh import scan

    captured: list[int] = []
    monkeypatch.setattr(scan, "set_channel", lambda cap, ch: captured.append(ch))
    monkeypatch.setattr(scan, "_sniff_frames", lambda iface, on_frame, duration, stop=None: None)
    counter = [0.0]

    def fake_monotonic() -> float:
        counter[0] += 0.1
        return counter[0]

    monkeypatch.setattr(scan.time, "monotonic", fake_monotonic)
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2, 5}, True)
    scan.scan_monitor(cap, 1.0)
    assert captured[:3] == [1, 6, 11]


def test_sort_by_signal_puts_strongest_first() -> None:
    from atwa_nh.models import AccessPoint
    from atwa_nh.scan import sort_by_signal

    weak = AccessPoint(bssid="aa:bb:cc:dd:ee:03", signal=-80)
    unknown = AccessPoint(bssid="aa:bb:cc:dd:ee:02", signal=None)
    strong = AccessPoint(bssid="aa:bb:cc:dd:ee:01", signal=-35)
    assert sort_by_signal([weak, unknown, strong]) == [strong, weak, unknown]


def test_scan_monitor_respects_stop_callback(monkeypatch) -> None:
    from atwa_nh import scan

    monkeypatch.setattr(scan, "_sniff_frames", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan, "set_channel", lambda cap, channel: None)
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    assert scan.scan_monitor(cap, 60.0, stop=lambda: True) == ([], [])


def test_scan_monitor_stays_on_channel_when_hop_disabled(monkeypatch) -> None:
    from atwa_nh import scan

    captured: list[int] = []
    durations: list[float] = []
    monkeypatch.setattr(scan, "set_channel", lambda cap, ch: captured.append(ch))
    monkeypatch.setattr(
        scan, "_sniff_frames", lambda iface, on_frame, duration, stop=None: durations.append(duration)
    )
    cap = scan.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    scan.scan_monitor(cap, 0.5, hop=False)
    assert captured == []
    assert durations == [0.5]


def test_scan_command_prints_live_in_monitor_mode(monkeypatch, capsys) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import scan as command
    from atwa_nh.models import AccessPoint
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True, "monitor")
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)

    def fake_monitor(selected, duration, on_ap=None, channels=None, verbose=0):
        on_ap(AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="LiveAP", channel=6, signal=-50))
        return ([], [])

    monkeypatch.setattr(command, "scan_monitor", fake_monitor)
    assert command.main(build_parser().parse_args(["scan", "--duration", "3"])) == 0
    out = capsys.readouterr().out
    assert "aa:bb:cc:dd:ee:01" in out and "LiveAP" in out and "-50 dBm" in out


def test_eapol_hunt_detects_eapol_frames(monkeypatch) -> None:
    from atwa_nh import scan

    # A realistic 802.11 data frame carrying EAPOL: >=24-byte header with the
    # data-type bits set, plus the EAPOL ethertype in the payload.
    eapol = b"\x08\x00" + b"\x00" * 22 + b"\x88\x8e" + b"\x01\x00"
    monkeypatch.setattr(
        scan,
        "_sniff_frames",
        lambda iface, on_frame, duration, stop=None: on_frame(eapol),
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
    def fake_hunt(selected, duration, verbose=0):
        seen["duration"] = duration
        return []

    monkeypatch.setattr(command, "hunt_eapol", fake_hunt)
    args = build_parser().parse_args(["eapol-hunt", "--duration", "3"])
    # No EAPOL frames is a soft failure, not a successful reconnaissance run.
    assert command.eapol_hunt(args) == 1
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


def test_parse_data_clients_extracts_associated_clients() -> None:
    from atwa_nh import capture, scan

    # radiotap(8) + FC/type(2) + dur(2) + addr1(6) + addr2(6) + addr3(6) + seq(2)
    fc = b"\x08\x00"  # type=2 (data), subtype=0
    addr1 = bytes.fromhex("102233445566")  # client (receiver), unicast
    addr2 = bytes.fromhex("aabbccddeeff")  # AP BSSID (transmitter)
    addr3 = bytes.fromhex("aabbccddeeff")  # BSSID
    frame = capture.RADIOTAP_HEADER + fc + b"\x00\x00" + addr1 + addr2 + addr3 + b"\x00\x00"
    assert scan.parse_data_clients(frame) == (
        "aa:bb:cc:dd:ee:ff",
        {"10:22:33:44:55:66"},
    )


def test_parse_data_clients_rejects_beacons() -> None:
    from atwa_nh import capture, scan

    beacon = capture.RADIOTAP_HEADER + b"\x80\x00" + b"\x00" * 30
    assert scan.parse_data_clients(beacon) is None


def test_parse_channel_range_handles_lists_and_ranges() -> None:
    from atwa_nh.scan import parse_channel_range
    assert parse_channel_range("1,6,11") == [1, 6, 11]
    assert parse_channel_range("1-7,11") == [1, 2, 3, 4, 5, 6, 7, 11]
    assert parse_channel_range("36") == [36]
    assert parse_channel_range(" 1 , 6 , 11 ") == [1, 6, 11]


def test_parse_channel_range_rejects_bad_input() -> None:
    from atwa_nh.scan import parse_channel_range
    for bad in ("abc", "1-0", "200", "1-7-11", ""):
        try:
            parse_channel_range(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad!r}")


def test_channels_for_band_returns_correct_channels() -> None:
    from atwa_nh.scan import channels_for_band, CHANNELS_2G, CHANNELS_5G
    assert channels_for_band("2.4GHz") == list(CHANNELS_2G)
    assert channels_for_band("5GHz") == list(CHANNELS_5G)
    assert channels_for_band("Both") == list(CHANNELS_2G) + list(CHANNELS_5G)


def test_channels_for_band_rejects_bad_band() -> None:
    from atwa_nh.scan import channels_for_band
    try:
        channels_for_band("6GHz")
    except ValueError:
        return
    raise AssertionError("expected ValueError for invalid band")


def test_scan_reports_blocked_channels(monkeypatch) -> None:
    from atwa_nh import scan
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2, 5}, True, "monitor")

    def failing_set_channel(cap_arg, channel):
        if channel in (6, 11):
            raise OSError("regulatory block")

    monkeypatch.setattr(scan, "set_channel", failing_set_channel)
    monkeypatch.setattr(scan, "_sniff_frames", lambda *a, **k: None)
    counter = [0.0]

    def fake_monotonic() -> float:
        counter[0] += 0.05
        return counter[0]

    monkeypatch.setattr(scan.time, "monotonic", fake_monotonic)

    aps, blocked = scan.scan_monitor(cap, 1.0, channels=[1, 6, 11])
    assert blocked == [6, 11]
    assert aps == []
