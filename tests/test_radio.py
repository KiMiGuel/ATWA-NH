from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _force_iw_path(monkeypatch):
    """Existing fixtures describe iw/ip output; exercise that path directly."""
    from atwa_nh import radio

    monkeypatch.setattr(radio, "USE_NETLINK", False)


IW_DEV = """phy#1
\tInterface wlan1
\t\tifindex 32
\t\twdev 0x100000001
\t\taddr 02:00:00:00:00:02
\t\ttype managed
phy#0
\tInterface wlan0
\t\tifindex 28
\t\ttype managed
"""

IW_LIST_AR9271 = """Wiphy phy1
\twiphy index: 1
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * monitor
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\t\t\t* 2462.0 MHz [11] (20.0 dBm)
\tSupported commands:
\t\t * new_interface
\t\t * frame
"""

IW_LIST_STA = """Wiphy phy0
\twiphy index: 0
\tSupported interface modes:
\t\t * managed
\t\t * AP
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\tSupported commands:
\t\t * new_interface
"""

IW_LIST_RTL8814AU = """Wiphy phy2
\twiphy index: 2
\tSupported interface modes:
\t\t * managed
\t\t * monitor
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180.0 MHz [36] (20.0 dBm)
\tSupported commands:
\t\t * frame
"""


IW_DEV_OTHER_DEVICE = """phy#7
\tInterface mlan0
\t\tifindex 41
\t\ttype managed
phy#0
\tInterface wlan0
\t\tifindex 28
\t\ttype managed
"""

IW_LIST_MONITOR_OTHER = """Wiphy phy7
\twiphy index: 7
\tSupported interface modes:
\t\t * managed
\t\t * monitor
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\tSupported commands:
\t\t * frame
"""

IW_LIST_MONITOR_STA = """Wiphy phy0
\twiphy index: 0
\tSupported interface modes:
\t\t * managed
\t\t * monitor
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412.0 MHz [1] (20.0 dBm)
\tSupported commands:
\t\t * frame
"""


def _run_with(dev_output: str, list_output: str):
    def fake_run(argv: list[str]) -> str:
        if argv == ["/usr/sbin/iw", "dev"]:
            return dev_output
        if argv == ["/usr/sbin/iw", "list"]:
            return list_output
        return ""
    return fake_run


def test_list_interfaces_returns_all_usable_adapters(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271 + IW_LIST_STA))
    caps = radio.list_interfaces()
    assert [cap.iface for cap in caps] == ["wlan1"]
    assert caps[0].current_mode == "managed"
    assert "monitor" in caps[0].modes


def test_list_interfaces_can_include_protected_sta(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271 + IW_LIST_STA))
    caps = radio.list_interfaces(allow_sta=True)
    assert [cap.iface for cap in caps] == ["wlan0", "wlan1"]


def test_list_interfaces_includes_non_monitor_adapter(monkeypatch) -> None:
    from atwa_nh import radio

    list_text = IW_LIST_AR9271.replace(" * monitor\n", "")
    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, list_text + IW_LIST_STA))
    caps = radio.list_interfaces()
    assert [cap.iface for cap in caps] == ["wlan1"]
    assert "monitor" not in caps[0].modes


def test_list_interfaces_reports_missing_dependencies(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import radio

    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(radio.MissingDependenciesError):
        radio.list_interfaces()


def test_detect_iface_selects_monitor_capable_adapter(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271))
    cap = radio.detect_iface()
    assert cap.iface == "wlan1"
    assert cap.phy == "phy1"
    assert "monitor" in cap.modes
    assert cap.bands == {2}
    assert cap.can_inject is True


def test_detect_iface_records_current_mode(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271))
    assert radio.detect_iface().current_mode == "managed"


def test_detect_iface_accepts_explicit_wlan1(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271))
    assert radio.detect_iface("wlan1").iface == "wlan1"


def test_detect_iface_handles_rtl8814au_fixture(monkeypatch) -> None:
    from atwa_nh import radio

    dev = IW_DEV.replace("phy#1", "phy#2")
    monkeypatch.setattr(radio, "_run", _run_with(dev, IW_LIST_RTL8814AU))
    cap = radio.detect_iface()
    assert cap.can_inject is True
    assert cap.bands == {2, 5}


def test_detect_iface_rejects_android_sta(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_AR9271))
    with pytest.raises(radio.UnsupportedInterfaceError):
        radio.detect_iface("wlan0")


def test_detect_iface_no_frame_means_no_injection(monkeypatch) -> None:
    from atwa_nh import radio

    list_text = IW_LIST_AR9271.replace(" * frame\n", "")
    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, list_text))
    assert radio.detect_iface().can_inject is False


def test_detect_iface_ignores_sta_only_phy(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_STA))
    with pytest.raises(radio.UnsupportedInterfaceError):
        radio.detect_iface()


def test_detect_iface_selects_unfamiliar_interface_name(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV_OTHER_DEVICE, IW_LIST_MONITOR_OTHER))
    cap = radio.detect_iface()
    assert cap.iface == "mlan0"
    assert cap.phy == "phy7"


def test_default_denies_sta_even_when_monitor_capable(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV_OTHER_DEVICE, IW_LIST_MONITOR_STA))
    with pytest.raises(radio.UnsupportedInterfaceError):
        radio.detect_iface("wlan0")


def test_allow_sta_override_selects_monitor_capable_sta(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV_OTHER_DEVICE, IW_LIST_MONITOR_STA))
    cap = radio.detect_iface("wlan0", allow_sta=True)
    assert cap.iface == "wlan0"
    assert "monitor" in cap.modes


def test_allow_sta_override_still_requires_monitor_capability(monkeypatch) -> None:
    from atwa_nh import radio

    monkeypatch.setattr(radio, "_run", _run_with(IW_DEV, IW_LIST_STA))
    with pytest.raises(radio.UnsupportedInterfaceError):
        radio.detect_iface("wlan0", allow_sta=True)


def test_resolve_capability_forwards_allow_sta(monkeypatch) -> None:
    import argparse

    from atwa_nh import radio
    from atwa_nh.commands import _common

    seen: dict[str, object] = {}

    def fake_detect(preferred=None, allow_sta=False):
        seen["preferred"] = preferred
        seen["allow_sta"] = allow_sta
        return radio.Capability("wlan0", "phy0", {"monitor"}, {2}, True)

    monkeypatch.setattr(radio, "detect_iface", fake_detect)
    args = argparse.Namespace(iface="wlan0", allow_sta=True)
    _common.resolve_capability(args)
    assert seen == {"preferred": "wlan0", "allow_sta": True}


def test_detect_iface_reports_missing_dependencies(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import radio

    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(radio.MissingDependenciesError):
        radio.detect_iface()


def test_set_monitor_runs_exact_command_sequence(monkeypatch) -> None:
    from atwa_nh import radio

    calls: list[list[str]] = []
    monkeypatch.setattr(radio, "_run", lambda argv: calls.append(argv) or "")
    cap = radio.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    radio.set_monitor(cap)
    assert calls == [
        ["/usr/sbin/ip", "link", "set", "wlan1", "down"],
        ["/usr/sbin/iw", "dev", "wlan1", "set", "type", "monitor"],
        ["/usr/sbin/ip", "link", "set", "wlan1", "up"],
    ]


def test_restore_managed_runs_exact_command_sequence(monkeypatch) -> None:
    from atwa_nh import radio

    calls: list[list[str]] = []
    monkeypatch.setattr(radio, "_run", lambda argv: calls.append(argv) or "")
    cap = radio.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    radio.restore_managed(cap)
    assert calls == [
        ["/usr/sbin/ip", "link", "set", "wlan1", "down"],
        ["/usr/sbin/iw", "dev", "wlan1", "set", "type", "managed"],
        ["/usr/sbin/ip", "link", "set", "wlan1", "up"],
    ]


def test_set_channel_uses_dev_scoped_command(monkeypatch) -> None:
    from atwa_nh import radio

    calls: list[list[str]] = []
    monkeypatch.setattr(radio, "_run", lambda argv: calls.append(argv) or "")
    cap = radio.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    radio.set_channel(cap, 6)
    assert calls == [["/usr/sbin/iw", "dev", "wlan1", "set", "channel", "6"]]
