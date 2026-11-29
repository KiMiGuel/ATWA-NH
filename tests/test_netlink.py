from types import SimpleNamespace


class _Channel:
    def __init__(self, freq):
        self.freq = freq

    def get_attr(self, name):
        return self.freq if name == "NL80211_FREQUENCY_ATTR_FREQ" else None


class _Band:
    def __init__(self, freqs):
        self.freqs = freqs

    def get_attr(self, name):
        return [ _Channel(freq) for freq in self.freqs ] if name == "NL80211_BAND_ATTR_FREQS" else None


class _Wiphy:
    def __init__(self, index, modes, commands, bands):
        self.index = index
        self.modes = modes
        self.commands = commands
        self.bands = bands

    def get_attr(self, name):
        return {
            "NL80211_ATTR_WIPHY": self.index,
            "supported_iftypes": SimpleNamespace(value=self.modes),
            "supported_commands": SimpleNamespace(value=self.commands),
            "NL80211_ATTR_WIPHY_BANDS": [_Band(self.bands)],
        }.get(name)


def _fake_netlink(monkeypatch):
    from atwa_nh import netlink

    calls = []

    class FakeIW:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get_interfaces_dict(self):
            return {"wlan1": [42, "phy1", b"\x00" * 6, 2412, 0]}

        def get_interface_type(self, ifindex):
            calls.append(("type", ifindex))
            return "monitor"

        def list_wiphy(self):
            return [
                _Wiphy(
                    1,
                    ["NL80211_IFTYPE_MONITOR", "NL80211_IFTYPE_STATION"],
                    ["NL80211_CMD_FRAME"],
                    [2412, 5180],
                )
            ]

        def set_interface_type(self, ifindex, mode):
            calls.append(("set_type", ifindex, mode))

    class FakeIPRoute:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def link(self, action, ifname=None, state=None):
            calls.append(("link", action, ifname, state))

    monkeypatch.setattr(netlink, "IW", FakeIW)
    monkeypatch.setattr(netlink, "IPRoute", FakeIPRoute)
    return netlink, calls


def test_inventory_maps_devices_and_capabilities(monkeypatch) -> None:
    netlink, calls = _fake_netlink(monkeypatch)
    dev_info, wiphys = netlink.inventory()
    assert dev_info == {"wlan1": ("phy1", "monitor")}
    assert wiphys["phy1"]["modes"] == {"monitor", "managed"}
    assert wiphys["phy1"]["commands"] == {"FRAME"}
    assert wiphys["phy1"]["bands"] == {2, 5}
    assert ("type", 42) in calls


def test_set_type_uses_interface_index(monkeypatch) -> None:
    netlink, calls = _fake_netlink(monkeypatch)
    netlink.set_type("wlan1", "monitor")
    assert ("set_type", 42, "monitor") in calls


def test_set_link_uses_rtnl_state(monkeypatch) -> None:
    netlink, calls = _fake_netlink(monkeypatch)
    netlink.set_link("wlan1", "down")
    assert ("link", "set", "wlan1", "down") in calls


def test_set_link_rejects_unknown_state(monkeypatch) -> None:
    import pytest

    netlink, calls = _fake_netlink(monkeypatch)
    with pytest.raises(ValueError):
        netlink.set_link("wlan1", "sideways")
    assert calls == []


def test_radio_prefers_netlink_when_enabled(monkeypatch) -> None:
    from atwa_nh import netlink, radio

    netlink, _calls = _fake_netlink(monkeypatch)
    monkeypatch.setattr(radio, "USE_NETLINK", True)
    monkeypatch.setattr(netlink, "inventory", lambda: ({"wlan9": ("phy2", "managed")}, {
        "phy2": {"modes": {"monitor"}, "commands": {"frame"}, "bands": {2}}
    }))
    cap = radio.detect_iface()
    assert cap.iface == "wlan9"
    assert cap.can_inject is True


def test_radio_set_monitor_uses_netlink_when_enabled(monkeypatch) -> None:
    from atwa_nh import netlink, radio

    netlink, calls = _fake_netlink(monkeypatch)
    monkeypatch.setattr(radio, "USE_NETLINK", True)
    cap = radio.Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    radio.set_monitor(cap)
    assert ("link", "set", "wlan1", "down") in calls
    assert ("set_type", 42, "monitor") in calls
    assert ("link", "set", "wlan1", "up") in calls
