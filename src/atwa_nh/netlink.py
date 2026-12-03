"""Interface discovery and mode control over nl80211 via pyroute2.

The rest of ATWA-NH works with the same data structures that the ``iw`` based
parser produced, so the capability logic does not need to know where the
information came from.
"""

from __future__ import annotations

from typing import Any

from pyroute2 import IW, IPRoute

_MODE_NAMES = {
    "station": "managed",
    "adhoc": "IBSS",
    "ap": "AP",
    "ap_vlan": "AP_VLAN",
    "mesh_point": "mesh point",
}

_CMD_PREFIX = "NL80211_CMD_"
_IFTYPE_PREFIX = "NL80211_IFTYPE_"


def _mode_name(value: str) -> str:
    if value.startswith(_IFTYPE_PREFIX):
        value = value[len(_IFTYPE_PREFIX) :].lower()
    return _MODE_NAMES.get(value, value)


def _frequencies(wiphy: Any) -> set[int]:
    bands: set[int] = set()
    for band in wiphy.get_attr("NL80211_ATTR_WIPHY_BANDS") or []:
        for channel in band.get_attr("NL80211_BAND_ATTR_FREQS") or []:
            freq = channel.get_attr("NL80211_FREQUENCY_ATTR_FREQ") or 0
            if freq:
                bands.add(2 if freq < 3000 else 5 if freq < 7000 else 6)
    return bands


def _wiphy_info(wiphy: Any) -> dict[str, set[Any]]:
    iftypes = wiphy.get_attr("supported_iftypes")
    modes = {_mode_name(name) for name in (iftypes.value if iftypes else [])}
    commands = wiphy.get_attr("supported_commands")
    command_names = {name[len(_CMD_PREFIX) :] for name in (commands.value if commands else []) if name.startswith(_CMD_PREFIX)}
    return {
        "modes": modes,
        "commands": command_names,
        "bands": _frequencies(wiphy),
    }


def inventory() -> tuple[dict[str, tuple[str, str]], dict[str, dict[str, set[Any]]]]:
    """Return the ``iw dev`` / ``iw list`` equivalent from nl80211."""
    dev_info: dict[str, tuple[str, str]] = {}
    wiphys: dict[str, dict[str, set[Any]]] = {}
    with IW() as iw:
        for iface, (ifindex, phy, *_unused) in iw.get_interfaces_dict().items():
            dev_info[iface] = (phy, _mode_name(iw.get_interface_type(ifindex)))
        for wiphy in iw.list_wiphy():
            phy_index = wiphy.get_attr("NL80211_ATTR_WIPHY")
            if phy_index is None:
                continue
            wiphys[f"phy{phy_index}"] = _wiphy_info(wiphy)
    return dev_info, wiphys


def set_type(iface: str, mode: str) -> None:
    """Set an interface's nl80211 type (e.g. monitor or station)."""
    with IW() as iw:
        devices = iw.get_interfaces_dict()
        if iface not in devices:
            raise LookupError(f"{iface} is not a wireless interface")
        iw.set_interface_type(devices[iface][0], mode)


def set_link(iface: str, state: str) -> None:
    """Bring an interface up or down through RTNL."""
    if state not in ("up", "down"):
        raise ValueError(f"invalid link state: {state}")
    with IPRoute() as ipr:
        ipr.link("set", ifname=iface, state=state)
