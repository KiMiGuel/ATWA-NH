from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

from .deps import check_deps

IW = "/usr/sbin/iw"
IP = "/usr/sbin/ip"
ANDROID_STA_IFACE = "wlan0"


class UnsupportedInterfaceError(ValueError):
    """The requested interface cannot be used for monitor-mode work."""


class MissingDependenciesError(RuntimeError):
    """Required system binaries are not available."""


@dataclass(frozen=True)
class Capability:
    iface: str
    phy: str
    modes: set[str]
    bands: set[int]
    can_inject: bool


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, check=True, capture_output=True, text=True)
    return result.stdout


def _parse_dev(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    current_phy: str | None = None
    for line in text.splitlines():
        phy_match = re.match(r"^phy#(\d+)\s*$", line)
        if phy_match:
            current_phy = f"phy{phy_match.group(1)}"
            continue
        iface_match = re.match(r"^\s*Interface\s+(\S+)", line)
        if iface_match and current_phy:
            mapping[iface_match.group(1)] = current_phy
    return mapping


def _parse_wiphys(text: str) -> dict[str, dict[str, object]]:
    wiphys: dict[str, dict[str, object]] = {}
    current: str | None = None
    section: str | None = None
    for line in text.splitlines():
        phy_match = re.match(r"^Wiphy\s+(\S+)", line)
        if phy_match:
            current = phy_match.group(1)
            wiphys[current] = {"modes": set(), "commands": set(), "bands": set()}
            section = None
            continue
        if current is None:
            continue
        if re.match(r"^\s*Supported interface modes:", line):
            section = "modes"
            continue
        if re.match(r"^\s*Supported commands:", line):
            section = "commands"
            continue
        if re.match(r"^\s*(Band\s+\d+|Frequencies):", line):
            section = "bands"
            continue
        if not line.strip():
            section = None
            continue
        if not line.strip().startswith("* "):
            continue
        item = line.strip()[2:].strip()
        if section == "modes":
            wiphys[current]["modes"].add(item)  # type: ignore[union-attr]
        elif section == "commands":
            wiphys[current]["commands"].add(item)  # type: ignore[union-attr]
        elif section == "bands":
            freq_match = re.match(r"(\d+)\.\d+\s*MHz", item)
            if freq_match:
                freq = int(freq_match.group(1))
                band = 2 if freq < 3000 else 5 if freq < 7000 else 6
                wiphys[current]["bands"].add(band)  # type: ignore[union-attr]
    return wiphys


def _capability(iface: str, phy: str, info: dict[str, object]) -> Capability:
    modes = info["modes"]
    bands = info["bands"]
    commands = info["commands"]
    assert isinstance(modes, set) and isinstance(bands, set) and isinstance(commands, set)
    return Capability(iface, phy, modes, bands, "frame" in commands)


def detect_iface(preferred: str | None = None) -> Capability:
    missing = check_deps()
    if missing:
        raise MissingDependenciesError("missing required binaries: " + ", ".join(missing))

    mapping = _parse_dev(_run([IW, "dev"]))
    wiphys = _parse_wiphys(_run([IW, "list"]))

    if preferred is not None:
        if preferred == ANDROID_STA_IFACE:
            raise UnsupportedInterfaceError(f"{preferred} is the Android STA interface")
        phy = mapping.get(preferred)
        if phy is None or "monitor" not in wiphys.get(phy, {}).get("modes", set()):
            raise UnsupportedInterfaceError(f"{preferred} is not monitor-capable")
        return _capability(preferred, phy, wiphys[phy])

    for iface in sorted(mapping):
        if iface == ANDROID_STA_IFACE:
            continue
        phy = mapping[iface]
        info = wiphys.get(phy)
        if info and "monitor" in info.get("modes", set()):
            return _capability(iface, phy, info)
    raise UnsupportedInterfaceError("no monitor-capable interface found")


def set_monitor(cap: Capability) -> None:
    _run([IP, "link", "set", cap.iface, "down"])
    _run([IW, "dev", cap.iface, "set", "type", "monitor"])
    _run([IP, "link", "set", cap.iface, "up"])


def restore_managed(cap: Capability) -> None:
    _run([IP, "link", "set", cap.iface, "down"])
    _run([IW, "dev", cap.iface, "set", "type", "managed"])
    _run([IP, "link", "set", cap.iface, "up"])


def set_channel(cap: Capability, channel: int) -> None:
    _run([IW, "dev", cap.iface, "set", "channel", str(channel)])
