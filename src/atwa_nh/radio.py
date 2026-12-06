from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Any

from .deps import check_deps

# Per-PHY capability view: {"modes": set[str], "commands": set[str],
# "bands": set[int]}. Values are heterogeneous sets, so set[Any] -- this
# matches netlink.inventory()'s shape exactly so the two producers unify.
_WiphyInfo = dict[str, set[Any]]

IW = "/usr/sbin/iw"
IP = "/usr/sbin/ip"
ANDROID_STA_IFACE = "wlan0"

# Prefer pyroute2/nl80211 when it is importable and usable. Tests set this to
# False to exercise the iw/ip path directly.
USE_NETLINK = True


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
    current_mode: str = "unknown"


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, check=True, capture_output=True, text=True)
    return result.stdout


def _parse_dev(text: str) -> dict[str, tuple[str, str]]:
    mapping: dict[str, tuple[str, str]] = {}
    current_phy: str | None = None
    current_iface: str | None = None
    current_mode = "unknown"
    for line in text.splitlines():
        phy_match = re.match(r"^phy#(\d+)\s*$", line)
        if phy_match:
            if current_iface and current_phy:
                mapping[current_iface] = (current_phy, current_mode)
            current_phy = f"phy{phy_match.group(1)}"
            current_iface = None
            current_mode = "unknown"
            continue
        iface_match = re.match(r"^\s*Interface\s+(\S+)", line)
        if iface_match and current_phy:
            if current_iface:
                mapping[current_iface] = (current_phy, current_mode)
            current_iface = iface_match.group(1)
            current_mode = "unknown"
            continue
        mode_match = re.match(r"^\s*type\s+(\S+)", line)
        if mode_match and current_iface:
            current_mode = mode_match.group(1)
    if current_iface and current_phy:
        mapping[current_iface] = (current_phy, current_mode)
    return mapping


def _parse_wiphys(text: str) -> dict[str, _WiphyInfo]:
    wiphys: dict[str, _WiphyInfo] = {}
    current: str | None = None
    section: str | None = None
    for line in text.splitlines():
        phy_match = re.match(r"^Wiphy\s+(\S+)", line)
        if phy_match:
            phy_name = phy_match.group(1)
            current = phy_name
            wiphys[phy_name] = {"modes": set(), "commands": set(), "bands": set()}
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
            wiphys[current]["modes"].add(item)
        elif section == "commands":
            wiphys[current]["commands"].add(item)
        elif section == "bands":
            freq_match = re.match(r"(\d+)\.\d+\s*MHz", item)
            if freq_match:
                freq = int(freq_match.group(1))
                band = 2 if freq < 3000 else 5 if freq < 7000 else 6
                wiphys[current]["bands"].add(band)
    return wiphys


def _capability(
    iface: str, phy: str, info: _WiphyInfo, current_mode: str
) -> Capability:
    modes = info["modes"]
    bands = info["bands"]
    commands = info["commands"]
    assert isinstance(modes, set) and isinstance(bands, set) and isinstance(commands, set)
    # Monitor-mode injection writes a radiotap frame to a raw AF_PACKET socket;
    # it does not use the nl80211 'frame' command (that is mgmt-frame TX on
    # managed/AP interfaces). ath9k_htc (AR9271) injects fine yet never lists
    # 'frame', so monitor capability -- not 'frame' -- is the correct gate.
    # Real proof stays empirical (injection-test sends and counts replies).
    return Capability(iface, phy, modes, bands, "monitor" in modes, current_mode)


def _inventory() -> tuple[dict[str, tuple[str, str]], dict[str, _WiphyInfo]]:
    """Return the ``iw dev`` and ``iw list`` views of every wireless device."""
    if USE_NETLINK:
        try:
            from . import netlink

            return netlink.inventory()
        except ImportError:
            pass
        except Exception:
            # A stale pyroute2 or an old kernel can fail even when importable;
            # fall through to the tools that match the kernel API version.
            pass

    missing = check_deps()
    if missing:
        raise MissingDependenciesError("missing required binaries: " + ", ".join(missing))

    dev_info = _parse_dev(_run([IW, "dev"]))
    wiphys = _parse_wiphys(_run([IW, "list"]))
    return dev_info, wiphys


def _empty_info() -> _WiphyInfo:
    return {"modes": set(), "commands": set(), "bands": set()}


def list_interfaces(allow_sta: bool = False) -> list[Capability]:
    """Return every wireless interface together with its capabilities.

    Unlike :func:`detect_iface`, this does not filter to monitor-capable
    devices: a chooser needs the full inventory so it can show why an adapter
    is unusable. The protected Android STA interface is omitted unless
    ``allow_sta`` is set.
    """
    dev_info, wiphys = _inventory()
    caps: list[Capability] = []
    for iface in sorted(dev_info):
        if iface == ANDROID_STA_IFACE and not allow_sta:
            continue
        phy, mode = dev_info[iface]
        info = wiphys.get(phy)
        if info is None:
            info = _empty_info()
        caps.append(_capability(iface, phy, info, mode))
    return caps


def detect_iface(preferred: str | None = None, allow_sta: bool = False) -> Capability:
    """Detect a monitor-capable interface.

    The conventional Android STA name is protected by default. Other devices
    may name their STA interface differently, so capability is the real gate:
    an interface is usable only when its PHY supports monitor mode.
    """
    dev_info, wiphys = _inventory()
    mapping = {iface: phy for iface, (phy, _) in dev_info.items()}
    modes = {iface: mode for iface, (_, mode) in dev_info.items()}

    if preferred is not None:
        if preferred == ANDROID_STA_IFACE and not allow_sta:
            raise UnsupportedInterfaceError(f"{preferred} is the protected STA interface")
        phy = mapping.get(preferred)
        if phy is None or "monitor" not in wiphys.get(phy, {}).get("modes", set()):
            raise UnsupportedInterfaceError(f"{preferred} is not monitor-capable")
        return _capability(preferred, phy, wiphys[phy], modes.get(preferred, "unknown"))

    for iface in sorted(mapping):
        if iface == ANDROID_STA_IFACE and not allow_sta:
            continue
        phy = mapping[iface]
        info = wiphys.get(phy)
        if info and "monitor" in info.get("modes", set()):
            return _capability(iface, phy, info, modes.get(iface, "unknown"))
    raise UnsupportedInterfaceError("no monitor-capable interface found")


def _set_mode(cap: Capability, mode: str) -> None:
    if USE_NETLINK:
        try:
            from . import netlink

            netlink.set_link(cap.iface, "down")
            netlink.set_type(cap.iface, mode)
            netlink.set_link(cap.iface, "up")
            return
        except ImportError:
            pass
        except Exception:
            pass
    _run([IP, "link", "set", cap.iface, "down"])
    _run([IW, "dev", cap.iface, "set", "type", mode])
    _run([IP, "link", "set", cap.iface, "up"])


def set_monitor(cap: Capability) -> None:
    _set_mode(cap, "monitor")


def restore_managed(cap: Capability) -> None:
    _set_mode(cap, "managed")


def set_channel(cap: Capability, channel: int) -> None:
    _run([IW, "dev", cap.iface, "set", "channel", str(channel)])


def _interface_combinations(phy: str) -> str:
    """Return the joined ``valid interface combinations`` block for a PHY.

    ``iw phy <phy> info`` prints one ``*`` bullet per allowed combination, e.g.
    ``* #{ AP } <= 1, #{ monitor } <= 1, total <= 2``. Bullets wrap across lines
    (continuation lines carry more ``#{...}`` clauses or the ``total``/``#channels``
    budget), so collect every line of the block and join them for parsing.
    """
    try:
        out = _run([IW, "phy", phy, "info"])
    except (OSError, subprocess.SubprocessError):
        return ""
    block: list[str] = []
    capturing = False
    for line in out.splitlines():
        if "valid interface combinations" in line:
            capturing = True
            continue
        if not capturing:
            continue
        token = line.strip()
        if not token:
            continue
        if token.startswith(("*", "#", "total")):
            block.append(token)
        else:
            break
    return " ".join(block)


def _can_place(slots: list[list[Any]], needs: list[str]) -> bool:
    """Assign each needed mode to a distinct slot that supports it (backtracking).

    A ``slot`` is ``[modeset, remaining]``; one combination clause ``#{a,b} <= N``
    contributes a slot whose ``modeset`` is ``{a, b}`` with ``remaining = N``.
    """
    if not needs:
        return True
    want = needs[0]
    for slot in slots:
        modeset, remaining = slot
        if want in modeset and remaining > 0:
            slot[1] -= 1
            if _can_place(slots, needs[1:]):
                return True
            slot[1] += 1
    return False


def _combination_allows(text: str, modes: tuple[str, str]) -> bool:
    """Whether one combination bullet can host both *modes* concurrently."""
    for bullet in text.split("*"):
        clauses = re.findall(r"#\{([^}]*)\}\s*<=\s*(\d+)", bullet)
        if not clauses:
            continue
        total_match = re.search(r"total\s*<=\s*(\d+)", bullet)
        total = int(total_match.group(1)) if total_match else sum(int(n) for _, n in clauses)
        if total < 2:
            continue
        slots: list[list[Any]] = [
            [{m.strip() for m in group.split(",")}, int(limit)]
            for group, limit in clauses
        ]
        if _can_place(slots, list(modes)):
            return True
    return False


def supports_ap_monitor(phy: str) -> bool:
    """Whether *phy* advertises running an AP and a monitor interface at once.

    This is the capability gate for single-adapter evil-twin: one radio serving
    the rogue AP while a monitor vif on the same PHY deauths and captures. Drivers
    that do not advertise the combination (e.g. the Unisoc internal chip, which
    has no monitor mode at all) return ``False`` and the caller needs a 2nd adapter.
    """
    return _combination_allows(_interface_combinations(phy), ("AP", "monitor"))


def add_ap_vif(phy: str, name: str = "ap0") -> str:
    """Create an AP-type virtual interface on *phy*, bring it up, return its name.

    Picks the first free ``ap<N>`` so a stale ``ap0`` from a prior run does not
    collide. Pair every call with :func:`del_vif` once the attack ends.
    """
    existing = set(_parse_dev(_run([IW, "dev"])))
    candidate = name
    suffix = 0
    while candidate in existing:
        suffix += 1
        candidate = f"ap{suffix}"
    _run([IW, "phy", phy, "interface", "add", candidate, "type", "__ap"])
    _run([IP, "link", "set", candidate, "up"])
    return candidate


def del_vif(name: str) -> None:
    """Delete a virtual interface created by :func:`add_ap_vif`."""
    _run([IW, "dev", name, "del"])
