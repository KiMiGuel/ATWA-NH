"""Dependency reporting.

``check_deps()`` keeps its original minimal contract (binary names only) for
existing callers. The richer ``ToolStatus`` view is adapted from ATWA-NG so a
missing tool can be reported with what it enables and how to install it,
without adding any new dependency to this project.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass

REQUIRED_BINARIES = ("iw", "ip")

TOOL_INFO = {
    "iw": {"feature": "monitor mode, channel control", "install": "apt install -y iw"},
    "ip": {"feature": "interface up/down", "install": "apt install -y iproute2"},
    # Only used by the explicit, opt-in --free-interface WPS workflow. It is
    # deliberately optional: running it unconditionally kills Android's own
    # wpa_supplicant and drops the phone's Wi-Fi.
    "airmon-ng": {
        "feature": "free an interface for WPS (opt-in --free-interface)",
        "install": "apt install -y aircrack-ng",
    },
    # Drives the WPS_REG / PIN workflow via a private control socket. Missing
    # it disables WPS attacks, not the core tool.
    "wpa_supplicant": {
        "feature": "WPS attacks (WPS_REG / PIN) over a private control socket",
        "install": "apt install -y wpasupplicant",
    },
    # Optional accelerators — missing one disables a feature, not the core tool.
    "hcxpcapngtool": {"feature": "convert captures to hashcat 22000 format", "install": "apt install -y hcxtools"},
    "aircrack-ng": {"feature": "password cracking (raw .cap)", "install": "apt install -y aircrack-ng"},
    "john": {"feature": "password cracking (22000 hashes, jumbo backend)", "install": "install John the Ripper jumbo from openwall.com/john"},
    "pcapfix": {"feature": "repair a malformed capture", "install": "apt install -y pcapfix"},
    "mergecap": {"feature": "merge captures", "install": "apt install -y wireshark-common"},
}


@dataclass(frozen=True)
class ToolStatus:
    name: str
    found: bool
    required: bool
    feature: str
    install: str


def check_deps() -> list[str]:
    """Return the required binaries that are not available on PATH."""
    return sorted(
        name for name in REQUIRED_BINARIES if shutil.which(name) is None
    )


def check_all() -> list[ToolStatus]:
    """Return a status record for every known tool, required ones first."""
    results = []
    for name in sorted(REQUIRED_BINARIES):
        results.append(ToolStatus(
            name=name,
            found=shutil.which(name) is not None,
            required=True,
            feature=TOOL_INFO[name]["feature"],
            install=TOOL_INFO[name]["install"],
        ))
    for name, info in TOOL_INFO.items():
        if name in REQUIRED_BINARIES:
            continue
        results.append(ToolStatus(
            name=name,
            found=shutil.which(name) is not None,
            required=False,
            feature=info["feature"],
            install=info["install"],
        ))
    return results


def describe_missing() -> list[str]:
    """Actionable, one-line explanations for tools that are not installed."""
    return [
        f"{s.name}: {s.feature} [{s.install}]"
        for s in check_all()
        if not s.found
    ]


def describe_missing_required() -> list[str]:
    """Actionable explanations for missing *required* tools only."""
    return [
        f"{s.name}: {s.feature} [{s.install}]"
        for s in check_all()
        if s.required and not s.found
    ]
