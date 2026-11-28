from __future__ import annotations

from dataclasses import dataclass, field
import time


@dataclass(slots=True)
class AccessPoint:
    bssid: str
    ssid: str | None = None
    channel: int | None = None
    security: str | None = None
    signal: int | None = None
    beacon_count: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    wps: str | None = None
    pmkid: str | None = None
    clients: set[str] = field(default_factory=set)


@dataclass
class ScanResult:
    aps: dict[str, AccessPoint] = field(default_factory=dict)


@dataclass(slots=True, frozen=True)
class InjectionResult:
    sent: int
    verified: bool = False
    evidence: str = (
        "unverified: kernel accepted frame(s); no ACK, TX-status, "
        "or second-sniffer corroboration"
    )
