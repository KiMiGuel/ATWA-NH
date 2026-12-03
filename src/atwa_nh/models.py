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


@dataclass(slots=True)
class InjectionTestResult:
    sent: int
    replies: int
    bssids: set[str] = field(default_factory=set)
    evidence: str = ""

    @property
    def verified(self) -> bool:
        """A probe response is real over-the-air evidence that we injected."""
        return self.replies > 0


@dataclass(slots=True)
class CaptureSummary:
    frames: int = 0
    eapol_frames: int = 0
    eapol_key_frames: int = 0
    messages: list[str] = field(default_factory=list)
    pmkid: bool = False
    pmkid_value: str | None = None
    ap_mac: str | None = None
    sta_mac: str | None = None
    ap_nonce: str | None = None
    bssids: set[str] = field(default_factory=set)

    @property
    def handshake_complete(self) -> bool:
        return {"M1", "M2", "M3", "M4"}.issubset(set(self.messages))

    @property
    def has_eapol(self) -> bool:
        return self.eapol_key_frames > 0 or self.eapol_frames > 0

    def hashcat_16800(self) -> str | None:
        """Hashcat mode 16800 (PMKID) line, or None if no PMKID available.

        Format: WPA*02*<pmkid>*<stamac>*<apmac>*<apnonce>
        """
        if not self.pmkid_value or not self.ap_mac or not self.sta_mac or not self.ap_nonce:
            return None
        return (
            f"WPA*02*{self.pmkid_value}*"
            f"{self.sta_mac.replace(':', '')}*"
            f"{self.ap_mac.replace(':', '')}*"
            f"{self.ap_nonce}"
        )
