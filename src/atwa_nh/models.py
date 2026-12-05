from __future__ import annotations

from dataclasses import dataclass, field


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
    essid: str | None = None
    bssids: set[str] = field(default_factory=set)
    # Crackable 4-way message pairs found, e.g. ["M1M2", "M3M4"]. A pair is
    # present when two handshake messages carry the expected replay-counter
    # relationship (equal for M1/M2 and M3/M4, +1 for M2->M3).
    message_pairs: list[str] = field(default_factory=list)
    # KRACK (CVE-2017-1307x) pre-condition: EAPOL-Key M3/M1 frames beyond the
    # first that share one ANonce, i.e. handshake-message retransmissions. A
    # pre-condition only, not proof: a lost M4 also makes an AP retransmit M3.
    retransmitted_m3: int = 0
    retransmitted_m1: int = 0

    @property
    def handshake_complete(self) -> bool:
        return {"M1", "M2", "M3", "M4"}.issubset(set(self.messages))

    @property
    def krack_suspicious(self) -> bool:
        return self.retransmitted_m3 > 0 or self.retransmitted_m1 > 0

    @property
    def handshake_crackable(self) -> bool:
        """True when a crackable 4-way message pair is present."""
        return bool(self.message_pairs)

    @property
    def has_eapol(self) -> bool:
        return self.eapol_key_frames > 0 or self.eapol_frames > 0

    def hashcat_22000(self) -> str | None:
        """Hashcat mode 22000 PMKID line (``WPA*01``), or None if unavailable.

        Format: ``WPA*01*<pmkid>*<mac_ap>*<mac_sta>*<essid_hex>***`` (the three
        trailing empty fields are the unused nonce/eapol/message-pair slots).
        The ESSID is required: it is an input to the PMKID, so without it the
        line is not crackable and is not emitted. ESSID comes from a beacon or
        (re)association frame in the capture; EAPOL-only captures won't have it.
        """
        if not self.pmkid_value or not self.ap_mac or not self.sta_mac or not self.essid:
            return None
        return (
            f"WPA*01*{self.pmkid_value}*"
            f"{self.ap_mac.replace(':', '')}*"
            f"{self.sta_mac.replace(':', '')}*"
            f"{self.essid.encode().hex()}***"
        )
