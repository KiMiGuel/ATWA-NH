# Changelog

## [3.0] - 2026-12-05

### Added
- **ATWA-NG engine merged in.** The scapy-based active attack suite from
  ATWA-NG is vendored as `atwa_nh.ng` and exposed as `atwa-nh ng <subcommand>`:
  active clientless PMKID, deauth / flood / chaos DoS, WPS pixie / bruteforce /
  oneshot, WEP (ARP replay / PTW / Hirte), WPA2 and OWE downgrade evil twins,
  PMF-bypass forced reconnect, and the Dragonblood SAE side-channel. The heavy
  dependencies (scapy, cryptography, pycryptodome) are an opt-in `active` extra;
  the core tool stays dependency-light.
- **Single-adapter evil twin.** Rogue-AP attacks detect whether the radio can
  run AP + monitor concurrently (parsing the driver's advertised interface
  combinations) and, when it can, create an `ap0` vif on the same PHY for
  `hostapd` while the selected interface stays in monitor — no second adapter
  required. Falls back to asking for a second adapter otherwise, and the vif is
  torn down after the attack.

### Changed
- **Interactive menu rebuilt airgeddon-style.** Sectioned categories (Capture &
  crack / Attacks / Tools), an interface·mode·band header, a persistent target
  line, and an ASCII wordmark surface the full attack suite in place of the flat
  single-list menu. The tagline spells the name out: *Airwave Takedown Wireless
  Auditing · NetHunter*.

### Notes — what is and isn't verified
- **Verified:** full test suite (217) + ruff + mypy clean; `ng` dispatch, RC4
  via the Cryptodome fallback, and over-air injection confirmed on a NetHunter
  device (ath9k_htc).
- **Not yet hardware-verified:** single-adapter evil twin depends on the
  adapter's driver advertising an AP+monitor combination — confirm on the target
  adapter before relying on it (it falls back to two adapters otherwise).

## [1.8] - 2026-12-05

### Fixed
- Emit a correct hashcat 22000 PMKID line and validate the 4-way handshake
  message pairs in `verify-capture`.
- Read the EAPOL-Key ANonce from the correct body offset (`body[13:45]`).

### Added
- `verify-capture` flags the KRACK key-reinstallation precondition.
- Report `wpa_supplicant` as a WPS-attack dependency.

## [1.7] - 2026-12-03

### Added
- **`wps-attack --engine supplicant` (default): a working, hardware-verified
  WPS PIN attack.** Drives the OS `wpa_supplicant` as an external registrar
  (`WPS_REG <bssid> <pin>` over its control socket) and parses the debug log to
  tell a correct PIN half (reaches M5/M7) from a wrong one (WSC_NACK), recovers
  the WPA passphrase from the AP's `Network Key`, detects AP setup lockout, and
  runs the two-phase 11000-entry keyspace. `wpa_supplicant` handles association,
  EAP, the WSC crypto and link-layer ACKs — which is why this works where raw
  monitor-mode injection stalls. The log parser is unit-tested against real
  `wpa_supplicant` v2.11 output.

### Changed
- **WPS PIN attack rebuilt as a real WSC implementation.** The previous
  `wps.py` was a non-functional scaffold (it never read AP replies and did no
  crypto). Replaced with an in-house, stdlib-only `wps/` package: vendored
  pure-Python AES-128-CBC (FIPS-vector tested), WSC crypto (DH MODP group 5,
  HMAC-SHA256 KDF, key derivation, E/R-hash, encrypted settings, message
  Authenticator), a strict WSC message codec, the two-phase 11000-entry PIN
  keyspace reduction, and an external-registrar M1–M7 state machine. No new
  dependencies; installs on NetHunter ARM.

### Notes — what is and isn't verified
- **Verified on hardware:** `--engine supplicant` cracked a real WPS router on
  a NetHunter device (ath9k_htc adapter) end to end — recovered PIN and WPA
  passphrase, with the passphrase confirmed by a successful WPA2 4-way
  handshake. This is the default engine.
- **Tested in CI:** the crypto primitives (against FIPS / reference layouts),
  the message codec, the PIN keyspace math, the registrar state machine (against
  a scripted conformant enrollee), and the supplicant debug-log parser.
- **Experimental (`--engine inhouse`):** the pure-Python monitor-mode transport
  (association + EAPOL injection). Its crypto core is tested, but on-air frame
  injection is driver-dependent — it associates but many adapters never ACK the
  EAPOL uplink, so the exchange stalls. Kept for research; not the default.

## [1.6] - 2026-12-03

### Fixed
- `wps-recon` in managed mode no longer calls itself recursively: the scan-side
  WPS filter was shadowed by the command handler of the same name, so managed
  reconnaissance never ran its filter. Now aliased and wired correctly.
- Removed a dead duplicate `_sniff_frames` definition in `scan.py` that was
  silently shadowed by the socket-aware version below it.

### Changed
- Development tooling: project config for Ruff, mypy and pyright added to
  `pyproject.toml`; import hygiene and deprecated-import cleanups across the
  source tree. No runtime behaviour change from these.

## [1.1] - 2026-12-02

Renumbered from 1.0.1 (versioning drops the zero patch segment). Same code as 1.0.1.

## [1.0.1] - 2026-11-29

### Fixed
- Malformed `--bssid` / `--client` values now report `error: invalid MAC address: '…'` instead of a cryptic `bytes.fromhex` message.

## [1.0.0] - 2026-11-29

### Added
- Bordered, width-aware access-point table used by the menu, `scan` and `wps-recon`. Long SSIDs truncate cleanly; narrow terminals get a compact layout.
- `--version`, `-i/--iface` shorthand, and documented defaults in CLI help.
- Optional `--bssid`/`--client` on `handshake` and `pmkid` to force a re-association; the menu offers it only after a target is chosen.
- Vendored anti-slop-py linter with a Python 3.12 CI job and a PR-scoped review gate.
- `PERF.md` performance ledger.

### Changed
- WPS detection now reads vendor IE 221 / OUI `00:50:f2:04` and the managed `iw` `WPS:` line; IE 4 is no longer mistaken for WPS.
- Channel hopping reuses one raw socket per scan instead of opening one per hop.
- pcap verification and cleanup read records incrementally instead of loading whole files.
- EAPOL capture stops after 256 frames to bound memory use.

### Fixed
- Access-point columns no longer drift with tab stops.
- `wps-recon` now reports WPS-enabled networks that were previously invisible.
- `handshake`/`pmkid` no longer silently return nothing on passive-only captures.
- `verify-capture` reports unreadable files in plain text instead of a Python exception.
- Raw-socket permission failures now explain the need for `sudo` / `CAP_NET_RAW`.

### Removed
- No-op `--iface` and `--allow-sta` flags on `verify-capture`.

### Notes
- Deauth injection remains one frame per socket, rate-limited and explicitly unverified; no parallelism or higher send rate was added.
