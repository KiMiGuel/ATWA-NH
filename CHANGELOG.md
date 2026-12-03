# Changelog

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
