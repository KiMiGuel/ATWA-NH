<p align="center">
  <img src="https://raw.githubusercontent.com/KiMiGuel/ATWA-NH/main/docs/assets/kali-nethunter-logo.svg" alt="Kali NetHunter" width="150">
  <img src="https://raw.githubusercontent.com/KiMiGuel/ATWA-NH/main/docs/assets/atwa-ng-logo.png" alt="ATWA-NG" width="110">
</p>

# ATWA-NH — ATWA-NG for NetHunter 📡

[![PyPI](https://img.shields.io/pypi/v/atwa-nh.svg)](https://pypi.org/project/atwa-nh/)
[![Python](https://img.shields.io/pypi/pyversions/atwa-nh.svg)](https://pypi.org/project/atwa-nh/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/KiMiGuel/ATWA-NH/actions/workflows/workflow.yml/badge.svg)](https://github.com/KiMiGuel/ATWA-NH/actions/workflows/workflow.yml)

Wi-Fi auditing from your phone. ATWA-NH is the **CLI-only** build of
[ATWA-NG](https://github.com/KiMiGuel/ATWA-NG): it runs inside the ARM64 Kali
chroot on NetHunter, drives a monitor-capable USB adapter, and **never touches**
Android's own Wi-Fi (`wlan0`) or its vendor supplicant.

⚡ The core is tiny — two pure-Python deps, no GUI. The heavy stuff (the full
ATWA-NG scapy attack engine + handshake cracking) is an **opt-in extra**.

> [!WARNING]
> `wlan0` (Android's Wi-Fi) is protected by default — ATWA-NH won't run
> `airmon-ng check kill`, kill your connection, or touch the regulatory domain.
> `--allow-sta` overrides the block, but the interface still has to do monitor mode.

## 🚀 Install

```sh
pip install atwa-nh
```

Kali is PEP 668 (externally-managed). If `pip` refuses, pick one:

```sh
pip install --break-system-packages atwa-nh          # system-wide
pip install --user atwa-nh                            # user site
python3 -m venv venv && venv/bin/pip install atwa-nh  # isolated venv
```

Core install pulls just `dpkt` + `pyroute2`. Want the active attacks (scapy
floods, rogue AP, WPS-pixie, WEP…)? Grab the extra:

```sh
pip install 'atwa-nh[active]'      # scapy + crypto for the ng engine
```

From source:

```sh
git clone https://github.com/KiMiGuel/ATWA-NH.git && cd ATWA-NH && sh install.sh
```

## 🎛️ Run

```sh
atwa-nh                         # interactive menu
atwa-nh scan --iface wlan1      # or fire one command directly
```

Launch it bare → you get an **interface chooser**: every adapter with its PHY,
mode, bands and monitor/injection support. Pick your USB card and ATWA-NH flips it
to monitor, then drops you into the menu. (`a` reveals the protected `wlan0`, `r`
rescans, `q` quits — only monitor-capable PHYs are selectable.)

The menu is **airgeddon-style** — sectioned, with a live header (iface · mode ·
band) and a sticky target:

```
 1) Interface & mode      2) Scan for targets
 ── Capture & crack ──
 3) Capture      4) Verify a capture      5) Crack a capture
 ── Attacks ──
 6) DoS          7) WPS      8) WEP        9) Rogue AP
 ── Tools ──
 i) Injection test   t) Re-pick target   x) Raw ng CLI   0) Exit
```

Scan once, pick a target, and its BSSID + channel autofill everywhere. Hit **t**
to retarget from the last scan without rescanning. `NO_COLOR=1` (or piping) = plain
text.

## 🧰 Commands

**Native** (lightweight, always available):

| Command | What it does |
|---|---|
| `scan` | Discover access points |
| `injection-test` | Prove the adapter really injects — counts real AP replies |
| `wps-recon` | List WPS-enabled APs |
| `wps-attack` | WPS PIN attack (drives `wpa_supplicant` as registrar) |
| `eapol-hunt` | Collect EAPOL frames passively |
| `handshake` | Capture a WPA 4-way handshake |
| `pmkid` | Capture PMKIDs |
| `deauth` | Inject deauth / disassoc frames |
| `verify-capture` | Check a capture for a real handshake / PMKID |

**ATWA-NG engine** (needs `[active]`) — `atwa-nh ng <sub>`:

Active clientless PMKID, scapy floods (deauth / beacon / auth / **chaos**), WEP
(ARP replay / PTW / Hirte), WPS (**pixie** / oneshot), the **omni** and **smart**
attack chains, rogue-AP downgrade twins (WPA2 / OWE / **PMF-bypass**),
**dragonblood** SAE pruning, and cracking (`crack` via John, `crack-cap` via
aircrack). Full list: `atwa-nh ng --help`.

### 🥷 Single-adapter evil twin
Rogue-AP attacks check whether your radio can run **AP + monitor at the same
time**. If it can, ATWA-NH spins up an `ap0` interface on the *same* card for the
fake AP (and tears it down after) — **no second adapter needed**. If it can't, it
asks you for one.

## 📶 Adapters

| Adapter | Status |
|---|---|
| AR9271 (`ath9k_htc`) | ✅ Reference — monitor + injection confirmed over the air |
| MT7610U (`mt76`) | ✅ Dual-band, validated |
| RTL8814AU | 🧪 Experimental — capability-probed at runtime |
| RTL8811AU | ⛔ **Avoid** — scanning panics CFI-hardened Android kernels |

Injection is gated on the PHY's **monitor capability** — *not* the nl80211 `frame`
command (ath9k_htc injects fine without ever advertising it) — then **proven** by
`injection-test`, which counts genuine over-the-air replies. Captures land in
`/sdcard/nh_files/atwa-ng` when it exists, otherwise `~/.atwa-nh` in the chroot.

## 📱 NetHunter custom command

The NetHunter app doesn't inherit the chroot's `PATH`, so point it at the module
(needs a system-site install):

```sh
/usr/bin/python3 -m atwa_nh scan --iface wlan1
```

Installed to `--user` or a venv? Just call `atwa-nh` directly — it resolves `PATH`
for you. Full walkthrough: [docs/nethunter.md](docs/nethunter.md).

## 🔎 Good to know

- **Exit codes:** `0` success · `1` nothing found / device or dep failure · `2` bad usage.
- `ATWA_NH_DEBUG=1` → full traceback instead of the one-line error.
- MAC addresses are validated and non-positive durations/counts rejected *before* any radio work starts.
- `deauth` reports `verified=False` until an ACK / TX-status actually confirms delivery — a socket accepting a frame is **not** proof it went out.

## Tests

Developer-only, not shipped in release clones:

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest tests/ -q
```

(The env var sidesteps a broken host-level `logfire` pytest plugin; not needed in a clean chroot.)

## Provenance

ATWA-NH is the NetHunter-focused port of [ATWA-NG](https://github.com/KiMiGuel/ATWA-NG),
with its scapy attack engine merged back in as of v3. NetHunter is a Kali Linux
project; its logo identifies the platform. The ATWA-NG mark comes from the ATWA-NG
project.

## License

MIT — see [LICENSE](LICENSE).
