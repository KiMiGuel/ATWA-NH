# ATWA-NH — ATWA-NG for NetHunter

A lightweight, CLI-only port of ATWA-NG for Kali NetHunter. It runs inside the
ARM64 Kali chroot from NetHunter Terminal, uses a detected monitor-capable USB
adapter, and leaves Android Wi-Fi (`wlan0`) and its vendor supplicant untouched.

No GUI. No password cracking. No vendored x86 binaries. Run it with no
arguments in a terminal for a small numbered menu; scripted use keeps the
`atwa_nh <command> ...` form.

## Commands

- `scan` — access point discovery (managed `iw` scan or monitor-mode beacons)
- `wps-recon` — filter access points advertising WPS
- `eapol-hunt` — collect EAPOL frames seen in monitor mode
- `handshake` / `pmkid` — write captures under the resolved output directory
- `deauth` — inject deauthentication frames (gated on adapter injection support)
- `verify-capture` — check a capture file for EAPOL traffic

Every on-air command accepts `--iface`; the default capability probe rejects
the Android STA interface. `scan` and `wps-recon` auto-select the managed
`iw dev <iface> scan` path when the adapter is currently in managed mode,
and `--managed` forces it. `scapy` is the only runtime dependency; install the
package from inside the chroot after `scapy` is available.

## Install

From PyPI (needs `scapy`, pulled automatically):

```sh
python3 -m pip install atwa-nh
atwa-nh --help
```

From source inside the Kali chroot (no pip required):

```sh
git clone https://github.com/KiMiGuel/ATWA-NH.git
cd ATWA-NH
sh install.sh
```

The source installer copies `atwa_nh` into the chroot's site-packages and must
run where `scapy` is already available. It writes nothing to `/system`.

## Run

Open the numbered menu by running the command with no arguments, or run a
single command directly:

```sh
atwa-nh
atwa-nh scan --iface wlan1
```

For a NetHunter **Custom Command**, use the absolute module path — the app does
not inherit the chroot's `PATH`:

```sh
/usr/bin/python3 -m atwa_nh scan --iface wlan1
```

Substitute the detected adapter name for `wlan1`. See
[docs/nethunter.md](docs/nethunter.md) for the full steps.

## Tests

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest tests/ -v
```

The environment variable avoids a broken host-level `logfire` pytest plugin;
it is not needed inside the clean chroot.

## Provenance

ATWA-NH is a separate, reduced port of ATWA-NG — no GUI, no cracker, no
desktop dependencies. `scan_managed` was adapted from ATWA-NG @
`31acd35b4269bdb08c3bf7e463a54c2be438a0f5`; the beacon/EAPOL parsing here is a
deliberately minimal local implementation, vendored as a pinned snapshot. No
shared-library refactor with ATWA-NG is planned yet.
