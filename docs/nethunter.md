# NetHunter launch entry

ATWA-NH is intended to run from **NetHunter Terminal** using a chrooted Kali
session. There is no GUI and no password cracker in this port.

## Install inside the chroot

From PyPI (`scapy` is installed automatically as a dependency):

```sh
python3 -m pip install atwa-nh
atwa-nh --help
```

This creates the `atwa-nh` command in the chroot. If you prefer source, clone
the repo and run the local installer:

```sh
git clone https://github.com/KiMiGuel/ATWA-NH.git
cd ATWA-NH
sh install.sh
```

The script copies `atwa_nh` into the chroot's Python site-packages. It does
not write to `/system`, does not create executables on `/sdcard`, and does not
run `apt` or `sudo`. `scapy` must already be installed for the source path.

## Interactive menu

Run `atwa-nh` with no arguments from NetHunter Terminal to open the numbered
menu (requires a TTY):

```sh
atwa-nh
```

If you installed from source, use `/usr/bin/python3 -m atwa_nh` instead.

The menu lists the seven on-air commands plus `0) Exit`, prompts only for the
values each command needs, and reuses the existing command handlers. It uses
ATWA-NG's electric-blue-on-black palette; `NO_COLOR` or piped output disables
escape codes. Scripted calls keep the normal `atwa-nh <command> ...` form.

## Custom Command

In the NetHunter app, add a **Custom Command** with this line:

```sh
/usr/bin/python3 -m atwa_nh scan --iface wlan1
```

Substitute `wlan1` with the adapter reported by the runtime capability probe.
The tool refuses to use `wlan0` (the Android STA interface). If the adapter is
currently in managed mode, the scan uses `iw dev <iface> scan` automatically;
`--managed` forces that path explicitly. `scapy` must be installed in the
chroot before running the installer (it is required for monitor/capture work).

Other on-air commands:

```sh
/usr/bin/python3 -m atwa_nh wps-recon --iface wlan1
/usr/bin/python3 -m atwa_nh handshake --iface wlan1 --duration 30
/usr/bin/python3 -m atwa_nh pmkid --iface wlan1 --duration 30
/usr/bin/python3 -m atwa_nh deauth --iface wlan1 --bssid <bssid> --client <mac>
/usr/bin/python3 -m atwa_nh verify-capture --file <capture.pcap>
```

## Hardware notes

- Built-in `wlan0` stays untouched; Android's vendor `wpa_supplicant` is never
  killed. No `airmon-ng check kill`, no `svc wifi disable`, no global regdomain
  change.
- AR9271 (`ath9k_htc`) is the reference adapter. mt76 and RTL8814AU are
  capability-probed at runtime; injection is gated on the `frame` nl80211
  command.
- Captures land under `/sdcard/nh_files/atwa-ng` when available, otherwise
  `$HOME/.atwa-nh` inside the chroot.
