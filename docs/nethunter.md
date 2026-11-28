# NetHunter launch entry

ATWA-NH is intended to run from **NetHunter Terminal** using a chrooted Kali
session. There is no GUI and no password cracker in this port.

## Install inside the chroot

```sh
cd /root/atwa-nh
sh install.sh
```

The script copies `atwa_nh` into the chroot's Python site-packages. It does
not write to `/system`, does not create executables on `/sdcard`, and does not
run `apt` or `sudo`.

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
