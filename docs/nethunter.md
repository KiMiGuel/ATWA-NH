# Running ATWA-NH in NetHunter

ATWA-NH is a CLI-only tool. There is no GUI and no password cracker. It runs in
the ARM64 Kali chroot from NetHunter Terminal or from a Custom Command.

> [!IMPORTANT]
> By default ATWA-NH refuses the conventional Android STA interface (`wlan0`)
> and does not run `airmon-ng check kill`, `svc wifi disable`, or change the
> global regulatory domain. `--allow-sta` is an explicit opt-out; the interface
> must still support monitor mode.

## 1. Install

Inside the chroot, install from PyPI:

```sh
python3 -m pip install atwa-nh==1.1
atwa-nh --help
```

Kali enforces PEP 668 (externally-managed environment). If `pip` refuses with
`externally-managed-environment`, use `--break-system-packages` (system-wide),
`--user` (user site only), or a `python3 -m venv` instead.

This creates `atwa-nh` and installs `dpkt` (radiotap / 802.11 decoding) and
`pyroute2` (interface discovery and monitor-mode control via nl80211). Capture
and injection use raw `AF_PACKET` sockets from the standard library; `iw`/`ip`
remain as a fallback.

To install from source instead:

```sh
git clone https://github.com/KiMiGuel/ATWA-NH.git
cd ATWA-NH
sh install.sh
```

The installer copies `atwa_nh` into the chroot's site-packages. It needs `dpkt`
and `pyroute2` installed first and does not write to `/system` or `/sdcard`.
Writing to system site-packages requires root — use `sudo sh install.sh` or
`sh install.sh --user` for a user-site install.

## 2. Find your adapter

```sh
iw dev
```

Use a monitor-capable USB adapter. The reference adapter is AR9271; MT7610U is
validated dual-band. Interface names differ between devices, so ATWA-NH selects
by the PHY's monitor capability rather than by name. The conventional STA name
is protected by default; pass `--allow-sta` only if you have confirmed that
interface supports monitor mode and accept the disruption to Android Wi-Fi.

## 3. Run from the terminal

```sh
atwa-nh
```

With no arguments, `atwa-nh` opens an **interface selection** screen (requires a
TTY). It lists every wireless adapter reported by `iw dev` with its PHY, current
mode and capabilities, so you can pick your external USB adapter by number
instead of guessing its name. Select an adapter and ATWA-NH puts it into monitor
mode automatically before showing the seven commands. Use `a` to include the
protected `wlan0`, `r` to rescan after plugging in an adapter, and `q` to quit.
Adapters whose PHY lacks monitor mode are rejected with an explanation.

The menu then lists the seven commands, `i) Change interface` and `0) Exit`.
Every command uses the adapter picked at startup — no per-command `iface`
prompt — and asks only for the values the command actually needs. It uses
ATWA-NG's electric-blue palette; `NO_COLOR` or piped output gives plain text.
If you installed from source, use `/usr/bin/python3 -m atwa_nh`.

Single commands work the same way:

```sh
atwa-nh scan --iface wlan1
atwa-nh wps-recon --iface wlan1
atwa-nh handshake --iface wlan1 --duration 30
```

In the menu, `scan` and `wps-recon` show access points live while hopping across
the adapter's supported channels. There is no duration prompt: the scan runs up
to 60 seconds. Press **Enter** to stop early, then pick an AP from the numbered
list, which is sorted by signal strength (strongest first). Its BSSID is
prefilled for `deauth` and its channel is selected for `handshake` / `pmkid`.
On a terminal the live view is redrawn in the same order.

## 4. Add a Custom Command

In the NetHunter app, add a **Custom Command** with this line:

```sh
/usr/bin/python3 -m atwa_nh scan --iface wlan1
```

`/usr/bin/python3` must be able to import `atwa_nh` (a system-site install). If
you installed to user site (`--user`) or a venv, use the `atwa-nh` command
directly instead, since it resolves `PATH` for you:

```sh
atwa-nh scan --iface wlan1
```

Use the absolute module path — the app does not inherit the chroot's `PATH`.
Substitute the adapter name shown by `iw dev`. Other useful commands:

```sh
/usr/bin/python3 -m atwa_nh pmkid --iface wlan1 --duration 30
/usr/bin/python3 -m atwa_nh deauth --iface wlan1 --bssid <bssid> --client <mac>
/usr/bin/python3 -m atwa_nh verify-capture --file <capture.pcap>
```

> [!NOTE]
> If the adapter is in managed mode, `scan` and `wps-recon` use
> `iw dev <iface> scan` automatically. `--managed` forces that path.

> [!WARNING]
> `deauth` is fail-closed: it reports `verified=False` until delivery is
> confirmed by ACK counters, TX status, or a second sniffer. The raw socket
> accepting a frame is not proof of injection.

## Where files go

Captures are written to `/sdcard/nh_files/atwa-ng` when available, otherwise
to `$HOME/.atwa-nh` inside the chroot.

## Hardware notes

- Built-in `wlan0` stays connected; Android's vendor supplicant is never killed.
- AR9271 (`ath9k_htc`) is the reference adapter; MT7610U (`mt76`) is validated
  dual-band; RTL8814AU is experimental; RTL8811AU is retired.
- Injection is gated on the adapter's `frame` nl80211 command.
