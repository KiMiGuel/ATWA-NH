from __future__ import annotations

import argparse

from ..display import ap_table, terminal_width
from ..scan import scan_managed, scan_monitor, sort_by_signal
from ._common import resolve_capability


def main(
    args: argparse.Namespace,
    *,
    detect=None,
    managed_scan=None,
    monitor_scan=None,
) -> int:
    detect = resolve_capability if detect is None else detect
    managed_scan = scan_managed if managed_scan is None else managed_scan
    monitor_scan = scan_monitor if monitor_scan is None else monitor_scan

    cap = detect(args)
    managed = getattr(args, "managed", False) or cap.current_mode != "monitor"
    width = terminal_width()
    if managed:
        for line in ap_table(sort_by_signal(managed_scan(cap.iface)), width):
            print(line)
        return 0

    for line in ap_table(sort_by_signal(monitor_scan(cap, args.duration)), width):
        print(line)
    return 0
