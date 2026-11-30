# Performance ledger

Baselines were measured on the laptop with stubbed radio I/O (a proxy for the
NetHunter device, not a device profile). Same benchmark command and conditions
were used before and after each change: `/tmp/opencode/perf_baseline.py`.

| Change | Baseline | After | Verdict |
|---|---|---|---|
| Reuse one raw socket across channel hops | 160 socket opens per 0.35 s dwell | **1** socket open | kept |
| Skip redundant `iw` channel sets | No repeated channels in the hop list | No calls removed | **reverted** (dead code) |
| Bound EAPOL frame retention | 20,000 frames retained, 338 KiB peak | **256** frames, 4 KiB peak | kept |
| Stream pcap verification | 7.2 MiB file → 7.2 MiB peak, 16.2 ms median | **0.1 MiB** peak, 13.1 ms median | kept |

## Notes

- The socket saving is structural: setup cost was simulated at 1 ms per open
  (175 ms for 160 opens vs 1 ms for one open). Channel changes still use `iw`
  synchronously because the local netlink layer has no set-channel command.
- EAPOL capture stops early once the 256-frame limit is reached; retransmitted
  frames are not deduplicated, since they can carry distinct sequence numbers.
- Verification reads one pcap record at a time; peak memory is now independent
  of file size.
- No deauth send rate or parallelism was changed. Injection remains one socket
  per frame, deliberately, because deauth is disruptive and must stay bounded.

Re-run the benchmark after any change to these paths and record the result here.
