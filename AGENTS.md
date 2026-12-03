# ATWA-NH — agent rules

CLI-only WiFi test suite for Kali NetHunter. Contract: no GUI, no cracking, no vendored binaries; deps limited to stdlib + dpkt + pyroute2. Version lives in `pyproject.toml` only.

## Device workflow

- Edit in-tree at the repo root; keep the editable install current: `pip install -e . --break-system-packages`.
- This device pushes nothing: no `git push`, no scp/rsync to remotes, no GitHub. KaliMa pulls and runs `graphify update . --no-cluster --force`.
- Never publish or export private files.

## Safety

- Never hardcode the adb port — write `<current-port>`.
- Never use adb port 5555 (unauthenticated on LAN).
- No absolute paths in committed docs or code comments; resolve relative to the repo.

## Code

- Single-source CLI surface: commands, help text and defaults in `src/atwa_nh/cli.py`; durations must match ATWA-NG proven values (scan 10s, wps 15s, eapol 300s, capture 60s, deauth 64, injection 30).
- stdout = results; stderr = progress and `[verbose]` lines.
- Add tests with the change; `python -m pytest tests/ -q` must be green before finishing.

### END
