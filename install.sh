#!/bin/sh
# Install ATWA-NH into the running Kali chroot only.
# No /system writes, no /sdcard executables, no apt.
# Writes to system site-packages; use `sudo sh install.sh` for system-wide,
# or `sh install.sh --user` for a user-site install (no root needed).
set -eu

USER_INSTALL=0
if [ "${1:-}" = "--user" ]; then
  USER_INSTALL=1
  shift
fi

SRC_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-/usr/bin/python3}
"$PYTHON" -c 'import dpkt' >/dev/null 2>&1 || {
  echo "error: dpkt is required inside the chroot before installing atwa-nh" >&2
  exit 1
}
"$PYTHON" -c 'import pyroute2' >/dev/null 2>&1 || {
  echo "error: pyroute2 is required inside the chroot before installing atwa-nh" >&2
  exit 1
}
if [ "$USER_INSTALL" -eq 1 ]; then
  DEST=$("$PYTHON" -c 'import site; print(site.getusersitepackages())')
  BIN_DIR="$HOME/.local/bin"
else
  # /usr/local/bin is not on PATH on NetHunter; /usr/bin is. Install there.
  DEST=$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
  BIN_DIR="/usr/bin"
fi

mkdir -p "$DEST/atwa_nh/commands"
cp "$SRC_DIR"/src/atwa_nh/*.py "$DEST/atwa_nh/"
cp "$SRC_DIR"/src/atwa_nh/commands/*.py "$DEST/atwa_nh/commands/"

# Derive version from git tag (setuptools-scm equivalent for source installs).
VERSION=$(cd "${SRC_DIR}" && git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || echo "0.0.0")

# Create minimal pip dist-info so importlib.metadata.version("atwa-nh") works.
DIST_INFO="$DEST/atwa_nh-${VERSION}.dist-info"
mkdir -p "$DIST_INFO"
cat > "$DIST_INFO/METADATA" <<EOF
Metadata-Version: 2.1
Name: atwa-nh
Version: ${VERSION}
Summary: ATWA-NG for NetHunter: lightweight CLI-only WiFi test suite
EOF
cat > "$DIST_INFO/entry_points.txt" <<EOF
[console_scripts]
atwa-nh = atwa_nh.cli:main
EOF
cat > "$DIST_INFO/RECORD" <<EOF
atwa_nh/__init__.py,
atwa_nh/cli.py,
atwa_nh/commands/__init__.py,
atwa_nh/commands/_common.py,
atwa_nh/commands/active.py,
atwa_nh/commands/capture.py,
atwa_nh/commands/recon.py,
atwa_nh/commands/scan.py,
atwa_nh/deps.py,
atwa_nh/display.py,
atwa_nh/menu.py,
atwa_nh/models.py,
atwa_nh/netlink.py,
atwa_nh/paths.py,
atwa_nh/radio.py,
atwa_nh/radiotap.py,
atwa_nh/rawsock.py,
atwa_nh/scan.py,
atwa_nh/theme.py,
EOF

# Create the atwa-nh CLI entry point (pip's [project.scripts] does this normally;
# the manual copy path needs it too). Calls `python3 -m atwa_nh` which goes
# through __main__.py -> main(). cli.py alone has no __main__ guard.
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/atwa-nh" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -m atwa_nh "$@"
EOF
chmod +x "$BIN_DIR/atwa-nh"

echo "installed atwa_nh into $DEST (version ${VERSION})"
echo "installed atwa-nh CLI into $BIN_DIR/atwa-nh"
