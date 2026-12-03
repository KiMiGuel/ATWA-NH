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
  DEST=$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
  BIN_DIR=$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["scripts"])')
fi

mkdir -p "$DEST/atwa_nh/commands"
cp "$SRC_DIR"/src/atwa_nh/*.py "$DEST/atwa_nh/"
cp "$SRC_DIR"/src/atwa_nh/commands/*.py "$DEST/atwa_nh/commands/"

# Create the atwa-nh CLI entry point (pip's [project.scripts] does this normally;
# the manual copy path needs it too).
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/atwa-nh" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 -m atwa_nh.cli "$@"
EOF
chmod +x "$BIN_DIR/atwa-nh"

echo "installed atwa_nh into $DEST"
echo "installed atwa-nh CLI into $BIN_DIR"
