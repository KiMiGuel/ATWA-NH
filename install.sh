#!/bin/sh
# Install ATWA-NH into the running Kali chroot only.
# No /system writes, no /sdcard executables, no apt, no sudo.
set -eu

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
DEST=$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')

mkdir -p "$DEST/atwa_nh/commands"
cp "$SRC_DIR"/src/atwa_nh/*.py "$DEST/atwa_nh/"
cp "$SRC_DIR"/src/atwa_nh/commands/*.py "$DEST/atwa_nh/commands/"

echo "installed atwa_nh into $DEST"
