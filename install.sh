#!/bin/sh
# Install ATWA-NH into the running Kali chroot only.
# No /system writes, no /sdcard executables, no apt.
# Writes to system site-packages; use `sudo sh install.sh` for system-wide,
# or `sh install.sh --user` for a user-site install (no root needed).
set -eu

fail() {
  echo "error: $*" >&2
  exit 1
}

missing_dep() {
  fail "$1 is required inside the chroot before installing atwa-nh"
}

USER_INSTALL=0
case "${1:-}" in
  --user) USER_INSTALL=1; shift ;;
  "") ;;
  *) fail "usage: sh install.sh [--user]" ;;
esac

SRC_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-/usr/bin/python3}
PYTHON=$(command -v "$PYTHON" 2>/dev/null) || fail "python interpreter not found: $PYTHON"
case "$PYTHON" in
  /*) ;;
  *) PYTHON=$(CDPATH= cd -- "$(dirname "$PYTHON")" && pwd)/$(basename "$PYTHON") ;;
esac

"$PYTHON" -c 'import dpkt' >/dev/null 2>&1 || missing_dep dpkt
"$PYTHON" -c 'import pyroute2' >/dev/null 2>&1 || missing_dep pyroute2

if [ "$USER_INSTALL" -eq 1 ]; then
  DEST=$("$PYTHON" -c 'import site; print(site.getusersitepackages())')
  BIN_DIR="$HOME/.local/bin"
else
  # NetHunter's PATH includes the standard binary directory, not the local one.
  DEST=$("$PYTHON" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
  BIN_DIR=/usr/bin
fi

PKG_SRC="$SRC_DIR/src/atwa_nh"
PKG_DEST="$DEST/atwa_nh"
[ -d "$PKG_SRC" ] || fail "source package not found: $PKG_SRC"

# Use the nearest tag, falling back when no tag or git metadata is available
# (for example, an exported source tree).
VERSION=$(cd "$SRC_DIR" && git describe --tags --abbrev=0 2>/dev/null) || VERSION=
VERSION=${VERSION#v}
[ -n "$VERSION" ] || VERSION=0.0.0

mkdir -p "$PKG_DEST"
# Copy the whole tree so subpackages (commands/, wps/) travel with it.
cp -R "$PKG_SRC/." "$PKG_DEST/"
find "$PKG_DEST" -type d -name __pycache__ -prune -exec rm -rf {} +

# Drop metadata from a previous version; otherwise version lookups can return
# a stale release when more than one dist-info directory is present.
DIST_INFO="$DEST/atwa_nh-${VERSION}.dist-info"
for old in "$DEST"/atwa_nh-*.dist-info; do
  [ -e "$old" ] || continue
  [ "$old" = "$DIST_INFO" ] && continue
  rm -rf "$old"
done
mkdir -p "$DIST_INFO"

cat > "$DIST_INFO/METADATA" <<EOF
Metadata-Version: 2.1
Name: atwa-nh
Version: ${VERSION}
Summary: ATWA-NG for NetHunter: lightweight CLI-only WiFi test suite
EOF
cat > "$DIST_INFO/entry_points.txt" <<'EOF'
[console_scripts]
atwa-nh = atwa_nh.cli:main
EOF

# Build RECORD from the files actually installed instead of a fixed list.
RECORD="$DIST_INFO/RECORD"
: > "$RECORD"
(cd "$DEST" && find atwa_nh -type f | LC_ALL=C sort) | while IFS= read -r file; do
  printf '%s,\n' "$file" >> "$RECORD"
done
printf 'atwa_nh-%s.dist-info/METADATA,\n' "$VERSION" >> "$RECORD"
printf 'atwa_nh-%s.dist-info/entry_points.txt,\n' "$VERSION" >> "$RECORD"
printf 'atwa_nh-%s.dist-info/RECORD,\n' "$VERSION" >> "$RECORD"

# The console script runs `python -m atwa_nh` so __main__.py -> main() is used.
# Embed the resolved interpreter so user-site and venv installs work too.
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/atwa-nh" <<EOF
#!/bin/sh
exec "$PYTHON" -m atwa_nh "\$@"
EOF
chmod +x "$BIN_DIR/atwa-nh"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "note: $BIN_DIR is not on PATH; add it or run \"$PYTHON -m atwa_nh\"" >&2 ;;
esac

echo "installed atwa_nh into $DEST (version ${VERSION})"
echo "installed atwa-nh CLI into $BIN_DIR/atwa-nh"
