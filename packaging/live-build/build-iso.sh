#!/bin/sh
# Build script for minimal Debian 13 (trixie) amd64 AEGIS ISO using live-build.
# Run on a Debian 13 amd64 build VM with `live-build` installed.
set -eu

ARCH="${AEGIS_ARCH:-amd64}"
OUT_DIR="${AEGIS_ISO_OUT:-./dist}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
VERSION="0.1.0-${COMMIT}"

command -v lb >/dev/null || { echo "Missing live-build (apt install live-build)" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "Missing sha256sum" >&2; exit 1; }

mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

lb config \
    --architecture "$ARCH" \
    --distribution trixie \
    --binary-images iso-hybrid \
    --bootloaders "grub-efi,syslinux" \
    --debian-installer false \
    --iso-application "AEGIS Firewall" \
    --iso-volume "AEGIS_${COMMIT}"

mkdir -p config/package-lists config/includes.chroot/usr/local/bin config/includes.chroot/etc/systemd/system
cat > config/package-lists/aegis.list.chroot <<'EOF'
nftables
iproute2
systemd-networkd
unbound
dnsmasq-base
chrony
argon2
sqlite3
openssl
ca-certificates
curl
gdisk
grub-efi-amd64-bin
EOF

lb build
cp live-image-"${ARCH}".hybrid.iso "${OUT_DIR}/aegis-${VERSION}-${ARCH}.iso"
(cd "$OUT_DIR" && sha256sum "aegis-${VERSION}-${ARCH}.iso" > "aegis-${VERSION}-${ARCH}.iso.sha256")
echo "ISO generated: ${OUT_DIR}/aegis-${VERSION}-${ARCH}.iso"
