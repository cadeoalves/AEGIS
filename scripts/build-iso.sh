#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
VER="${1:?Usage: build-iso.sh VERSION BINARY_DIR PUBLIC_KEY OUTPUT_ISO}"
BIN_DIR="${2:?Provide the verified release binary directory}"
PUB_KEY="${3:-${PROJECT_DIR}/metadata/root.pub}"
OUT_ISO="${4:-${PROJECT_DIR}/dist/AEGIS-${VER}-amd64.iso}"
WORK_PARENT="${AEGIS_ISO_WORKDIR:-${TMPDIR:-$PROJECT_DIR/target}}"
mkdir -p "$WORK_PARENT"
WORK="$(mktemp -d "$WORK_PARENT/aegis-iso-work.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$(dirname -- "$OUT_ISO")"
mkdir -p "$WORK/rootfs" "$WORK/iso/live" "$WORK/iso/boot/grub"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin mtools ca-certificates librsvg2-bin debian-archive-keyring

debootstrap --arch=amd64 --variant=minbase \
  --include=linux-image-amd64,live-boot,systemd-sysv,dbus,ifupdown,isc-dhcp-client,nftables,unbound,dns-root-data,dnsmasq,chrony,wireguard-tools,curl,argon2,openssl,nginx,iproute2,iputils-ping,bind9-dnsutils,tcpdump,traceroute,ethtool,parted,dosfstools,e2fsprogs,grub2-common,grub-pc-bin,grub-efi-amd64-bin,ca-certificates,sudo,locales,kbd,dialog,python3,python3-tk,xserver-xorg-core,xserver-xorg-input-libinput,xserver-xorg-video-vesa,xserver-xorg-video-fbdev,xinit,xauth,xfonts-base,fonts-dejavu-core,xfsprogs,less,fdisk,squashfs-tools \
  trixie "$WORK/rootfs" https://deb.debian.org/debian

# Clean apt caches inside rootfs
chroot "$WORK/rootfs" apt-get clean
rm -rf "$WORK/rootfs/var/lib/apt/lists/"*

# Install AEGIS binaries, systemd units, public trust root, and default GitHub update config
mkdir -p "$WORK/rootfs/usr/local/bin" "$WORK/rootfs/etc/aegis/trust" "$WORK/rootfs/var/lib/aegis/downloads"
cp -f "$BIN_DIR/"* "$WORK/rootfs/usr/local/bin/"
chmod 755 "$WORK/rootfs/usr/local/bin/aegis"* "$WORK/rootfs/usr/local/bin/aglc"
cp -f "$PROJECT_DIR"/packaging/systemd/*.service "$PROJECT_DIR"/packaging/systemd/*.slice "$WORK/rootfs/etc/systemd/system/"
cp -f "$PROJECT_DIR"/packaging/systemd/*.timer "$WORK/rootfs/etc/systemd/system/" 2>/dev/null || true
mkdir -p "$WORK/rootfs/etc/apt/sources.list.d"
cp -f "$PROJECT_DIR"/packaging/apt/debian-security.sources "$WORK/rootfs/etc/apt/sources.list.d/debian-security.sources"
echo "$VER" > "$WORK/rootfs/etc/aegis/version"
install -m 0644 "$PROJECT_DIR/packaging/config/protocols.toml" "$WORK/rootfs/etc/aegis/protocols.toml"
mkdir -p "$WORK/rootfs/etc/sysctl.d"
echo "net.ipv4.ping_group_range = 0 2147483647" > "$WORK/rootfs/etc/sysctl.d/99-aegis-ping.conf"
cp -f "$PUB_KEY" "$WORK/rootfs/etc/aegis/trust/root.pub"
chmod 644 "$WORK/rootfs/etc/aegis/trust/root.pub"

cat <<EOF > "$WORK/rootfs/etc/aegis/update.toml"
[server]
provider = "github"
github_repo = "cadeoalves/AEGIS"
url = "https://raw.githubusercontent.com/cadeoalves/AEGIS/main"
protocol = "AGP"
protocol_version = "1.0"

[updates]
channel = "stable"
check_interval_minutes = 60
automatic_check = true
automatic_download = false
automatic_install = false
security_auto_install = false
allow_downgrade = false
rollback_enabled = true
retain_previous_versions = 2

[security]
require_signed_manifest = true
require_signed_artifacts = true
verify_tls = true
EOF

if [ -f "${PROJECT_DIR}/dist/aegis-connect_${VER}_amd64.deb" ]; then
  cp -f "${PROJECT_DIR}/dist/aegis-connect_${VER}_amd64.deb" "$WORK/rootfs/var/lib/aegis/downloads/"
fi

# Create aegis system user & directories inside rootfs
grep -q '^aegis:' "$WORK/rootfs/etc/passwd" || chroot "$WORK/rootfs" useradd --system --home /var/lib/aegis --shell /usr/sbin/nologin aegis
chroot "$WORK/rootfs" bash -c "
  mkdir -p /var/lib/aegis/firewall /var/lib/aegis/backups /var/lib/aegis/active_defense /var/lib/aegis/adaptive_defense /var/lib/aegis/endpoint_guardian /var/lib/aegis/omnidefense /var/lib/aegis/updates /var/lib/aegis/tunnel_guardian /var/lib/aegis/dns_shield /var/lib/aegis/content_shield /var/lib/aegis/browser_shield /var/lib/aegis/vpn /var/lib/aegis/suricata /var/lib/aegis/lb /var/lib/aegis/captures /var/lib/aegis/network_rollback
  chown -R aegis:aegis /var/lib/aegis
"
# Operate on the target unit files without executing systemctl in the chroot.
for service in aegis-fw-agent.service aegis-web.service aegis-pkg.service nginx.service unbound.service dnsmasq.service chrony.service; do
  systemctl --root="$WORK/rootfs" disable "$service"
  if systemctl --root="$WORK/rootfs" is-enabled --quiet "$service"; then
    echo "Unexpected enabled live-image service: $service" >&2; exit 1
  fi
done
systemctl --root="$WORK/rootfs" enable aegis-live-boot.service
systemctl --root="$WORK/rootfs" is-enabled --quiet aegis-live-boot.service

# Install AEGIS Professional Interactive Installer, Rescue & Firstboot Console
mkdir -p "$WORK/rootfs/usr/local/sbin"
cp -f "$PROJECT_DIR"/clients/installer/aegis-installer "$WORK/rootfs/usr/local/sbin/aegis-installer"
cp -f "$PROJECT_DIR"/clients/installer/aegis-installer-gui "$WORK/rootfs/usr/local/sbin/aegis-installer-gui"
mkdir -p "$WORK/rootfs/usr/share/aegis/installer"
cp -f "$PROJECT_DIR"/LICENSE "$WORK/rootfs/usr/share/aegis/installer/LICENSE"
rsvg-convert -w 64 -h 64 "$PROJECT_DIR"/branding/aegis-shield.svg > "$WORK/rootfs/usr/share/aegis/installer/aegis-shield.png"
cp -f "$PROJECT_DIR"/clients/installer/aegis-live-entrypoint "$WORK/rootfs/usr/local/sbin/aegis-live-entrypoint"
cp -f "$PROJECT_DIR"/clients/installer/aegis-rescue "$WORK/rootfs/usr/local/sbin/aegis-rescue"
cp -f "$PROJECT_DIR"/clients/installer/aegis-firstboot "$WORK/rootfs/usr/local/sbin/aegis-firstboot"
chmod 755 "$WORK/rootfs/usr/local/sbin/aegis-"*

# Copy kernel & initrd
cp -f "$WORK/rootfs/boot/vmlinuz-"* "$WORK/iso/live/vmlinuz"
cp -f "$WORK/rootfs/boot/initrd.img-"* "$WORK/iso/live/initrd.img"

# Build SquashFS
mksquashfs "$WORK/rootfs" "$WORK/iso/live/filesystem.squashfs" -comp gzip -noappend

# GRUB configuration
cat <<EOF > "$WORK/iso/boot/grub/grub.cfg"
set timeout=10
set default=0

menuentry "AEGIS ${VER} — Graphical Installation" {
    linux /live/vmlinuz boot=live components quiet loglevel=3 systemd.show_status=false aegis.mode=graphical
    initrd /live/initrd.img
}

menuentry "AEGIS ${VER} — Text / Serial Console Installer" {
    linux /live/vmlinuz boot=live components quiet loglevel=3 systemd.show_status=false aegis.mode=text console=tty0 console=ttyS0,115200n8
    initrd /live/initrd.img
}

menuentry "AEGIS ${VER} — Guided Dialog Installer" {
    linux /live/vmlinuz boot=live components quiet loglevel=3 systemd.show_status=false aegis.mode=interactive
    initrd /live/initrd.img
}

menuentry "AEGIS ${VER} — Rescue & Recovery Mode" {
    linux /live/vmlinuz boot=live components aegis.mode=rescue
    initrd /live/initrd.img
}

menuentry "AEGIS ${VER} — Hardware & Network Diagnostics" {
    linux /live/vmlinuz boot=live components single
    initrd /live/initrd.img
}

menuentry "Boot from Local Disk" {
    exit
}
EOF

grub-mkrescue -o "$OUT_ISO" "$WORK/iso" -- -volid "AEGIS_${VER}"
rm -rf "$WORK"
echo "ISO_BUILT: $OUT_ISO"
