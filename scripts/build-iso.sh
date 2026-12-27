#!/usr/bin/env bash
set -euo pipefail

VER="${1:-0.9.0-rc.2}"
BIN_DIR="${2:-/opt/projects/aegis/dist/bin-090-rc2}"
PUB_KEY="${3:-/tmp/aegis-public-signing-key/root.pub}"
OUT_ISO="${4:-/opt/projects/aegis/dist/AEGIS-${VER}-amd64.iso}"
WORK="/tmp/aegis-iso-work"

rm -rf "$WORK"
mkdir -p "$WORK/rootfs" "$WORK/iso/live" "$WORK/iso/boot/grub"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin mtools ca-certificates

debootstrap --arch=amd64 --variant=minbase \
  --include=linux-image-amd64,live-boot,systemd-sysv,nftables,unbound,dnsmasq,chrony,wireguard-tools,curl,argon2,openssl,nginx,iproute2,parted,dosfstools,e2fsprogs,grub-pc-bin,grub-efi-amd64-bin,ca-certificates,sudo,locales,kbd \
  trixie "$WORK/rootfs" http://deb.debian.org/debian

# Clean apt caches inside rootfs
chroot "$WORK/rootfs" apt-get clean
rm -rf "$WORK/rootfs/var/lib/apt/lists/"*

# Install AEGIS binaries, systemd units, public trust root, and default GitHub update config
mkdir -p "$WORK/rootfs/usr/local/bin" "$WORK/rootfs/etc/aegis/trust" "$WORK/rootfs/var/lib/aegis/downloads"
cp -f "$BIN_DIR/"* "$WORK/rootfs/usr/local/bin/"
chmod 755 "$WORK/rootfs/usr/local/bin/aegis"* "$WORK/rootfs/usr/local/bin/aglc"
cp -f /opt/projects/aegis/packaging/systemd/*.service "$WORK/rootfs/etc/systemd/system/"
cp -f /opt/projects/aegis/packaging/systemd/*.timer "$WORK/rootfs/etc/systemd/system/" 2>/dev/null || true
echo "$VER" > "$WORK/rootfs/etc/aegis/version"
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
channel = "beta"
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

if [ -f "/opt/projects/aegis/dist/aegis-connect_${VER}_amd64.deb" ]; then
  cp -f "/opt/projects/aegis/dist/aegis-connect_${VER}_amd64.deb" "$WORK/rootfs/var/lib/aegis/downloads/"
fi

# Create aegis system user & directories inside rootfs
chroot "$WORK/rootfs" bash -c "
  id -u aegis >/dev/null 2>&1 || useradd --system --home /var/lib/aegis --shell /usr/sbin/nologin aegis
  mkdir -p /var/lib/aegis/firewall /var/lib/aegis/backups /var/lib/aegis/active_defense /var/lib/aegis/adaptive_defense /var/lib/aegis/endpoint_guardian /var/lib/aegis/omnidefense /var/lib/aegis/updates
  chown -R aegis:aegis /var/lib/aegis
  systemctl enable aegis-fw-agent.service aegis-web.service nginx.service || true
"

# Install interactive AEGIS Installer (/usr/local/sbin/aegis-installer)
cat <<'INST' > "$WORK/rootfs/usr/local/sbin/aegis-installer"
#!/usr/bin/env bash
set -euo pipefail
echo "======================================================"
echo "  AEGIS Firewall & Security Platform Installer"
echo "======================================================"
lsblk -d -o NAME,SIZE,MODEL
read -rp "Target disk (e.g. /dev/vda or /dev/sda): " DISK
[ -b "$DISK" ] || { echo "Invalid disk: $DISK"; exit 1; }
read -rp "WARNING: ALL DATA ON $DISK WILL BE ERASED. Type YES to continue: " CONFIRM
[ "$CONFIRM" = "YES" ] || { echo "Aborted."; exit 1; }

read -rp "Hostname [aegis-fw]: " HOSTN
HOSTN="${HOSTN:-aegis-fw}"

echo "Detected network interfaces:"
ip -br link show | awk '$1 != "lo" {print " -", $1, $2, $3}'
read -rp "LAN / Management interface: " LAN_IF
read -rp "LAN IP/CIDR [192.168.10.1/24]: " LAN_CIDR
LAN_CIDR="${LAN_CIDR:-192.168.10.1/24}"
read -rp "WAN interface (optional, Enter for none): " WAN_IF

parted -s "$DISK" mklabel gpt
parted -s "$DISK" mkpart EFI fat32 1MiB 256MiB
parted -s "$DISK" set 1 esp on
parted -s "$DISK" mkpart root ext4 256MiB 100%
sleep 1
PART1="${DISK}1"; PART2="${DISK}2"
[ -b "$PART1" ] || { PART1="${DISK}p1"; PART2="${DISK}p2"; }
mkfs.vfat -F32 "$PART1"
mkfs.ext4 -F "$PART2"

mkdir -p /mnt/aegis-target
mount "$PART2" /mnt/aegis-target
mkdir -p /mnt/aegis-target/boot/efi
mount "$PART1" /mnt/aegis-target/boot/efi
unsquashfs -f -d /mnt/aegis-target /run/live/medium/live/filesystem.squashfs

echo "$HOSTN" > /mnt/aegis-target/etc/hostname
cat <<NET > /mnt/aegis-target/etc/network/interfaces
auto lo
iface lo inet loopback

auto $LAN_IF
iface $LAN_IF inet static
    address $LAN_CIDR
NET
if [ -n "$WAN_IF" ]; then
  cat <<WAN >> /mnt/aegis-target/etc/network/interfaces

allow-hotplug $WAN_IF
iface $WAN_IF inet dhcp
WAN
fi

for d in dev proc sys run; do mount --bind "/$d" "/mnt/aegis-target/$d"; done
chroot /mnt/aegis-target grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=AEGIS --recheck || true
chroot /mnt/aegis-target update-grub
for d in run sys proc dev; do umount "/mnt/aegis-target/$d"; done
umount /mnt/aegis-target/boot/efi
umount /mnt/aegis-target

echo "Installation complete! Reboot and open https://${LAN_CIDR%/*}/ to complete first-boot setup."
INST
chmod 755 "$WORK/rootfs/usr/local/sbin/aegis-installer"

# Copy kernel & initrd
cp -f "$WORK/rootfs/boot/vmlinuz-"* "$WORK/iso/live/vmlinuz"
cp -f "$WORK/rootfs/boot/initrd.img-"* "$WORK/iso/live/initrd.img"

# Build SquashFS
mksquashfs "$WORK/rootfs" "$WORK/iso/live/filesystem.squashfs" -comp gzip -noappend

# GRUB configuration
cat <<EOF > "$WORK/iso/boot/grub/grub.cfg"
set timeout=10
set default=0

menuentry "AEGIS ${VER} — Install / Live Firewall (Debian 13 amd64)" {
    linux /live/vmlinuz boot=live components quiet
    initrd /live/initrd.img
}

menuentry "AEGIS ${VER} — Recovery & Diagnostic Shell" {
    linux /live/vmlinuz boot=live components single
    initrd /live/initrd.img
}
EOF

grub-mkrescue -o "$OUT_ISO" "$WORK/iso" -- -volid "AEGIS_${VER}"
rm -rf "$WORK"
echo "ISO_BUILT: $OUT_ISO"
