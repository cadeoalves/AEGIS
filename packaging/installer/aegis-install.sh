#!/bin/sh
# AEGIS AI Firewall — Debian 13 Full Disk Installer (UEFI + BIOS GPT)
# Requires explicit disk selection, destructive confirmation, and AEGIS_EXECUTE_FORMAT=1.
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root on the target installation medium." >&2
    exit 1
fi

DISK="${1:-}"
HOSTNAME="${2:-aegis-fw}"
MGMT_IF="${3:-}"
MGMT_CIDR="${4:-}"
SQUASH="${AEGIS_SQUASHFS:-/run/live/medium/live/filesystem.squashfs}"
TARGET="/mnt/aegis-target"

if [ -z "$DISK" ] || [ ! -b "$DISK" ]; then
    echo "Usage: $0 /dev/sdX [hostname] [mgmt_if] [mgmt_cidr]" >&2
    lsblk -d -o NAME,SIZE,MODEL,TYPE 2>/dev/null || true
    exit 2
fi

echo "=== AEGIS AI Firewall Installer ==="
echo "Target disk: $DISK"
echo "Hostname:    $HOSTNAME"
echo "MGMT IF/IP:  ${MGMT_IF:-dhcp} ${MGMT_CIDR:-}"
echo "WARNING: All data on $DISK will be ERASED."
if [ "${AEGIS_NONINTERACTIVE_CONFIRM:-}" != "ERASE $DISK" ]; then
    printf "Type 'ERASE %s' to confirm: " "$DISK"
    read -r CONFIRM
    if [ "$CONFIRM" != "ERASE $DISK" ]; then
        echo "Aborted." >&2
        exit 1
    fi
fi

if [ "${AEGIS_EXECUTE_FORMAT:-0}" != "1" ]; then
    echo "Dry-run complete. Set AEGIS_EXECUTE_FORMAT=1 to execute disk installation."
    exit 0
fi

if [ ! -f "$SQUASH" ]; then
    echo "ERROR: SquashFS image not found at $SQUASH" >&2
    exit 3
fi

# Determine partition naming (/dev/sda1 vs /dev/nvme0n1p1)
case "$DISK" in
    *nvme*|*mmcblk*|*loop*) PART_PREFIX="${DISK}p" ;;
    *) PART_PREFIX="${DISK}" ;;
esac
EFI_PART="${PART_PREFIX}1"
BIOS_PART="${PART_PREFIX}2"
ROOT_PART="${PART_PREFIX}3"

echo "[1/7] Partitioning $DISK (GPT: 512M EFI + 1M BIOS + root ext4)"
sgdisk --zap-all "$DISK" >/dev/null
sgdisk -n 1:0:+512M -t 1:ef00 -c 1:EFI "$DISK" >/dev/null
sgdisk -n 2:0:+1M   -t 2:ef02 -c 2:BIOS "$DISK" >/dev/null
sgdisk -n 3:0:0     -t 3:8300 -c 3:AEGIS_ROOT "$DISK" >/dev/null
partprobe "$DISK" 2>/dev/null || true
sleep 2

echo "[2/7] Formatting filesystems"
mkfs.vfat -F32 -n EFI "$EFI_PART" >/dev/null
mkfs.ext4 -F -L AEGIS_ROOT "$ROOT_PART" >/dev/null

echo "[3/7] Mounting target and extracting SquashFS"
umount -R "$TARGET" 2>/dev/null || true
mkdir -p "$TARGET"
mount "$ROOT_PART" "$TARGET"
mkdir -p "$TARGET/boot/efi"
mount "$EFI_PART" "$TARGET/boot/efi"
unsquashfs -f -d "$TARGET" "$SQUASH" >/dev/null

echo "[4/7] Installing kernel, initrd, and fstab"
LIVE_DIR="$(dirname "$SQUASH")"
KVER="$(ls -1 "$LIVE_DIR" | grep -E '^vmlinuz' | head -n 1 || true)"
if [ ! -d "$TARGET/boot" ]; then mkdir -p "$TARGET/boot"; fi
KREL="$(ls -1 "$TARGET/lib/modules" | sort -V | tail -n 1 || true)"
if [ -n "$KREL" ] && [ -f "$LIVE_DIR/vmlinuz" ]; then
    cp "$LIVE_DIR/vmlinuz" "$TARGET/boot/vmlinuz-${KREL}"
    if [ -f "$LIVE_DIR/initrd.img" ]; then
        cp "$LIVE_DIR/initrd.img" "$TARGET/boot/initrd.img-${KREL}"
    fi
elif ! ls "$TARGET"/boot/vmlinuz-* >/dev/null 2>&1 && [ -n "$KVER" ]; then
    cp "$LIVE_DIR/$KVER" "$TARGET/boot/vmlinuz-aegis"
    [ -f "$LIVE_DIR/initrd.img" ] && cp "$LIVE_DIR/initrd.img" "$TARGET/boot/initrd.img-aegis"
fi
ROOT_UUID="$(blkid -s UUID -o value "$ROOT_PART")"
EFI_UUID="$(blkid -s UUID -o value "$EFI_PART")"
cat > "$TARGET/etc/fstab" <<FSTAB
UUID=${ROOT_UUID} / ext4 errors=remount-ro 0 1
UUID=${EFI_UUID} /boot/efi vfat umask=0077 0 2
FSTAB

echo "[5/7] Configuring hostname, network, and SSH/QGA"
echo "$HOSTNAME" > "$TARGET/etc/hostname"
cat > "$TARGET/etc/hosts" <<HOSTS
127.0.0.1 localhost
127.0.1.1 ${HOSTNAME}
HOSTS
if [ -n "$MGMT_IF" ] && [ -n "$MGMT_CIDR" ]; then
    mkdir -p "$TARGET/etc/network/interfaces.d"
    cat > "$TARGET/etc/network/interfaces.d/mgmt" <<NETCFG
auto ${MGMT_IF}
iface ${MGMT_IF} inet static
    address ${MGMT_CIDR}
NETCFG
fi
mkdir -p "$TARGET/etc/systemd/network"
cat > "$TARGET/etc/systemd/system/aegis-fw-agent.service.d-dummy.conf" <<'NOTE'
# Installed by aegis-install
NOTE
rm -f "$TARGET/etc/systemd/system/aegis-fw-agent.service.d-dummy.conf"

echo "[6/7] Installing GRUB bootloader (UEFI removable + BIOS fallback)"
for fs in dev proc sys run; do
    mount --bind "/$fs" "$TARGET/$fs"
done
mount --bind /sys/firmware/efi/efivars "$TARGET/sys/firmware/efi/efivars" 2>/dev/null || true
chroot "$TARGET" /bin/sh -c '
set -eu
depmod -a || true
KREL="$(ls -1 /lib/modules | sort -V | tail -n 1 || true)"
if [ -n "$KREL" ]; then
    update-initramfs -u -k "$KREL" || update-initramfs -c -k "$KREL"
else
    update-initramfs -c -k all 2>/dev/null || update-initramfs -u -k all 2>/dev/null || true
fi
if [ -d /sys/firmware/efi ]; then
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=AEGIS --removable --recheck 2>/dev/null || \
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram --recheck
fi
grub-install --target=i386-pc "'"$DISK"'" 2>/dev/null || true
update-grub
systemctl enable aegis-fw-agent.service aegis-web.service aegis-dns-proxy.service nginx.service qemu-guest-agent.service ssh.service chrony.service 2>/dev/null || true
'
# Copy serial console enabled kernel arg
if [ -f "$TARGET/etc/default/grub" ]; then
    sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT="quiet console=tty0 console=ttyS0,115200n8"/' "$TARGET/etc/default/grub"
    chroot "$TARGET" update-grub >/dev/null 2>&1 || true
fi

echo "[7/7] Syncing and unmounting"
sync
umount -R "$TARGET" 2>/dev/null || true
echo "AEGIS_INSTALL_COMPLETE disk=${DISK} hostname=${HOSTNAME}"
