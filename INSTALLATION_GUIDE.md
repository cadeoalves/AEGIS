# AEGIS Installation Guide (`v0.9.0-rc.2`)

1. Download `AEGIS-0.9.0-rc.2-amd64.iso` and `SHA256SUMS` from GitHub Releases.
2. Verify checksum: `sha256sum -c SHA256SUMS --ignore-missing`.
3. Boot the ISO in UEFI/BIOS mode (Proxmox/KVM VirtIO or physical x86_64 hardware).
4. Run `aegis-installer` in the live shell to partition the target disk, assign WAN/LAN interfaces, and install GRUB.
5. Reboot and open `https://<LAN_IP>/` to complete the First-Boot Administrator Setup.
