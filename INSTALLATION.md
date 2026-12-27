# AEGIS Installation Guide (`v0.9.0-rc.3`)

1. Download `AEGIS-0.9.0-rc.3-amd64.iso` and `SHA256SUMS` from GitHub Releases.
2. Verify checksum: `sha256sum -c SHA256SUMS --ignore-missing`.
3. Boot the ISO in UEFI or BIOS mode (Proxmox/KVM VirtIO or physical x86_64 hardware).
4. Select **AEGIS 0.9.0-rc.3 — Interactive Installer (Text / Dialog)**.
5. Follow the guided stages: Language (6 locales), Disk Selection & Partitioning, WAN/LAN/Management Interfaces, LAN DHCPv4, Administrator Account (Argon2id), and Summary Confirmation.
6. Remove the ISO, reboot, and open `https://<LAN_IP>/`.
