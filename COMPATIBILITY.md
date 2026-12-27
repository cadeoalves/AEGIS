# Hardware & Virtualization Compatibility Matrix

| Platform / Component | Status | Notes |
|---|---|---|
| x86_64 / AMD64 (Intel & AMD) | **Validated** | Minimum 2 GiB RAM (4 GiB recommended), 16 GiB disk |
| Proxmox VE / QEMU-KVM (VirtIO) | **Validated** | BIOS (SeaBIOS) & UEFI (OVMF) tested on `inmg-2` |
| VirtIO NICs (`virtio_net`) | **Validated** | Full `nftables`, VLAN, DHCP, and `nf_conntrack` |
| Intel e1000 / igb / ixgbe | **Expected (Untested in Lab)** | Standard Debian 13 kernel drivers included |
| Realtek r8169 | **Expected (Untested in Lab)** | Standard Debian 13 kernel drivers included |
| VMware ESXi / Workstation | **Expected (Untested in Lab)** | Community reports welcome via issue template |
| Hyper-V | **Expected (Untested in Lab)** | Community reports welcome via issue template |
| ARM64 / Raspberry Pi | **Not Yet Supported** | Planned for future evaluation |
