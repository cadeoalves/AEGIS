# Frequently Asked Questions (FAQ)

1. **What is AEGIS?** An on-premises, Rust + Vue 3 network security and firewall platform with `nftables` enforcement, Adaptive Threat Defense, DNS Shield, VPN, and HA.
2. **Is a cloud account required?** No. AEGIS installs and runs completely offline/on-premises.
3. **Can I install it on Proxmox/KVM?** Yes, the official `amd64` ISO boots on Proxmox/KVM (UEFI and BIOS with VirtIO).
4. **How do native updates work?** Appliances check signed channel metadata (`beta`/`rc`/`stable`), verify Ed25519 signatures against `/etc/aegis/trust/root.pub`, verify SHA-256 hashes, and install transactionally with rollback.
5. **What happens if external AI is unavailable?** Firewall forwarding, DNS, and deterministic Adaptive Threat Defense continue operating autonomously; local advisory fallback remains available.
6. **Does AEGIS protect against every DDoS attack?** No single on-premises appliance can stop volumetric attacks that saturate your upstream ISP link; AEGIS mitigates local/protocol/state exhaustion and supports optional upstream coordination.
7. **How do I report a bug or security vulnerability?** Use GitHub Issue Templates for bugs and GitHub Private Vulnerability Reporting (`SECURITY.md`) for security issues.
