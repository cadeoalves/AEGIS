# AEGIS

**AEGIS** — Intelligent on-premises network security platform featuring adaptive threat defense, secure connectivity, autonomous intelligence, and post-quantum-ready security profiles.

- **Current Public Prerelease:** `v0.9.0-rc.2` (`beta` / `rc` — *not yet promoted to `stable`*)
- **License:** `AGPL-3.0-only` (GNU Affero General Public License v3.0)
- **Maintainer:** INMG (InManager)
- **Documentation Portal:** https://cadeoalves.github.io/AEGIS/
- **Releases & Downloads:** https://github.com/cadeoalves/AEGIS/releases

## Key Capabilities
- **Firewall & Kernel Data Plane:** Transactional `nftables` engine, NAT/port forwarding, Multi-WAN/SD-WAN, QoS (`CAKE`/`FQ-CoDel`), and stateful conntrack protection.
- **Adaptive Threat Defense:** Multi-signal distributed attack correlation (`SYN`/`UDP`/`ICMP` flood, DNS amplification, auth abuse, flash-crowd distinction), bounded mitigation rules with automatic TTL expiration, and `aegis-fw-agent` privileged IPC isolation.
- **Security & Identity:** TOTP MFA (RFC 6238) + single-use recovery codes, Argon2id password hashing, RBAC, Endpoint Guardian `nftables` isolation, DNS Shield, Content Shield, and Tunnel Guardian.
- **Connectivity & HA:** WireGuard / IPsec VPN, AEGIS Connect (`aegis-connect` Linux `.deb`), and active/passive HA cluster daemon (`aegis-clusterd`).
- **Native Updates:** Signed `.agp` bundles with Ed25519 manifest & artifact verification, atomic staging, and transactional rollback via GitHub or private on-premises AGP repositories.

## Quick Links
- [Installation Guide](INSTALLATION_GUIDE.md)
- [FAQ](FAQ.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Security & Responsible Disclosure](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Building from Source](docs/installation/BUILD_FROM_SOURCE.md)
