# AEGIS AI Firewall (`v1.0.0`)

> **Stable-channel release by maintainer decision — NOT CERTIFIED FOR PRODUCTION USE. See known limitations.**

Modular experimental firewall in Rust (`#![forbid(unsafe_code)]`) on Debian 13 AMD64 with **AGL v1.0** policy DSL, transactional `nftables` engine with durable rollback, 3-layer **DNS Intelligence**, **Suricata IDS/IPS**, **Threat Intelligence**, **AEGIS Vulnerability Intelligence (AVI)**, **Debian Package & Kernel Management**, **WireGuard VPN**, **Cluster HA (AGP v1.1)**, and **Quantum-Ready Security (AGP v1.2 — OpenSSL 3.5+ `X25519MLKEM768` + `Ed25519/ML-DSA-65`)**.

- **License:** `AGPL-3.0-only`
- **Target OS:** Debian 13 (`trixie`) AMD64
- **Frontend:** Vue 3 + TypeScript + Vite (6 locales: `en-US`, `pt-BR`, `pt-PT`, `es-ES`, `de-DE`, `fr-FR`, 100% local assets)
- **Update Protocol:** Signed AGP (`Ed25519`) with SHA-256 verification and automatic health-check rollback

## Documentation

- [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)
- [AGENTS.md](AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
- [docs/EXECUTION_STATE.md](docs/EXECUTION_STATE.md) · [docs/AEGIS_PROTOCOL_SPEC.md](docs/AEGIS_PROTOCOL_SPEC.md) · [docs/FIRST_ACCESS_GUIDE.md](docs/FIRST_ACCESS_GUIDE.md)
