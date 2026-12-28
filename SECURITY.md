# Security Policy (`v0.9.2-rc.1`)

> **EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

AEGIS is an experimental firewall appliance under active engineering validation. Do not expose experimental releases directly to untrusted production networks without independent verification.

## Implemented Security Controls
- **Memory Safety:** `#![forbid(unsafe_code)]` across the Rust workspace.
- **Authentication & Sessions:** Argon2id password hashing, RFC 6238 TOTP MFA with replay protection and recovery codes, configurable idle/absolute session timeouts, and CSRF protection on all state-mutating endpoints.
- **Signed Updates (AGP):** Ed25519 manifest and artifact signature verification pinned to `/etc/aegis/trust/root.pub`, SHA-256 verification, TLS verification enabled by default, and automatic rollback on failed health checks.
- **Fail-Closed Privileged Agents:** Separate privileged boundaries (`aegis-fw-agent`, `aegis-pkg`) with typed IPC allowlists, essential package removal protection, and durable pre-apply network transaction journals.
- **Secret Hygiene:** Zero embedded private keys, tokens, or default passwords (`needs_setup: true` on first boot).

## Reporting a Vulnerability
Report security vulnerabilities privately to the repository maintainer. Never post credentials, private keys, internal network topologies, or unpatched exploit details in public issues or pull requests.
