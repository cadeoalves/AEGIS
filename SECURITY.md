# Security Policy

## Supported Versions
| Version | Status |
|---|---|
| `0.9.0-rc.2` | Public Prerelease (`beta` / `rc`) |
| `< 0.9.0-rc.2` | Internal / Pre-public QA |

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities, exploits, credentials, or private logs.
Use GitHub Private Vulnerability Reporting (Security Advisories) on `cadeoalves/AEGIS` or contact the maintainers privately.

## Trust Root & Verification
All official AEGIS `.agp` updates and `.iso` releases are signed with Ed25519 (`public-root-2026`). Public keys are distributed in `metadata/root.pub` and `/etc/aegis/trust/root.pub`. Never trust an unverified binary.
