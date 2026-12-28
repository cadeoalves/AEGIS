# AEGIS AI Firewall `v0.9.2-rc.2` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## Summary
`v0.9.2-rc.2` resolves the critical findings from Phase 22.5 independent homologation (`STABLE_1_0_HOMOLOGATION_RUN_01.md`) and includes all Phase 22.4/22.5 improvements across Update Center, Debian/Kernel Management, AVI, Network Control Plane, and Auth.

## Key Fixes in `v0.9.2-rc.2`
- **Full Kernel Interface Rollback (`src/bin/aegis-fw-agent.rs`)**: Captures live kernel `mtu`, `up/down`, IPv4, and global IPv6 addresses prior to `network_tx_apply` and `network_rollback`, restores both `ifupdown` config and kernel state, and verifies post-rollback MTU/IPv4 parity.
- **Authoritative Version Reconciliation (`build.rs`)**: Tracks `AEGIS_BUILD_VERSION` and `AEGIS_GIT_COMMIT` so `running_app_version`, `installed_package_version`, `frontend_build_version`, and `updater_agent_version` reconcile (`consistent: true`).
- **AVI Query Pagination & Unfiltered APT Inventory (`src/api.rs`, `src/ipc.rs`)**: Preserves HTTP query parameters separately from route paths (`page=1` vs `page=2` disjoint) and allows unfiltered Debian package inventory (`HTTP 200`).

## Verification Evidence
- **Rust Test Suite (`aegis-rust-test:latest` with `argon2`):** `123 passed, 0 failed, 0 skipped`.
- **Frontend:** `vue-tsc --noEmit` + `check-i18n.mjs` (`6` locales, `0` hardcoded strings) + `vite build` PASS.
- **Live QA Appliance Validation:** Interface rollback (`192.0.2.222/32` MTU `1420` restored), AVI pagination (`DISJOINT=True`, `614` unique CVEs), APT inventory (`HTTP 200`, `250` packages), version reconciliation (`consistent: true`), authenticated Chrome CDP online upgrade (`0.9.2-rc.1.qa.6 -> 0.9.2-rc.1.qa.7`), isolated client DHCP/VLAN (`0%` packet loss), and HA VIP failover (`25/25` pkts, `0%` loss).

## Remaining Gates Before Stable `1.0.0`
- Continuous 72-hour data-plane stability soak (started `2026-12-28T15:21:55Z`).
- Live Debian/kernel package upgrade against an authorized signed mirror.
- Clean interactive ISO installation on disposable VM.
- Multi-host physical HA validation.
