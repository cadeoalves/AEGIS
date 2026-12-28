# Known Limitations — AEGIS `v0.9.2-rc.11`

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## Implementation vs. Operational Validation
In `v0.9.2-rc.1`, all new Phase 22.4/22.5 capabilities are **implemented and verified via unit, build, i18n, and local signed-transaction tests** (`120/120` Rust tests, `vue-tsc` + `vite build`, `LOCAL_SIGNED_INSTALL_ROLLBACK_TAMPER=PASS`). Live multi-VM runtime acceptance on `v0.9.2-rc.1` remains pending external laboratory access.

## Remaining Limitations & External Gates
1. **Production Certification:** Not certified for production use.
2. **Physical High Availability:** Logical cluster HA (`aegis-clusterd`) is implemented; multi-host physical HA redundancy requires a multi-host hardware topology.
3. **72-Hour Continuous Soak:** Long-duration data-plane stability soak must complete 72 continuous hours before stable channel promotion.
4. **Desktop Client Code Signing:** Linux `.deb` packaging is supported; Windows Authenticode and macOS Developer ID / Notarization credentials are not configured.
5. **Hardware 802.1X:** Physical 802.1X switch enforcement is not yet validated against physical switch hardware.
6. **Optional AVI External Connectors:** NIST NVD, CISA KEV, FIRST EPSS, OSV, and GHSA connectors are configurable and disabled by default; offline/air-gapped appliances rely on operator-imported Debian Security Tracker snapshots.
7. **Live `v0.9.2-rc.1` QA Execution:** Authenticated browser acceptance, live GitHub AGP online download on an appliance, live Debian/kernel upgrade reboot, and clean ISO boot on disposable VM remain pending external lab credentials.
