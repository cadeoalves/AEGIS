# AEGIS AI Firewall `v0.9.2-rc.1` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## Summary
`v0.9.2-rc.1` consolidates Phase 22.4 and Phase 22.5 engineering closures across the Native Update Center, Debian Package & Kernel Management, AEGIS Vulnerability Intelligence (AVI), Network Control Plane safety, Recovery Console ownership, Monitoring/Reports, and 6-locale Web Admin UI.

## What's Included

### Native Update Center
- Fix for AGP downloads stalling at 10% with 0 downloaded bytes (`last_byte_activity_at` tracking instead of blind heartbeat updates).
- 25-second download inactivity/stall detection with automatic `curl` termination and bounded retry backoff.
- Resumable `.part` + `.part.meta` downloads (`-C -`) for matching verified manifest transactions.
- Safe pre-install cancellation (`POST /api/v1/updates/cancel`) before installation begins.
- Stale dead-PID lock recovery (`lock_pid_is_stale` + `reconcile_stale_progress`).
- Compact, collapsible real-time installation console that opens immediately on install acceptance with localized timestamps and reconnect status.
- Dashboard update notifications showing pending Debian packages, security updates, kernel status, AVI CVE counts, and last verification timestamp.

### Debian Administration
- Paginated/searchable installed package inventory (`GET /api/v1/system/apt/inventory`).
- Package dependency and reverse-dependency inspection (`GET /api/v1/system/apt/depends`).
- Package changelog retrieval (`GET /api/v1/system/apt/changelog`).
- Debian 13 `trixie-security` repository template (`packaging/apt/debian-security.sources`), availability/signature testing (`POST /api/v1/system/repos/test`), and rejection of unsigned (`trusted=yes`) sources.
- Essential package removal protection (`APT_PROTECTED_PKGS`) and service restart impact estimation.
- Kernel management compatibility checks (`nf_tables`, `wireguard`, `nfnetlink_queue`, `8021q`, `bonding`, `bridge`, `ebpf_xdp_supported`), reboot scheduling, and GRUB default selection while protecting the running and recovery kernels.

### AEGIS Vulnerability Intelligence (AVI)
- Debian Security Tracker correlation with pagination, search, state filtering, and severity filtering.
- Unique active CVE counts, fix-available counts, and kernel vulnerability identification.
- All 8 finding states (`AFFECTED`, `FIX_AVAILABLE`, `FIXED`, `NOT_AFFECTED`, `UNDER_INVESTIGATION`, `UNKNOWN`, `STALE`, `ACCEPTED_RISK`).
- Persistent accepted-risk workflow (`POST /api/v1/avi/accept-risk`).
- Package remediation plan generation (`GET /api/v1/avi/remediation-plan`).
- Configurable 7-connector registry (`GET/POST /api/v1/avi/connectors`).
- Grounded AI-assisted vulnerability analysis (`POST /api/v1/avi/ai-analyze`).

### Networking and Security
- Closed `network_tx_apply` transaction crash window by persisting `last.json` and `tx.json` before mutating `/etc/network/interfaces.d` or running `ip` commands.
- Simultaneous transaction lock guard, removal of silent empty-render fallbacks, and strict exit-status checking on all `ip` commands with automatic rollback.
- Fixed `aegis-console` root-owned `users.json` defect by preserving existing/service ownership (`uid`/`gid`) and `0o600` permissions.
- Full 120/120 Rust test pass including Argon2id MFA login, replay protection, and recovery code validation.
- AVI and AGP OpenMetrics gauges (`aegis_avi_*`, `aegis_agp_update_available`) and enriched report summaries.
- Six-language Web Admin UI (`en-US`, `pt-BR`, `pt-PT`, `es-ES`, `de-DE`, `fr-FR`) with 6 dedicated `System` sidebar views.

## Verification Status (Implemented vs. Operationally Validated)
- **Verified in Build/Test Environment:** `120/120` Rust workspace tests (`0` skipped), `cargo build --workspace --release --locked` (`15` binaries), `vue-tsc --noEmit`, `check-i18n.mjs` (`6` locales, `0` hardcoded strings) + `vite build`, `tests/lab/agp-local-transaction.sh` (`LOCAL_SIGNED_INSTALL_ROLLBACK_TAMPER=PASS`), and `SECRET_SCAN=CLEAN`.
- **Pending Live Appliance Validation:** End-to-end GitHub AGP online download on QA appliance, live Debian/kernel upgrade reboot, live AVI feed remediation, multi-VM network/HA data-plane tests, and authenticated browser QA remain pending external lab credentials.
