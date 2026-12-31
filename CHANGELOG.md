## 1.0.1-rc.9 — Experimental candidate (not yet released)

- Dynamic Web Admin menus and inventory-backed interface selectors.
- HyperLayer monitors current and future network interfaces locally; opt-in Gemini layer analysis sends aggregate diagnostics only.
- Candidate: 141 Rust tests, six packager tests, frontend build and typecheck. Signed artifacts, appliance acceptance and ISO boot testing remain pending.

## 1.0.0 — Stable channel promotion

- Maintainer-authorized promotion of RC6 functionality to a genuine non-prerelease version; retain signature, checksum and rollback controls.
- No new features or production certification. See KNOWN_LIMITATIONS.md for outstanding lab and deployment gates.
- AGP only; no new ISO.

## 1.0.0-rc.6 — DHCP and truthful connection observation

- Validate DHCP configuration and run the actual dnsmasq service; stop it on disable.
- Permit installation of the signed Debian dnsmasq package.
- Report kernel route lookup and real conntrack observations without inventing per-packet firewall verdicts.
- Retain the independent update consoles and build-aware Web Admin reload.
- Lab verification: 126 functional checks, 9 isolated data-plane checks, real DHCP lease on a separate VM. Per-packet trace is not implemented. Experimental prerelease.

## 1.0.0-rc.3 — Separate update consoles

- Scope AGP controls, progress and logs to AEGIS/offline update tabs.
- Keep Debian and security APT output independently scoped, including asynchronous results. Kernel logs remain on the kernel tab.

## 1.0.0-rc.2 — Update channel selector

- Replace channel cards with a single backend-driven dropdown; show the current channel, prevent changes during updates, and preserve the confirmed selection when a change fails.

## 1.0.0-rc.1 — release candidate

- Report the actual embedded frontend build version and flag missing/mismatched updater versions.
- Reject experimental signed manifests in the stable online update channel.
- Record the owner’s 72-hour soak waiver without claiming successful completion; remaining QA gates are tracked.

## [0.9.2-rc.12] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Changed
- **Update Console Placement (`SystemView.vue`):** Moved `<TabBar>` above the Live Update Console and scoped the Live Update Console to the `AEGIS Updates` / `Offline Update` tabs (or active updates), keeping `Overview` and all other tabs clean.

## [0.9.2-rc.11] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Changed
- **Scoped Update Modules (`SystemView.vue`):** Individual sidebar views (Debian Packages, Security Updates, Vulnerability Intelligence, Kernel Management, Software Repositories, Update History) now display only their own content without the AEGIS AGP Update Agent header, AGP Live Console, or full TabBar.
- **Standalone HAProxy Load Balancer Module (`LoadBalancerView.vue`, `ServicesCatalogView.vue`, `menu.ts`):** Moved the Application Load Balancer (HAProxy L4/L7) out of Services Catalog into its own standalone module under Services with install/remove and service controls.

## [0.9.2-rc.10] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Changed
- **Update Progress UI (`SystemView.vue`):** Removed the redundant 11-step stage grid so update progress streams cleanly into the dark terminal console.

## [0.9.2-rc.9] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Changed
- **Standalone High Availability (HA) Module (`SystemView.vue`, `ServicesCatalogView.vue`, `sys_manager.rs`):** Removed `aegis-clusterd`, `keepalived`, and `conntrackd` from the generic Services Catalog / Services list and added dedicated HA package install/remove (`keepalived`, `conntrackd`) and daemon start/restart/stop (`aegis-clusterd`) controls inside `System → High Availability`.

### Fixed
- **On-Demand `iputils-ping` Auto-Install (`api.rs`, `ipc.rs`):** Added `iputils-ping` to `APT_ALLOW_PKGS` and automatically install it via `aegis-pkg` on `/api/v1/diagnostics/ping` and `/api/v1/diagnostics/jobs` if `/usr/bin/ping` and `/bin/ping` are missing.

## [0.9.2-rc.8] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Fixed
- **Missing `ping` Binary on Upgraded Appliances (`updater.rs`, `diagnostics.rs`, `build-iso.sh`):**
  - `aegis-updater` now automatically installs `iputils-ping` during platform upgrade when `/usr/bin/ping` and `/bin/ping` are missing (for appliances installed from earlier ISOs).
  - `diagnostics::cmd_out` now resolves standard `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` paths explicitly.
  - Added `dnsutils`, `tcpdump`, `traceroute`, and `ethtool` alongside `iputils-ping` in `scripts/build-iso.sh`.

## [0.9.2-rc.7] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Added
- **Debian Packages — Full Upgrade Action (`SystemView.vue`):** Added the **Full Upgrade** (`apt-get full-upgrade`) execution button in `System → Debian Packages` alongside Standard Upgrade and Simulate Full.

## [0.9.2-rc.6] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Fixed
- **Unified Terminal Console UI (`SystemView.vue`):** Replaced plain inline text output in Debian Packages, Security Updates, and Kernel Management with a macOS-inspired dark terminal window (`#141619`) supporting proper line-by-line `pre-wrap`, Copy, Expand/Collapse, and Clear controls.
- **System `ping` Fix (`api.rs`, `updater.rs`, `build-iso.sh`):**
  - Routed `CommandCenter` `ping` jobs (`/api/v1/diagnostics/jobs`) through `aegis-fw-agent` (`CAP_NET_RAW`) instead of unprivileged `aegis-web`.
  - Enabled `net.ipv4.ping_group_range = 0 2147483647` via `/etc/sysctl.d/99-aegis-ping.conf` during `aegis-updater` upgrades and in the ISO rootfs (`iputils-ping` included).

## [0.9.2-rc.5] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)

### Fixed
- **Offline `.agp` Upload End-to-End (`nginx` + `aegis-pkg`):**
  - Updated `src/tls.rs` and `src/updater.rs` to configure `client_max_body_size 64m` (via `location = /api/v1/updates/offline` and `/etc/nginx/conf.d/aegis-upload-limit.conf`) so `.agp` bundles no longer hit HTTP `413 Request Entity Too Large` behind nginx.
  - Updated `aegis-pkg` `UpdateCtlAction::InstallOffline` to launch `aegis-updater install-offline` asynchronously via `systemd-run --no-block --collect --unit=aegis-updater-offline` instead of blocking synchronously on IPC while `aegis-pkg` and `aegis-web` restart.

## [0.9.2-rc.4] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)
### Fixed & Validated
- **Offline `.agp` Upload (`src/api.rs`, `web/src/views/SystemView.vue`)**: Fixed `POST /api/v1/updates/offline` failing with `400 invalid JSON` for `.agp` bundles > 512 KiB (`MAX_JSON_BYTES`); switched frontend to direct `application/octet-stream` binary upload and supported large `bundle_hex` fallback.

## [0.9.2-rc.3] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)
### Fixed & Validated
- **GitHub AGP Bundle Compatibility (`src/bin/aegis-updater.rs`)**: `agp_download` now accepts both `artifacts/<bin>` and `usr/local/bin/<bin>` inside GitHub Release `.agp` bundles.
- **Progress Byte Counter Preservation (`src/updater.rs`)**: `record_progress` preserves `bytes_downloaded` and `bytes_total` across post-download installation stages (`3..11`).
- **Async Update Download & Robust Modal (`src/api.rs`, `web/src/views/SystemView.vue`)**: `POST /api/v1/updates/download` spawns asynchronously (`202 Accepted` + lock guard), immediately opens the live console with polling, adds safe impact fallback in `openConfirmModal()`, and renders full Debian package inventory in the `Debian Packages` tab.

## [0.9.2-rc.2] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)
### Fixed & Validated
- **Kernel Interface Rollback (`src/bin/aegis-fw-agent.rs`)**: Added pre-mutation kernel link snapshot (`mtu`, `up/down`, `ipv4`, `ipv6`) and verified post-rollback restoration; validated live on QA VM (`192.0.2.222/32` MTU `1420` -> `192.0.2.223/32` MTU `1400` -> auto-rollback -> `192.0.2.222/32` MTU `1420`).
- **Version Reconciliation (`build.rs`)**: Tracked `AEGIS_BUILD_VERSION` and `AEGIS_GIT_COMMIT` at compile time; validated `consistent: true` on QA VM.
- **AVI Pagination & APT Inventory (`src/api.rs`, `src/ipc.rs`)**: Preserved HTTP query strings on API routes (disjoint CVE pages validated live) and allowed unfiltered `apt_ctl` inventory (`HTTP 200`, 250 packages).
- **Online Browser Upgrade & Lab Connectivity**: Validated Chrome CDP authenticated online upgrade (`0.9.2-rc.1.qa.6 -> 0.9.2-rc.1.qa.7`), VM 112 DHCPv4 restoration (`10.77.77.116/24`), VLAN 77 (`0%` loss), and HA VIP failover (`25/25` pkts, `0%` loss).

## [0.9.2-rc.1] - 2026-12-28 (EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE)
### Added & Fixed
- **Native Update Center**: Fixed 10% / 0-byte stall (`last_byte_activity_at` tracking, 25s stall detection & retry), added resumable `.part` downloads, pre-install cancellation (`POST /api/v1/updates/cancel`), stale dead-PID lock recovery, auto-opening console with localized timestamps, and Dashboard update/Debian/kernel/AVI summary.
- **Debian & Kernel Management**: Added `Inventory`, `Depends`, `Changelog`, essential package removal protection, service restart impact estimation, `RepoCtlAction::Test`, unsigned repo rejection, `packaging/apt/debian-security.sources`, kernel module/eBPF compatibility checks, `ScheduleReboot`, and `SetDefault`.
- **AEGIS Vulnerability Intelligence (AVI)**: Added pagination, search, state/severity filters, all 8 finding states, unique/kernel CVE counters, `Accept Risk` persistence, remediation plans, 7-connector configuration, and grounded AI analysis.
- **Network & Auth**: Closed `network_tx_apply` crash window, added simultaneous tx guard and strict `ip` command rollback, preserved `users.json` ownership/0600 in `aegis-console`, added AVI/AGP OpenMetrics gauges, and 6-locale `System` sidebar views.

### Verified
- `120/120` Rust workspace tests (`0` failed, `0` skipped, including Argon2id MFA tests), `cargo build --workspace --release --locked`, `npm run typecheck`, `npm run build` (`6` locales, `0` hardcoded strings), and `LOCAL_SIGNED_INSTALL_ROLLBACK_TAMPER=PASS`.

## [0.6.8] & [0.6.5-bootstrap.3] - 2026-12-21
### Added
- **AEGIS Protocol Center 2.0**: Reconstructed `System > AEGIS Protocols` with 12 sections (Overview, Protocol Management, Runtime Status, Dependencies, Security & Trust, Sessions, Connected Peers, Diagnostics, Performance, Events & Logs, Compatibility, Config History) and full 6-language localization (`en-US`, `pt-BR`, `pt-PT`, `es-ES`, `de-DE`, `fr-FR`).
- **20-Component Lifecycle & Dependency Graph**: Separated Engineering Maturity, Runtime State, and Security State in `src/protocols.rs`; added `POST /api/v1/protocols/component/action` (enable/disable/configure/apply/diagnose/export/restore/peer_add/peer_approve/peer_remove) with mandatory component protection and WAN-discovery policy enforcement.
- **Machine-Readable Acceptance Matrix**: Added `engineering/protocol-acceptance-matrix.json`.

### Fixed
- Resolved `/var/lib/aegis/updates` `root:root` ownership conflict (`curl: (23) Failed writing received data`) by setting `User=aegis` on `aegis-update-check.service` and `chown -R aegis:aegis /var/lib/aegis/updates`.

### Validated
- **12/12 Rust unit tests** (`protocols`, `ipc`, `updater`, `agp`, `signing`) & `npm run build` (`0` hardcoded strings) passed.
- **Chrome CDP (`pt-BR`) on VM 113**: Upgraded `0.6.5-bootstrap.3` -> `0.6.8` via Web Admin and validated Protocol Center 2.0 (12 tabs, 20 components, 8/8 suite validation, peer enrollment, dark mode, zero overflow).
- **VM 104 (`AEGIS-FIREWALL`)**: Running `0.6.7` with `0.6.8` available via `https://10.120.1.108:9444` for Product Owner Web Admin installation; VM 112 client traffic verified.

## [0.6.7] & [0.6.5-bootstrap.2] - 2026-12-21
### Fixed
- **Typed IPC Separation (`aegis-pkg`)**: Separated `update_ctl` (AGP/AUP), `apt_ctl` (Debian APT allowlist), and `kernel_ctl` (Kernel Manager) via typed `PkgIpcRequest` enum in `src/ipc.rs`, preventing platform update requests from ever entering APT allowlist validation (`HTTP 500: package '' is not in the signed APT allowlist`).
- **Stale `aegis-pkg` Daemon & `curl -C -` Manifest Bug**: Restarted `aegis-pkg` on bootstrap deployment and cleared stale `target_manifest.{json,sig}` before `curl -C -` downloads.
- **6-Language Release Notes & Impact Localization**: Added `categories_by_locale` across all 6 languages (`en-US`, `pt-BR`, `pt-PT`, `es-ES`, `de-DE`, `fr-FR`) in `notes.json`, localized Upgrade Impact / Confirmation strings, and added explicit missing-translation warning in `SystemView.vue`.
- **Structured Error Classification**: Replaced generic HTTP 500 with structured `error_code` and HTTP `400/403/409/422/502/507` responses.

### Validated
- **Regression Tests**: 10/10 Rust unit tests (`ipc`, `updater`, `agp`, `signing`) passed.
- **Chrome CDP (`pt-BR`) on VM 113**: Full browser upgrade `0.6.5-bootstrap.2` -> `0.6.7` exited with code `0` (zero `HTTP 500`, Portuguese release notes, real-time progress, reconnect, history, Dashboard).
- **VM 104 (`AEGIS-FIREWALL`)**: Corrective bootstrap `0.6.5-bootstrap.2` applied with `aegis-pkg` restarted (`/usr/local/bin/aegis-pkg`) and `v0.6.7` available for Product Owner Web Admin installation; VM 112 pre/post client traffic verified.

## [0.6.6] & [0.6.5-bootstrap.1] - 2026-12-21
### Added
- **Signed Bootstrap (`v0.6.5-bootstrap.1`)**: Minimal AGP/AUP bootstrap package compatible with `v0.6.4` providing the complete 11-tab Web Admin Update Center, Upgrade Impact Assessment, Confirmation Modal, 11-stage Real-Time Progress, Task Center persistence, and Dashboard update notifications.
- **Full Release (`v0.6.6`)**: Complete platform release published to `https://10.120.1.108:9444` (`stable`, `rc`, `beta`) with 6-language structured release notes, authoritative version reconciliation (`running_app_version`, `installed_package_version`, `frontend_build_version`, `updater_agent_version`, `git_commit`, `config_schema_version`), accurate Ed25519 signature policy reporting, concurrent update lock (`409 Conflict`), and preflight storage/compatibility checks.

### Fixed
- Resolved `v0.6.4` Update Center UI fallback displaying `0.4.0-beta.4` / `beta` and missing Install button.
- Fixed stale `latest_staged.txt` reuse across versions and ensured unreachable repositories never report "System up to date".

### Validated
- **Chrome CDP Authenticated Browser Upgrade on VM 113 (`AEGIS-QA`)**: `0.6.5-bootstrap.1` -> `0.6.6` validated end-to-end across all 6 languages, light/dark themes, `1366x768`/`1920x1080`/`2560x1440`, browser close/reopen reconnection, update history, negative tests (invalid signature, corrupt `.agp`, unreachable repo, `401`, concurrent lock, failed health check auto-rollback), and live Linux client traffic (VM 112).
- **VM 104 (`AEGIS-FIREWALL`)**: Signed bootstrap `0.6.5-bootstrap.1` applied with full configuration/policy/DHCP/DNS preservation; `v0.6.6` staged and ready for Product Owner manual Web Admin installation.

# Changelog — AEGIS AI Firewall

## v0.4.0-beta.1 (2026-12-20) — Fase 17 (On-Premises Enterprise)
- Intelligent Multi-WAN & Local SD-WAN (`src/sdwan.rs`): deterministic quality score, SLA profiles, hysteresis, cooldown.
- Local IPAM, `/proc/net/arp` Topology correlator & Device Control (`src/ipam.rs`).
- Local NAC & Captive Portal (`src/access_control.rs`): CSPRNG vouchers, zero tracking, zero TLS interception, emergency local admin invariant.
- Traffic Shaping & QoS (`src/qos.rs`): CAKE / FQ-CoDel / HTB command renderer with strict validation.
- Local Monitoring (Prometheus `/api/v1/monitoring/prometheus`, Zabbix 7.0 template JSON) & dry-run migration analyzer (`src/monitoring.rs`).
- 20 Phase 17 docs + Web Admin tabs (keeping dark design system & zero external trackers). `AGP` stays `v1.2`.

## v0.3.0-beta.1 (2026-12-20) — Fase 16
- Integração Suricata IDS/IPS (`src/suricata.rs`, perfil inicial `IDS` passivo, parser real EVE JSON).
- Threat Intelligence (`src/threat_intel.rs`, 8 feeds oficiais, deduplicação, render `nftables` set, rollback `.bak`).
- Cloudflare Integration (`src/cloudflare.rs`, token mínimo privilégio via `secrets.json` `0600`, `curl -K -`).
- VPN Manager (`src/vpn.rs`, WireGuard config + detecção IPsec/OpenVPN).
- **AGP v1.2 Quantum-Ready Security** (`src/quantum.rs`): detecção e assinatura híbrida real **`Ed25519 + ML-DSA-65` (FIPS 204)** e perfil **`X25519MLKEM768` (FIPS 203)** via OpenSSL 3.5+.
- Security Operations Center (`src/soc.rs`): Security Score determinístico `0–100` (zero eventos fictícios).
- Identidade visual `branding/` (SVG shield/background, tema GRUB, tema Plymouth `aegis`), `/etc/aegis/protocols.toml`, `.gitlab-ci.yml`, `AGENTS.md` e documentação permanente.
- Acesso Web Admin real liberado em `https://10.120.1.104/` (VM `104`, `ens19`/`vmbr0`, `nftables` `inet aegis_mgmt`, WAN `link_down=1`).

## v0.2.0 (2026-12-20) — Fase 15
- Cluster Engine (`src/cluster.rs`), `aegis-clusterd`, `aegis-cluster`, AGP v1.1 (`namespace = "cluster"`), persistência completa, 32/32 testes multi-processo, atualização AGP real `0.1.1 -> 0.2.0` na VM `104`, provisionamento VMs `108` e `109`.

## v0.1.1 (2026-12-20) — Fase 14
- AGP v1.0, assinaturas Ed25519, `aegis-update-server`, `aegis-updater`, `.agp` bundles, atualização real `0.1.0 -> 0.1.1` + auto-rollback na VM `104`, fix `HEAD /`.

## v0.1.0 (2026-12-20) — Fase 12
- TLS 1.2/1.3, IPC `aegis-fw-agent` (`0660 root:aegis`), `aegis-dns-proxy`, `aegis-console`, ISO `AEGIS-0.1.0-amd64.iso` instalada na VM `104`.

## Release `v0.6.4-beta.1` (Phase 17.6.4 — INMG Design System, 6-Language i18n, Session Security) — 2026-12-21
- **Status:** Beta / **NOT production-ready**.
- **Session Security:** Configurable `SessionPolicy` (`idle_timeout_secs`, `absolute_lifetime_secs`, `warning_secs`, `max_concurrent_sessions`), `validate_session_ex` with non-touch polling (`X-Aegis-Poll: 1`), `disabled` user enforcement, secret-free active session inventory/revocation APIs, `System → Session Security` view (`SessionSecurityView.vue`), global HTTP `401` handler distinguishing `401` vs `403`/`429`/network error, cross-tab logout sync (`BroadcastChannel`), warning banner with `Continue session`.
- **INMG Corporate Design System:** Extracted exact tokens from `/opt/projects/InManager/assets/css/site.css` and `/opt/projects/condominio/src/app/globals.css` into `web/src/design/` (light, corporate dark, system themes; neon/purple scan CLEAN; bright corporate Login screen verified in headless Chrome at `1366x768`, `1920x1080`, `2560x1440`).
- **6-Language Localization:** `web/src/i18n/{en-US,pt-BR,pt-PT,es-ES,de-DE,fr-FR}.json` (`171` keys each = `1,026` entries) verified at build time by `web/scripts/check-i18n.mjs`, including exact mandatory `session.expired` strings.
- **Verification:** `96/96` Rust tests PASS, `12/12` CSRF PASS, `SESSION_SECURITY_SUITE_071_E2E=PASS`, signed `.agp` deployed to VM `104`, `users.json` intact (`fe24c13f...`), reboot recovery `42.8s`, live VM `112` DNS Shield (`4/4 NXDOMAIN` + `NOERROR`) + Tunnel Guardian (`CF_7844_TCP=BLOCKED_PASS 3 pkts/180 B`, `TOR_9001_TCP=BLOCKED_PASS 2 pkts/120 B`, `CF_443_HTTPS=HTTP=200 SSL=0`), Mac `https://10.120.1.104/` `HTTP 200` (`X-Aegis-Frontend: vue3-0.6.4-beta.1`).

## Release `v0.6.4-beta.4` (Phase 17.6.4 — Natural Session Expiry, DHCP/DNS-Shield P0 Fix, ECharts Resize) — 2026-12-21
- **Status:** Beta / **FEATURE FREEZE ACTIVE** / **NOT production-ready**.
- **P0 Fix (`src/services.rs`):** `render_dnsmasq_dhcp` now handles empty-string `pool_start`/`pool_end`/`lease_time` (preserving `12h` default) and preserves `conf-file=/etc/dnsmasq.d/aegis-dns-shield.conf` whenever `dns_enabled == true`.
- **UI Fixes:** Added `window` resize listener in `web/src/components/EChartBox.vue`; replaced `.row` with `.flex` inside `.session-banner` (`web/src/App.vue`); version bumped to `0.6.4-beta.4`.
- **Verification:** `96/96` Rust tests PASS (`93` lib + `3` bin); web build OK (`[i18n] OK: 6 locales x 171 keys verified`, `728` modules); signed `AEGIS-0.6.4-beta.4-amd64.agp` (`5.6M`) + `aegis-v0.6.4-beta.4-update-media.iso` (`5.9M`) Ed25519 verified & deployed to VMs `113` and `104` (`users.json` intact: `fe24c13f...`, Mac `200 OK` `X-Aegis-Frontend: vue3-0.6.4-beta.4`).
- **Live Proofs:** `NATURAL_IDLE_SESSION_EXPIRATION=PASS_ZERO_MOCKS` (`35.1s` warning / `60.5s` redirect); `#05` DHCP reservation + DNS Shield preserved (`applied_and_running`, `NXDOMAIN`); `DYNAMIC_DNS_BLOCK_UNBLOCK=PASS_LIVE` (`example.org` `NOERROR` → `NXDOMAIN` → `NOERROR`); `#08` NAT counters (`27 pkts / 1940 B`); `#11` Task Center (`7` timers); `#14` Suricata `7.0.10` / `wireguard-tools` on clean VM `113`; Chrome CDP `1366x768` Light/Dark (`overflow_1366=false`, `503 px` canvases).
- **Programmatic Checklist (`engineering/phase-17-6-3-checklist.json`):** **`10/17` `OPERATIONALLY_VALIDATED`**, breakdown: `{"OPERATIONALLY_VALIDATED": 10, "PARTIAL": 5, "INTEGRATION_TESTED": 2}`.
- **Session Security (`engineering/session-security-matrix.json`):** **`4/5` `OPERATIONALLY_VALIDATED`**, breakdown: `{"OPERATIONALLY_VALIDATED": 4, "INTEGRATION_TESTED": 1}`.
- **Localization Inventory (`engineering/views-localization-inventory.json`):** `40` views — `{"NOT_LOCALIZED": 37, "PARTIAL": 1, "OPERATIONALLY_VALIDATED": 2}` (`37` legacy views still `NOT_LOCALIZED`).
- **Honest Gaps:** Full `v0.6.4-beta.4` bootable ISO not rebuilt this pass (`AEGIS-0.6.4-beta.3-amd64.iso` remains latest clean-install-verified image); VM `104` not rebooted again on `beta.4`; Unbound client-facing `:53` switchover, 1:1/port-forward/hairpin NAT CRUD, VLAN/bond/bridge UI, APT UI, dedicated VPN/Suricata inline IPS UI, 37 legacy views i18n, and external blockers remain open.

## Release `0.6.4-beta.5` (Phase 17.6.4 — Backlog Completion Sprint) — 2026-12-21
- **Checklist (programmatic):** `11/17` `OPERATIONALLY_VALIDATED` (`{"OPERATIONALLY_VALIDATED": 11, "INTEGRATION_TESTED": 5, "PARTIAL": 1}`).
- **Localization:** `40/40` views (`171` base + `1,655` fragment keys × `6` locales, `0` hardcoded), `PDF_6_LOCALES=PASS`.
- **Session Security:** `5/5` `OPERATIONALLY_VALIDATED` (`DISABLED_USER_BROWSER_REVOKE=PASS`).
- **Clean ISO:** `AEGIS-0.6.4-beta.5-amd64.iso` (`340M`, `09fc6e4e...`), `44.3s` disk boot (`PASS_NO_MANUAL_REPAIR`).
- **VM `104` Reboot:** `43.0s`, `users.json` intact, `8/8` services active, VM `112` post-reboot PASS.

## [0.8.0-rc.5] - 2026-12-22 (Phase 19.4)
- **AEGIS Connect:** Added `clients/aegis-connect/build-deb.sh` (`aegis-connect_0.8.0-rc.5_amd64.deb`) and hardened loopback GUI (`127.0.0.1:17880`) with per-session CSPRNG `X-Aegis-Connect-Token` CSRF protection.
- **Endpoint Guardian & Identity:** Added `src/endpoint_guardian.rs` and `/api/v1/endpoint-guardian/{devices,enroll,quarantine}`, `/api/v1/auth/mfa/{enroll,verify}`, `/api/v1/geoip/connections`, `/api/v1/threat-exchange/public/indicators.{json,txt}`.
- **Web Admin:** Added Autonomous AI Containment & Rollback UI (`AiView.vue`), Threat Exchange Approve/Retract UI (`ActiveDefenseView.vue`), MFA TOTP UI (`SessionSecurityView.vue`), and fixed `MetricCard.vue` tone union for clean `vue-tsc --noEmit`.
- **Verification:** `cargo test --workspace --locked` (106 passed, 0 failed), `vue-tsc --noEmit` (0 errors), `npm run build` (6 locales x 180+2021 keys, 0 hardcoded), native AGP upgrade & live QA verification on VM 113.

## 1.0.0-rc.5 (experimental)

- Reload the current Web Admin build after a successful AGP upgrade.
- Keep AEGIS, Debian and security update consoles separate.
- Restore repository IPC listing and isolate signed Debian security index refresh.
