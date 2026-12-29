# AEGIS v1.0.0 — Known limitations

Stable-channel availability is a maintainer release decision, not a production certification. The maintainer explicitly requested promotion on 2026-12-29. No 72-hour soak is claimed; the prior waiver remains recorded.

- Same functional scope as 1.0.0-rc.6. Active Defense and Adaptive Defense currently enforce local input, not full forwarded transit protection. Connection Trace uses real route/conntrack observation, not a per-packet verdict.
- Physical multi-host HA, real Multi-WAN link failure, BGP/OSPF convergence, physical 802.1X, signed Windows/macOS clients, external AI/Cloudflare and complete end-to-end testing of every module are not established.
- No new ISO accompanies this AGP release; previous installation-media validation does not establish a fresh 1.0.0 installation.
- Review affected services, backup configurations and test in a lab before deployment; use the signed transactional AGP updater. This release does not change the main firewall remotely.
- The previous RC6 evidence documents distinct API smoke tests, underlying Linux primitives and operational checks; it is not a blanket acceptance of every management feature.
