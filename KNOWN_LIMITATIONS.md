# Known Limitations (`v0.9.0-rc.2`)

1. **Prerelease Status:** `v0.9.0-rc.2` is a public prerelease (`beta`/`rc`), not yet promoted to `stable`.
2. **72-Hour Stability Gate:** Historical lab soak reached `41.55h` continuous span (`11,138` records); an uninterrupted 72-hour soak on `v0.9.0-rc.2` is required before `stable`.
3. **Windows & macOS Clients:** Platform-signed installers require external Authenticode / Apple Developer ID signing certificates; Linux `amd64` `.deb` is currently built and available.
4. **Physical Multi-Host HA & 802.1X Switch Hardware:** Logical two-instance HA is validated; physical multi-host redundancy and hardware 802.1X switches remain external gates.
5. **Upstream Bandwidth Saturation:** Local firewall mitigation cannot prevent physical link saturation upstream of the appliance; optional upstream provider coordination is required for volumetric saturation.
