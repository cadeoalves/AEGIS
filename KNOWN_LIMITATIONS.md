# Known Limitations (`v0.9.1-rc.2`)

1. **Prerelease Status:** `v0.9.1-rc.2` is a public prerelease (`beta`/`rc`), not yet promoted to `stable`.
2. **Prior ISO Installer Defect (`v0.9.0-rc.3` and `v0.9.1-rc.1`):** The earlier `v0.9.0-rc.3` and `v0.9.1-rc.1` ISOs booted directly to a Linux `login:` prompt instead of launching the interactive installer due to missing `aegis-live-boot.service` / `getty@tty1` conflict and missing target packages (`squashfs-tools`, `grub2-common`, `ifupdown`, `isc-dhcp-client`, `networking.service` enablement). **Fixed and validated end-to-end in `v0.9.1-rc.2`.**
3. **72-Hour Stability Gate:** Historical lab soak reached `41.55h` continuous span (`11,138` records); an uninterrupted 72-hour soak on the `v0.9.x` candidate is required before `stable`.
4. **Windows & macOS Clients:** Platform-signed installers require external Authenticode / Apple Developer ID signing certificates; Linux `amd64` `.deb` is currently built and available.
5. **Physical Multi-Host HA & 802.1X Switch Hardware:** Logical two-instance HA is validated; physical multi-host redundancy and hardware 802.1X switches remain external gates.
6. **Upstream Bandwidth Saturation:** Local firewall mitigation cannot prevent physical link saturation upstream of the appliance; optional upstream provider coordination is required for volumetric saturation.
