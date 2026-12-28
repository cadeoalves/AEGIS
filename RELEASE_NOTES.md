# AEGIS AI Firewall `v0.9.2-rc.8` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Fixed in `v0.9.2-rc.8`
- **System `ping` & Diagnostic Tools:** Automatically installs `iputils-ping` during `.agp` platform upgrades if missing on appliances built from earlier ISOs, resolves standard system binary paths in `diagnostics.rs`, and includes `iputils-ping`, `dnsutils`, `tcpdump`, `traceroute`, and `ethtool` in new ISOs.
- Includes all `v0.9.2-rc.7` features (Debian Full Upgrade button, unified dark terminal console for all update/package/kernel areas, nginx `64m` upload limit, async offline `.agp` install).
