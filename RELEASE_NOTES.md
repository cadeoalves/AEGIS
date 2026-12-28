# AEGIS AI Firewall `v0.9.2-rc.9` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Changed in `v0.9.2-rc.9`
- **Standalone HA Module:** High Availability (`aegis-clusterd`, `keepalived`, `conntrackd`) is now managed exclusively as a standalone module in `System → High Availability` with built-in package install/remove and daemon controls, removed from the generic Services Catalog.
- **Immediate `ping` Auto-Install:** Added `iputils-ping` to `APT_ALLOW_PKGS` so diagnostic `ping` requests automatically install `iputils-ping` via `aegis-pkg` if missing on appliances installed from earlier ISOs.
