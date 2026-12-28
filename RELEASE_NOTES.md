# AEGIS AI Firewall `v0.9.2-rc.6` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Fixed in `v0.9.2-rc.6`
- **Unified Terminal Console Output:** Debian Packages, Security Updates, and Kernel Management now display `apt-get` and kernel output inside a dark terminal screen with line breaks, Copy, Expand/Collapse, and Clear controls matching the AGP Update Console.
- **System `ping` Repair:** Routed `CommandCenter` `ping` through `aegis-fw-agent` (`CAP_NET_RAW`), enabled `net.ipv4.ping_group_range = 0 2147483647` via `/etc/sysctl.d/99-aegis-ping.conf`, and ensured `iputils-ping` is included in the ISO.
- Includes all `v0.9.2-rc.5` fixes (nginx `64m` upload limit, async `aegis-pkg` offline `.agp` install, raw binary `.agp` upload).
