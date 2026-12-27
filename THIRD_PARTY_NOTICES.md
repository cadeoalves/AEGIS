# Third-Party Notices

- **Rust Backend (`Cargo.toml`):** Zero external third-party crates (`external_crates: 0`). Built strictly against the Rust standard library and system libraries (`argon2`, `openssl`, `nftables`, `unbound`, `dnsmasq`, `chrony`, `wireguard-tools`, `curl`).
- **Web Admin (`web/package.json`):** Vue 3, Vite, TypeScript, ECharts, Lucide Icons (MIT / Apache-2.0 licensed). See `web/package.json` and `web/package-lock.json` for exact versions.
- **Base OS ISO:** Built from official Debian 13 (`trixie`) repositories (`linux-image-amd64`, `systemd`, `grub`, `nftables`, `squashfs-tools`) in accordance with Debian Free Software Guidelines (DFSG) and GPL/LGPL/MIT obligations.
