# AEGIS v1.0.1-rc.5 — experimental DNS Shield

- Managed DNS blocklist synchronization, native Unbound enforcement and last-good retention.
- Adult category automatically selects a dedicated adult feed when enabled, independent of AI advisory/autonomous mode.
- General-purpose HaGeZi Multi Pro enabled by default/migrated for the existing advertising/tracking policy; editable list controls, status, counts and timestamps.
- Built-in sources only, bounded downloads over verified HTTPS, no redirects or arbitrary URL input. Removed obsolete URLhaus hostfile endpoint (HTTP 410).
- Actual isolated Debian/Unbound test: 241,904 general feed entries and 218,013 adult entries loaded; DNS A/AAAA adult source NXDOMAIN, general source NXDOMAIN, positive local answer, disabled adult rules removed.
- Adult filtering remains an administrator-selected category. Client must use AEGIS DNS; browser DoH or other external DNS can bypass this protection. Counts refer to loaded list entries, not confirmed blocked client queries.
- 132 Rust tests passed; six-locale frontend build and typecheck passed. Full installed-appliance validation remains pending. AGP-only experimental update; no new ISO or stable promotion.
