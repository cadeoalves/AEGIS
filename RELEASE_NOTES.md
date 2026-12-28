# AEGIS AI Firewall `v0.9.2-rc.3` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## Summary
`v0.9.2-rc.3` fixes the Update Center end-to-end UX and GitHub AGP bundle extraction paths on top of `v0.9.2-rc.2`.

## What's Fixed in `v0.9.2-rc.3`
- **GitHub AGP Extraction (`src/bin/aegis-updater.rs`)**: Supports both `artifacts/<bin>` and `usr/local/bin/<bin>` layouts when unpacking `.agp` bundles downloaded from GitHub Releases.
- **Download Counter Preservation (`src/updater.rs`)**: Preserves `bytes_downloaded` and `bytes_total` during post-download installation stages (`3..11`) instead of resetting to `0 B / 0 B`.
- **Async Download & Live Console (`src/api.rs`, `web/src/views/SystemView.vue`)**: `POST /api/v1/updates/download` runs asynchronously (`202 Accepted` with `409` lock protection), immediately opens the live console with polling, prevents silent stalls in `openConfirmModal()`, and displays the installed Debian package inventory on the `Debian Packages` tab.

## Verification Evidence
- **Rust Test Suite (`aegis-rust-test:latest` with `argon2`):** `123 passed, 0 failed, 0 skipped`.
- **Frontend:** `vue-tsc --noEmit` + `check-i18n.mjs` (`6` locales, `0` hardcoded strings) + `vite build` PASS.
- **Live QA Validation:** Online upgrade (`0.9.2-rc.1.qa.7 -> 0.9.2-rc.2.qa.1`) and Chrome CDP Update Center verification (`0` JS errors, `60` Debian inventory rows rendered).
