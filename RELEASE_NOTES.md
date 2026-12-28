# AEGIS AI Firewall `v0.9.2-rc.4` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Fixed in `v0.9.2-rc.4`
- **Offline `.agp` Upload (`src/api.rs`, `web/src/views/SystemView.vue`)**: Fixed `POST /api/v1/updates/offline` failing with `invalid JSON` when uploading `.agp` bundles larger than 512 KiB (`MAX_JSON_BYTES`); Web Admin now uploads raw `application/octet-stream` directly and backend supports both raw binary and large `bundle_hex`.

## Verification Evidence
- **Rust Test Suite (`aegis-rust-test:latest` with `argon2`):** `123 passed, 0 failed, 0 skipped`.
- **Frontend:** `vue-tsc --noEmit` + `check-i18n.mjs` (`6` locales, `0` hardcoded strings) + `vite build` PASS.
- **Live QA Validation:** Tested `POST /api/v1/updates/offline` binary `.agp` upload & install on VM `113`.
