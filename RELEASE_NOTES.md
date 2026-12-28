# AEGIS AI Firewall `v0.9.2-rc.5` Release Notes

**EXPERIMENTAL RELEASE — NOT CERTIFIED FOR PRODUCTION USE**

## What's Fixed in `v0.9.2-rc.5`
- **Offline `.agp` Upload End-to-End (`nginx` + `aegis-pkg` + `api.rs` + `SystemView.vue`):**
  - Fixed `413 Request Entity Too Large` from `nginx` by configuring `client_max_body_size 64m` for `/api/v1/updates/offline` (`src/tls.rs` and `/etc/nginx/conf.d/aegis-upload-limit.conf` written during `aegis-updater` apply).
  - Fixed `empty or oversized IPC response` (`400`) during offline `.agp` installation by launching `aegis-updater install-offline` asynchronously via `systemd-run --no-block --collect --unit=aegis-updater-offline` in `aegis-pkg` so service restarts do not sever the synchronous IPC socket.
  - Includes all `v0.9.2-rc.4` fixes: raw `application/octet-stream` binary upload (`POST /api/v1/updates/offline`) bypassing `MAX_JSON_BYTES`, plus real-time update console & stall-recovery hardening.
