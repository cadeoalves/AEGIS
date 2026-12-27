# Release Signing & Key Custody (`public-root-2026`)

- **Public Key:** Distributed in `metadata/root.pub` and `/etc/aegis/trust/root.pub` (Ed25519).
- **Private Key Custody:** Stored strictly outside Git, outside ISOs, and outside CI artifacts in restricted host storage (`/opt/projects/.aegis-keys/public/root.key`, mode `0600`).
- **Separation of Identities:** Development/lab signing (`lab-root-2026`) is strictly separated from public release signing (`public-root-2026`).
- **Rotation & Recovery:** Trust transitions are signed by the active root key; emergency revocation is published via signed channel metadata.
