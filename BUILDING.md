# Building AEGIS from Source

## Prerequisites
- Rust toolchain (`rustc` / `cargo`)
- Node.js 20+ & `npm`
- System tools for tests/runtime: `argon2`, `openssl`, `curl`, `nftables`

## Build Steps
```bash
# 1. Build Web Admin
cd web && npm ci && npm run typecheck && npm run build && cd ..

# 2. Run Rust tests & build release binaries
cargo test --workspace --locked
cargo build --release --locked
```
