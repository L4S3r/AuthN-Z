# Native Embedded Bindings (`bindings/`)

All native bindings wrap the pure, `#![forbid(unsafe_code)]` Rust crate [`crates/authnz-core`](../crates/authnz-core):

| Directory | Runtime | Package | Exposed Capabilities |
| :--- | :--- | :--- | :--- |
| [`python/`](python) | Python 3.10–3.14 (`abi3`, PyO3 + `maturin`) | `l4s3r-authnz` (`auth_nz._core`) | Argon2id/Bcrypt hashing & rehash, HS256 & EdDSA JWKS verify, TOTP & backup codes, Standard Webhooks, weak ETags, device trust helpers, RBAC/ABAC `PolicyEngine` |
| [`node/`](node) | Node.js (napi-rs) | `@l4s3r/authnz` | Password hashing & verify, EdDSA JWKS verify, TOTP verify, Standard Webhooks, weak ETags, RBAC/ABAC `PolicyEngine` |
| [`wasm/`](wasm) | Cloudflare Workers / Deno / Browsers (`wasm-bindgen`, verify-only) | `@l4s3r/authnz-wasm` | EdDSA JWKS verify, Standard Webhooks verify, weak ETags, RBAC/ABAC `evaluate_access` |
| [`c/`](c) | C / C++ / Zig / Swift / Dart / Odin (C ABI `cdylib` + `staticlib`) | `authnz_ffi` ([`authnz.h`](c/include/authnz.h)) | Password hashing/verify, EdDSA JWKS verify, TOTP verify, Standard Webhooks, weak ETags, RBAC/ABAC `evaluate_access` |

## Build Commands

```bash
# Python unified abi3 wheel (run from repository root)
python -m maturin build --release

# Node.js native addon check / build
cargo check --manifest-path bindings/node/Cargo.toml
cd bindings/node && npm run build

# WASM verify-only edge bundle check / build
cargo check --manifest-path bindings/wasm/Cargo.toml
cd bindings/wasm && npm run build:web

# C / C++ / Universal FFI library test & build
cargo test --manifest-path bindings/c/Cargo.toml
cargo build --manifest-path bindings/c/Cargo.toml --release
```
