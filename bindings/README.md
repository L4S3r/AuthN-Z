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

## Security & Usage Notes

- **Access-Token-Only JWKS Verification:** `verify_jwt_with_jwks` across all 4 bindings pins `alg == EdDSA`, `kty == OKP`, `crv == Ed25519`, enforces `type == "access"` (rejecting refresh tokens), and accepts optional `expected_issuer` and `expected_audience`. Expiration vs. invalidity errors are distinguished (`TOKEN_EXPIRED:` / `AUTHNZ_ERR_EXPIRED` vs. `INVALID_TOKEN:` / `AUTHNZ_ERR_INVALID_TOKEN`).
- **C FFI ABI Compatibility & Fail-Closed Booleans:** Original v2.1.0 symbols in [`authnz.h`](c/include/authnz.h) (`authnz_verify_password`, `authnz_verify_jwt_with_jwks`, `authnz_verify_totp_code`, `authnz_verify_webhook`, `authnz_evaluate_access`) preserve their exact v2.1.0 parameter lists so existing linked binaries do not experience ABI breaks. All boolean entry points return `1` ONLY on allow/valid and `0` on deny/invalid OR any error (never returning truthy `-1`), and every `extern "C"` entry point is wrapped in `catch_unwind`. New `*_v2` symbols expose `int32_t *out_error` (`AUTHNZ_OK`, `AUTHNZ_ERR_NULL`, `AUTHNZ_ERR_UTF8`, `AUTHNZ_ERR_INVALID_INPUT`, `AUTHNZ_ERR_EXPIRED`, `AUTHNZ_ERR_INVALID_TOKEN`, `AUTHNZ_ERR_PANIC`) plus `expected_issuer`/`expected_audience` on `authnz_verify_jwt_with_jwks_v2`. Note two intentional security behavior changes on the original v2.1.0 symbols: errors return `0` instead of `-1` (migrate to `*_v2` to inspect error codes), and `authnz_verify_jwt_with_jwks` now rejects refresh tokens (`type != "access"`) and non-`OKP`/`Ed25519` JWKs.
- **Node.js Non-Blocking Password Hashing:** Prefer `hashPasswordAsync` and `verifyPasswordAsync` (libuv threadpool via `napi::Task`) over the deprecated synchronous `hashPassword` / `verifyPassword` functions so Argon2id never blocks the Node event loop.
- **Python Extension Directory Permissions:** Ensure `site-packages/auth_nz` is owned by the deployment user/root and is not writable by untrusted users, since [`auth_nz/_bridge.py`](../auth_nz/_bridge.py) loads `_core*.{so,pyd}` adjacent to the package.
