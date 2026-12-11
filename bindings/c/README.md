# C / C++ / Universal FFI Bindings (`bindings/c`)

Exposes the Rust [`authnz-core`](../../crates/authnz-core) IAM engine as a standard C ABI (`cdylib` + `staticlib`) with header [`include/authnz.h`](include/authnz.h) usable from **C, C++, Zig, Swift, Dart FFI, Odin, LuaJIT, and Nim**.

## Build & Test

```bash
# Build shared/static libraries and run Rust FFI unit tests
cargo test --manifest-path bindings/c/Cargo.toml
cargo build --manifest-path bindings/c/Cargo.toml --release

# Compile & run the C example (Linux/macOS)
cc examples/smoke.c -Iinclude -Ltarget/release -lauthnz_ffi -Wl,-rpath,target/release -o smoke
./smoke
```
