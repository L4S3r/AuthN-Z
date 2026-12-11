# =============================================================================
# Auth N&Z v2 — Multi-Stage Rust Distroless Production Dockerfile
# =============================================================================
# Stage 1: Build static-linked Rust `authnz` binary (pure Rustls TLS, no OpenSSL)
FROM rust:1.86-bookworm AS builder

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bindings/python/Cargo.toml ./bindings/python/Cargo.toml
COPY contract/openapi-v1.json ./contract/openapi-v1.json

# Create placeholder python binding source so workspace manifest resolves cleanly
RUN mkdir -p bindings/python/src && echo "" > bindings/python/src/lib.rs

RUN cargo build --release --bin authnz

# =============================================================================
# Stage 2: Minimal Distroless Non-Root Runtime Image (~25MB total)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

WORKDIR /app

COPY --from=builder /build/target/release/authnz /usr/local/bin/authnz
COPY policies ./policies

ENV AUTHNZ_HOST=0.0.0.0 \
    AUTHNZ_PORT=8000 \
    RUST_LOG=info

USER nonroot:nonroot
EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/authnz"]
CMD ["serve"]
