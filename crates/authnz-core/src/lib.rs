#![forbid(unsafe_code)]

//! Pure, I/O-free core logic for Auth N&Z:
//! - RFC 7807 Problem Details domain errors
//! - Dual-engine Argon2id & Bcrypt password hashing with zero-downtime rehash detection
//! - JWT signing & verification (legacy HS256 + EdDSA/Ed25519 + JWKS)
//! - RFC 6238 TOTP & constant-time single-use backup codes
//! - Device trust token hashing & User-Agent label parsing
//! - Deterministic Python-compatible weak ETag generation & 304 matching
//! - Python-fido2 `AttestedCredentialData` passkey parsing & assertion verification
//! - Declarative RBAC/ABAC policy engine & Redis cache key hashing

pub mod crypto_box;
pub mod device;
pub mod error;
pub mod etag;
pub mod mfa;
pub mod password;
pub mod policy;
pub mod route_policy;
pub mod saml;
pub mod token;
pub mod webauthn_compat;
pub mod webhook;

pub use error::{AuthNZError, ProblemDetails, Result};
pub use mfa::MfaService;
pub use password::{HashAlgorithm, PasswordHasher, PasswordHasherConfig};
pub use policy::DeclarativePolicyEngine;
pub use route_policy::{RoutePolicySet, RouteRule};
pub use token::{Jwk, Jwks, JwtService, TokenClaims, TokenType};
