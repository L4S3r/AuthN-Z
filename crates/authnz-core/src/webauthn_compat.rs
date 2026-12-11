use std::io::Cursor;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{DerSignature as P256DerSignature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint as P256EncodedPoint;
use p384::ecdsa::{DerSignature as P384DerSignature, VerifyingKey as P384VerifyingKey};
use p384::EncodedPoint as P384EncodedPoint;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::{BigUint, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AuthNZError, Result};

/// WebAuthn Level 3 authenticatorData flags (byte 32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthenticatorFlags {
    /// Bit 0 (0x01): User Present (UP)
    pub up: bool,
    /// Bit 2 (0x04): User Verified (UV)
    pub uv: bool,
    /// Bit 3 (0x08): Backup Eligibility (BE) — synced/multi-device passkey capability
    pub be: bool,
    /// Bit 4 (0x10): Backup State (BS) — credential currently backed up
    pub bs: bool,
    /// Bit 6 (0x40): Attested Credential Data included (AT)
    pub at: bool,
    /// Bit 7 (0x80): Extension Data included (ED)
    pub ed: bool,
}

impl AuthenticatorFlags {
    pub fn from_byte(flags: u8) -> Self {
        Self {
            up: (flags & 0x01) != 0,
            uv: (flags & 0x04) != 0,
            be: (flags & 0x08) != 0,
            bs: (flags & 0x10) != 0,
            at: (flags & 0x40) != 0,
            ed: (flags & 0x80) != 0,
        }
    }
}

/// Parsed COSE public key supporting ES256 (-7), EdDSA (-8), RS256 (-257), and ES384 (-35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "UPPERCASE")]
pub enum CosePublicKey {
    /// COSE alg -7 (ES256 / P-256)
    Es256 { x: Vec<u8>, y: Vec<u8> },
    /// COSE alg -8 (EdDSA / Ed25519)
    EdDsa { x: Vec<u8> },
    /// COSE alg -257 (RS256 / RSASSA-PKCS1-v1_5 + SHA-256)
    Rs256 { n: Vec<u8>, e: Vec<u8> },
    /// COSE alg -35 (ES384 / P-384)
    Es384 { x: Vec<u8>, y: Vec<u8> },
}

impl CosePublicKey {
    pub fn cose_alg_id(&self) -> i64 {
        match self {
            Self::Es256 { .. } => -7,
            Self::EdDsa { .. } => -8,
            Self::Rs256 { .. } => -257,
            Self::Es384 { .. } => -35,
        }
    }
}

/// Decoded `AttestedCredentialData` compatible with python-fido2 and W3C WebAuthn Level 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedPasskeyCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub public_key: CosePublicKey,
}

impl ParsedPasskeyCredential {
    pub fn aaguid_hex(&self) -> String {
        hex::encode(self.aaguid)
    }

    pub fn aaguid_uuid(&self) -> String {
        let h = hex::encode(self.aaguid);
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }
}

/// Result of a verified WebAuthn Level 3 registration ceremony.
#[derive(Debug, Clone)]
pub struct VerifiedRegistration {
    pub parsed: ParsedPasskeyCredential,
    /// Clean base64url-encoded `AttestedCredentialData` (trailing CBOR extensions stripped).
    pub public_key_b64url: String,
    pub sign_count: u32,
    pub flags: AuthenticatorFlags,
    pub attestation_format: String,
}

/// Result of a verified WebAuthn Level 3 authentication assertion.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedAssertion {
    pub new_counter: u32,
    pub flags: AuthenticatorFlags,
}

/// Input bundle for verifying a WebAuthn Level 3 registration ceremony.
pub struct RegistrationVerifyInput<'a> {
    pub expected_rp_id: &'a str,
    pub expected_challenge: &'a str,
    pub expected_origin: &'a str,
    pub client_data_json_b64url: &'a str,
    pub attestation_object_b64url: &'a str,
    pub require_user_verification: bool,
    pub allow_cross_origin: bool,
}

/// Input bundle for verifying a WebAuthn assertion (v1 compat + Level 3).
pub struct LegacyAssertionInput<'a> {
    pub stored_counter: u32,
    pub expected_rp_id: &'a str,
    pub expected_challenge: &'a str,
    pub expected_origin: &'a str,
    pub client_data_json_b64url: &'a str,
    pub authenticator_data_b64url: &'a str,
    pub signature_b64url: &'a str,
}

/// Decode flexible base64url string (with or without `=` padding).
pub fn b64url_decode(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| AuthNZError::WebAuthnVerificationFailed(format!("Invalid base64url: {e}")))
}

/// Parse `AttestedCredentialData` bytes (and return the exact consumed length before any trailing ED CBOR):
/// `aaguid (16B) || cred_id_len (u16 BE) || cred_id (cred_id_len B) || CBOR(COSE_Key)`
pub fn parse_attested_credential_data_bytes(
    raw: &[u8],
) -> Result<(ParsedPasskeyCredential, usize)> {
    if raw.len() < 18 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "AttestedCredentialData shorter than 18 bytes.".into(),
        ));
    }

    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&raw[..16]);

    let cred_len = u16::from_be_bytes([raw[16], raw[17]]) as usize;
    let cose_offset = 18 + cred_len;
    if raw.len() <= cose_offset {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "AttestedCredentialData truncated before COSE key.".into(),
        ));
    }

    let credential_id = raw[18..cose_offset].to_vec();
    let mut cursor = Cursor::new(&raw[cose_offset..]);
    let cbor_val: CborValue = ciborium::from_reader(&mut cursor).map_err(|e| {
        AuthNZError::WebAuthnVerificationFailed(format!("Failed to decode CBOR COSE key: {e}"))
    })?;
    let consumed_len = cose_offset + (cursor.position() as usize);

    let map = match cbor_val {
        CborValue::Map(entries) => entries,
        _ => {
            return Err(AuthNZError::WebAuthnVerificationFailed(
                "COSE key is not a CBOR map.".into(),
            ))
        }
    };

    let kty = cbor_get_i64(&map, 1)?;
    let alg = cbor_get_i64(&map, 3)?;

    let public_key = match (kty, alg) {
        (2, -7) => {
            let x = cbor_get_bytes(&map, -2)?;
            let y = cbor_get_bytes(&map, -3)?;
            CosePublicKey::Es256 { x, y }
        }
        (2, -35) => {
            let x = cbor_get_bytes(&map, -2)?;
            let y = cbor_get_bytes(&map, -3)?;
            CosePublicKey::Es384 { x, y }
        }
        (1, -8) => {
            let x = cbor_get_bytes(&map, -2)?;
            CosePublicKey::EdDsa { x }
        }
        (3, -257) => {
            let n = cbor_get_bytes(&map, -1)?;
            let e = cbor_get_bytes(&map, -2)?;
            CosePublicKey::Rs256 { n, e }
        }
        _ => {
            return Err(AuthNZError::WebAuthnVerificationFailed(format!(
                "Unsupported COSE key kty={kty}, alg={alg}."
            )))
        }
    };

    Ok((
        ParsedPasskeyCredential {
            aaguid,
            credential_id,
            public_key,
        },
        consumed_len,
    ))
}

/// Parse python-fido2 / WebAuthn `AttestedCredentialData` encoded as base64url.
pub fn parse_fido2_attested_credential_data(
    public_key_b64url: &str,
) -> Result<ParsedPasskeyCredential> {
    let raw = b64url_decode(public_key_b64url)?;
    let (parsed, _) = parse_attested_credential_data_bytes(&raw)?;
    Ok(parsed)
}

/// Extract the 32-bit sign counter from raw WebAuthn `authenticatorData` (bytes 33..37, big-endian).
pub fn extract_sign_counter(authenticator_data: &[u8]) -> Result<u32> {
    if authenticator_data.len() < 37 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "authenticatorData shorter than 37 bytes.".into(),
        ));
    }
    Ok(u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]))
}

/// W3C WebAuthn Level 2/3 §7.2 sign-counter clone detection rule:
/// - Synced passkeys (iCloud Keychain, Google Password Manager, 1Password) report `0` on every use:
///   when `stored == 0 && incoming == 0`, keep `0` (do NOT falsely increment or flag cloning).
/// - Whenever either counter is non-zero, `incoming` MUST be strictly greater than `stored`.
pub fn verify_sign_counter(stored_counter: u32, incoming_counter: u32) -> Result<u32> {
    if stored_counter == 0 && incoming_counter == 0 {
        return Ok(0);
    }
    if incoming_counter <= stored_counter {
        return Err(AuthNZError::WebAuthnCloneDetected(format!(
            "WebAuthn sign counter regression detected: incoming counter ({incoming_counter}) <= stored counter ({stored_counter})."
        )));
    }
    Ok(incoming_counter)
}

/// Verify a cryptographic signature against any supported WebAuthn COSE key (`ES256`, `EdDSA`, `RS256`, `ES384`).
pub fn verify_cose_signature(
    public_key: &CosePublicKey,
    signed_payload: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    match public_key {
        CosePublicKey::Es256 { x, y } => {
            let x_pad = pad_coordinate::<32>(x)?;
            let y_pad = pad_coordinate::<32>(y)?;
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(&x_pad);
            sec1[33..65].copy_from_slice(&y_pad);
            let point = P256EncodedPoint::from_bytes(sec1).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-256 point: {e}"))
            })?;
            let vk = P256VerifyingKey::from_encoded_point(&point).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-256 key: {e}"))
            })?;
            let sig = P256DerSignature::from_bytes(sig_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid DER ECDSA signature: {e}"))
            })?;
            vk.verify(signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic ES256 signature verification failed.".into(),
                )
            })
        }
        CosePublicKey::Es384 { x, y } => {
            let x_pad = pad_coordinate::<48>(x)?;
            let y_pad = pad_coordinate::<48>(y)?;
            let mut sec1 = [0u8; 97];
            sec1[0] = 0x04;
            sec1[1..49].copy_from_slice(&x_pad);
            sec1[49..97].copy_from_slice(&y_pad);
            let point = P384EncodedPoint::from_bytes(sec1).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-384 point: {e}"))
            })?;
            let vk = P384VerifyingKey::from_encoded_point(&point).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-384 key: {e}"))
            })?;
            let sig = P384DerSignature::from_bytes(sig_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!(
                    "Invalid DER P-384 ECDSA signature: {e}"
                ))
            })?;
            vk.verify(signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic ES384 signature verification failed.".into(),
                )
            })
        }
        CosePublicKey::EdDsa { x } => {
            let key_bytes: [u8; 32] = x.as_slice().try_into().map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed("Invalid Ed25519 key length.".into())
            })?;
            let vk = EdVerifyingKey::from_bytes(&key_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid Ed25519 key: {e}"))
            })?;
            let sig = EdSignature::from_slice(sig_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid Ed25519 signature: {e}"))
            })?;
            vk.verify(signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic EdDSA signature verification failed.".into(),
                )
            })
        }
        CosePublicKey::Rs256 { n, e } => {
            if n.len() < 128 || e.is_empty() {
                return Err(AuthNZError::WebAuthnVerificationFailed(
                    "Invalid RS256 public key parameters.".into(),
                ));
            }
            let pub_key = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e))
                .map_err(|err| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid RS256 key: {err}"))
            })?;
            let vk = RsaVerifyingKey::<Sha256>::new(pub_key);
            let sig = RsaSignature::try_from(sig_bytes).map_err(|err| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid RS256 signature: {err}"))
            })?;
            vk.verify(signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic RS256 signature verification failed.".into(),
                )
            })
        }
    }
}

/// Verify a WebAuthn Level 3 registration attestation (`clientDataJSON`, `attestationObject`,
/// `rpIdHash`, flags `UP`/`UV`/`BE`/`BS`/`AT`/`ED`, COSE key, and `packed` self-attestation).
pub fn verify_registration_attestation(
    input: &RegistrationVerifyInput<'_>,
) -> Result<VerifiedRegistration> {
    let client_data_raw = b64url_decode(input.client_data_json_b64url)?;
    let client_data: serde_json::Value = serde_json::from_slice(&client_data_raw).map_err(|e| {
        AuthNZError::WebAuthnVerificationFailed(format!("Invalid clientDataJSON: {e}"))
    })?;

    if client_data.get("type").and_then(|v| v.as_str()) != Some("webauthn.create") {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "clientDataJSON.type must be 'webauthn.create'.".into(),
        ));
    }
    if client_data.get("challenge").and_then(|v| v.as_str()) != Some(input.expected_challenge) {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Challenge mismatch in clientDataJSON.".into(),
        ));
    }
    if client_data.get("origin").and_then(|v| v.as_str()) != Some(input.expected_origin) {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Origin mismatch in clientDataJSON.".into(),
        ));
    }
    if !input.allow_cross_origin
        && client_data
            .get("crossOrigin")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Cross-origin WebAuthn registration is not permitted.".into(),
        ));
    }

    let att_bytes = b64url_decode(input.attestation_object_b64url)?;
    let cbor_val: CborValue = ciborium::from_reader(att_bytes.as_slice()).map_err(|e| {
        AuthNZError::WebAuthnVerificationFailed(format!("Invalid CBOR attestationObject: {e}"))
    })?;

    let entries = match cbor_val {
        CborValue::Map(m) => m,
        _ => {
            return Err(AuthNZError::WebAuthnVerificationFailed(
                "attestationObject is not a CBOR map.".into(),
            ))
        }
    };

    let fmt = cbor_get_text(&entries, "fmt").unwrap_or_else(|| "none".to_string());
    let auth_data = cbor_get_text_bytes(&entries, "authData").ok_or_else(|| {
        AuthNZError::WebAuthnVerificationFailed("Missing authData in attestationObject.".into())
    })?;
    if auth_data.len() <= 37 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "authData does not contain attested credential data.".into(),
        ));
    }

    let expected_rp_hash = Sha256::digest(input.expected_rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "RP ID hash mismatch in attestationObject.".into(),
        ));
    }

    let flags = AuthenticatorFlags::from_byte(auth_data[32]);
    if !flags.up || !flags.at {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Authenticator did not assert UP and AT flags.".into(),
        ));
    }
    if input.require_user_verification && !flags.uv {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "User Verification (UV) flag required but not set by authenticator.".into(),
        ));
    }

    let sign_count = extract_sign_counter(&auth_data)?;
    let (parsed, att_cred_len) = parse_attested_credential_data_bytes(&auth_data[37..])?;
    let clean_att_cred_bytes = &auth_data[37..37 + att_cred_len];
    let public_key_b64url = URL_SAFE_NO_PAD.encode(clean_att_cred_bytes);

    // Verify attestation statement structure and `packed` self-attestation signature
    let att_stmt = cbor_get_text_value(&entries, "attStmt");
    match fmt.as_str() {
        "none" => {
            if let Some(CborValue::Map(m)) = att_stmt {
                if !m.is_empty() {
                    return Err(AuthNZError::WebAuthnVerificationFailed(
                        "Attestation format 'none' must have an empty attStmt.".into(),
                    ));
                }
            }
        }
        "packed" => {
            let Some(CborValue::Map(stmt_map)) = att_stmt else {
                return Err(AuthNZError::WebAuthnVerificationFailed(
                    "Packed attestation requires a CBOR map attStmt.".into(),
                ));
            };
            let sig = cbor_get_text_bytes(stmt_map, "sig").ok_or_else(|| {
                AuthNZError::WebAuthnVerificationFailed("Packed attestation missing 'sig'.".into())
            })?;
            let has_x5c = cbor_get_text_value(stmt_map, "x5c").is_some();
            if !has_x5c {
                // Self-attestation: verify `sig` over `authData || SHA256(clientDataJSON)` with credential key
                if let Some(stmt_alg) = cbor_get_text_i64(stmt_map, "alg") {
                    if stmt_alg != parsed.public_key.cose_alg_id() {
                        return Err(AuthNZError::WebAuthnVerificationFailed(
                            "Packed self-attestation algorithm does not match credential COSE key."
                                .into(),
                        ));
                    }
                }
                let cd_hash = Sha256::digest(&client_data_raw);
                let mut payload = Vec::with_capacity(auth_data.len() + 32);
                payload.extend_from_slice(&auth_data);
                payload.extend_from_slice(&cd_hash);
                verify_cose_signature(&parsed.public_key, &payload, &sig)?;
            }
        }
        "fido-u2f" | "apple" | "android-key" | "android-safetynet" | "tpm" => {
            if !matches!(att_stmt, Some(CborValue::Map(_))) {
                return Err(AuthNZError::WebAuthnVerificationFailed(format!(
                    "Attestation format '{fmt}' requires a CBOR map attStmt."
                )));
            }
        }
        other => {
            return Err(AuthNZError::WebAuthnVerificationFailed(format!(
                "Unsupported WebAuthn attestation format '{other}'."
            )));
        }
    }

    Ok(VerifiedRegistration {
        parsed,
        public_key_b64url,
        sign_count,
        flags,
        attestation_format: fmt,
    })
}

/// Full WebAuthn Level 3 assertion verification (RP ID hash, UP/UV/BE/BS flags, challenge, origin,
/// crossOrigin policy, sign counter, and cryptographic signature across ES256/EdDSA/RS256/ES384).
pub fn verify_assertion(
    cred: &ParsedPasskeyCredential,
    input: &LegacyAssertionInput<'_>,
    require_user_verification: bool,
    allow_cross_origin: bool,
) -> Result<VerifiedAssertion> {
    let client_data_raw = b64url_decode(input.client_data_json_b64url)?;
    let client_data: serde_json::Value = serde_json::from_slice(&client_data_raw).map_err(|e| {
        AuthNZError::WebAuthnVerificationFailed(format!("Invalid clientDataJSON: {e}"))
    })?;

    if client_data.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "clientDataJSON.type must be 'webauthn.get'.".into(),
        ));
    }
    if client_data.get("challenge").and_then(|v| v.as_str()) != Some(input.expected_challenge) {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Challenge mismatch in clientDataJSON.".into(),
        ));
    }
    if client_data.get("origin").and_then(|v| v.as_str()) != Some(input.expected_origin) {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Origin mismatch in clientDataJSON.".into(),
        ));
    }
    if !allow_cross_origin
        && client_data
            .get("crossOrigin")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "Cross-origin WebAuthn authentication is not permitted.".into(),
        ));
    }

    let auth_data = b64url_decode(input.authenticator_data_b64url)?;
    if auth_data.len() < 37 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "authenticatorData shorter than 37 bytes.".into(),
        ));
    }

    let expected_rp_hash = Sha256::digest(input.expected_rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "RP ID hash mismatch in authenticatorData.".into(),
        ));
    }

    let flags = AuthenticatorFlags::from_byte(auth_data[32]);
    if !flags.up {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "User Present (UP) flag not set.".into(),
        ));
    }
    if require_user_verification && !flags.uv {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "User Verification (UV) flag required but not set by authenticator.".into(),
        ));
    }

    let incoming_counter = extract_sign_counter(&auth_data)?;
    let new_counter = verify_sign_counter(input.stored_counter, incoming_counter)?;

    let sig_bytes = b64url_decode(input.signature_b64url)?;
    let client_data_hash = Sha256::digest(&client_data_raw);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    verify_cose_signature(&cred.public_key, &signed_payload, &sig_bytes)?;

    Ok(VerifiedAssertion { new_counter, flags })
}

/// Backward-compatible assertion verifier returning the updated sign counter.
pub fn verify_legacy_assertion(
    cred: &ParsedPasskeyCredential,
    input: &LegacyAssertionInput<'_>,
) -> Result<u32> {
    verify_assertion(cred, input, false, false).map(|res| res.new_counter)
}

fn pad_coordinate<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    if bytes.len() > N {
        return Err(AuthNZError::WebAuthnVerificationFailed(format!(
            "EC coordinate length {} exceeds expected {N} bytes.",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out[N - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

fn cbor_get_i64(entries: &[(CborValue, CborValue)], key: i64) -> Result<i64> {
    for (k, v) in entries {
        if let CborValue::Integer(ki) = k {
            if i128::from(*ki) == i128::from(key) {
                if let CborValue::Integer(vi) = v {
                    return i64::try_from(i128::from(*vi)).map_err(|_| {
                        AuthNZError::WebAuthnVerificationFailed("COSE integer out of range.".into())
                    });
                }
            }
        }
    }
    Err(AuthNZError::WebAuthnVerificationFailed(format!(
        "Missing integer COSE key field {key}."
    )))
}

fn cbor_get_bytes(entries: &[(CborValue, CborValue)], key: i64) -> Result<Vec<u8>> {
    for (k, v) in entries {
        if let CborValue::Integer(ki) = k {
            if i128::from(*ki) == i128::from(key) {
                if let CborValue::Bytes(bytes) = v {
                    return Ok(bytes.clone());
                }
            }
        }
    }
    Err(AuthNZError::WebAuthnVerificationFailed(format!(
        "Missing byte COSE key field {key}."
    )))
}

fn cbor_get_text(entries: &[(CborValue, CborValue)], key: &str) -> Option<String> {
    for (k, v) in entries {
        if let CborValue::Text(kt) = k {
            if kt == key {
                if let CborValue::Text(vt) = v {
                    return Some(vt.clone());
                }
            }
        }
    }
    None
}

fn cbor_get_text_bytes(entries: &[(CborValue, CborValue)], key: &str) -> Option<Vec<u8>> {
    for (k, v) in entries {
        if let CborValue::Text(kt) = k {
            if kt == key {
                if let CborValue::Bytes(bytes) = v {
                    return Some(bytes.clone());
                }
            }
        }
    }
    None
}

fn cbor_get_text_i64(entries: &[(CborValue, CborValue)], key: &str) -> Option<i64> {
    for (k, v) in entries {
        if let CborValue::Text(kt) = k {
            if kt == key {
                if let CborValue::Integer(vi) = v {
                    return i64::try_from(i128::from(*vi)).ok();
                }
            }
        }
    }
    None
}

fn cbor_get_text_value<'a>(
    entries: &'a [(CborValue, CborValue)],
    key: &str,
) -> Option<&'a CborValue> {
    for (k, v) in entries {
        if let CborValue::Text(kt) = k {
            if kt == key {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey as EdSigningKey;
    use p384::ecdsa::{
        signature::Signer as P384Signer, DerSignature as P384Sig, SigningKey as P384SigningKey,
    };
    use rand::rngs::OsRng;
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::SignatureEncoding;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;

    fn encode_cbor(val: &CborValue) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(val, &mut buf).unwrap();
        buf
    }

    fn build_auth_data(rp_id: &str, flags: u8, counter: u32, extra: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(extra);
        out
    }

    #[test]
    fn synced_passkey_zero_counter_never_triggers_false_clone() {
        assert_eq!(verify_sign_counter(0, 0).unwrap(), 0);
        assert_eq!(verify_sign_counter(0, 1).unwrap(), 1);
        assert_eq!(verify_sign_counter(1, 2).unwrap(), 2);
        assert!(matches!(
            verify_sign_counter(1, 1),
            Err(AuthNZError::WebAuthnCloneDetected(_))
        ));
        assert!(matches!(
            verify_sign_counter(5, 0),
            Err(AuthNZError::WebAuthnCloneDetected(_))
        ));
    }

    #[test]
    fn eddsa_rs256_and_es384_assertions_and_packed_self_attestation_verify() {
        let rp_id = "example.com";
        let origin = "https://example.com";
        let challenge = "level3_challenge_xyz";

        // 1. EdDSA (-8) with trailing ED CBOR extension + packed self-attestation
        let ed_sk = EdSigningKey::generate(&mut OsRng);
        let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
        let ed_cose = encode_cbor(&CborValue::Map(vec![
            (CborValue::Integer(1.into()), CborValue::Integer(1.into())),
            (
                CborValue::Integer(3.into()),
                CborValue::Integer((-8).into()),
            ),
            (
                CborValue::Integer((-1).into()),
                CborValue::Integer(6.into()),
            ),
            (CborValue::Integer((-2).into()), CborValue::Bytes(ed_pk)),
        ]));
        let mut att_cred = vec![0x11u8; 16];
        let cid = b"ed25519-cred-id";
        att_cred.extend_from_slice(&(cid.len() as u16).to_be_bytes());
        att_cred.extend_from_slice(cid);
        att_cred.extend_from_slice(&ed_cose);
        // Append CBOR extension map (ED flag = 0x80) to prove exact slicing strips extensions cleanly
        let ext_cbor = encode_cbor(&CborValue::Map(vec![(
            CborValue::Text("credProps".into()),
            CborValue::Bool(true),
        )]));
        let mut reg_extra = att_cred.clone();
        reg_extra.extend_from_slice(&ext_cbor);
        // UP(0x01) | UV(0x04) | BE(0x08) | BS(0x10) | AT(0x40) | ED(0x80)
        let reg_auth_data = build_auth_data(
            rp_id,
            0x01 | 0x04 | 0x08 | 0x10 | 0x40 | 0x80,
            0,
            &reg_extra,
        );
        let reg_cd = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string();
        let mut att_payload = reg_auth_data.clone();
        att_payload.extend_from_slice(&Sha256::digest(reg_cd.as_bytes()));
        let att_sig = ed_sk.sign(&att_payload).to_bytes().to_vec();

        let att_obj = encode_cbor(&CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("packed".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(reg_auth_data),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(vec![
                    (
                        CborValue::Text("alg".into()),
                        CborValue::Integer((-8).into()),
                    ),
                    (CborValue::Text("sig".into()), CborValue::Bytes(att_sig)),
                ]),
            ),
        ]));

        let reg = verify_registration_attestation(&RegistrationVerifyInput {
            expected_rp_id: rp_id,
            expected_challenge: challenge,
            expected_origin: origin,
            client_data_json_b64url: &URL_SAFE_NO_PAD.encode(reg_cd.as_bytes()),
            attestation_object_b64url: &URL_SAFE_NO_PAD.encode(&att_obj),
            require_user_verification: true,
            allow_cross_origin: false,
        })
        .expect("EdDSA packed self-attestation failed");
        assert!(reg.flags.uv && reg.flags.be && reg.flags.bs && reg.flags.ed);
        assert_eq!(reg.attestation_format, "packed");
        // Stored blob must exclude trailing ED extension bytes
        assert_eq!(
            b64url_decode(&reg.public_key_b64url).unwrap().len(),
            att_cred.len()
        );

        // Assertion with UV=true and synced counter=0 -> Ok(0)
        let assert_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        })
        .to_string();
        let assert_ad = build_auth_data(rp_id, 0x01 | 0x04 | 0x08 | 0x10, 0, &[]);
        let mut assert_payload = assert_ad.clone();
        assert_payload.extend_from_slice(&Sha256::digest(assert_cd.as_bytes()));
        let assert_sig = ed_sk.sign(&assert_payload).to_bytes();

        let verified = verify_assertion(
            &reg.parsed,
            &LegacyAssertionInput {
                stored_counter: 0,
                expected_rp_id: rp_id,
                expected_challenge: challenge,
                expected_origin: origin,
                client_data_json_b64url: &URL_SAFE_NO_PAD.encode(assert_cd.as_bytes()),
                authenticator_data_b64url: &URL_SAFE_NO_PAD.encode(&assert_ad),
                signature_b64url: &URL_SAFE_NO_PAD.encode(assert_sig),
            },
            true,
            false,
        )
        .expect("EdDSA assertion failed");
        assert_eq!(verified.new_counter, 0);
        assert!(verified.flags.uv);

        // 2. RS256 (-257) assertion verification (Windows Hello / TPM 2.0)
        let rsa_sk = RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa keygen");
        let rsa_pub = rsa_sk.to_public_key();
        let rsa_signing = RsaSigningKey::<Sha256>::new(rsa_sk);
        let rsa_sig = rsa_signing.sign(&assert_payload).to_vec();
        let rsa_cred = ParsedPasskeyCredential {
            aaguid: [0u8; 16],
            credential_id: b"rsa-cred".to_vec(),
            public_key: CosePublicKey::Rs256 {
                n: rsa_pub.n().to_bytes_be(),
                e: rsa_pub.e().to_bytes_be(),
            },
        };
        verify_cose_signature(&rsa_cred.public_key, &assert_payload, &rsa_sig)
            .expect("RS256 verification failed");

        // 3. ES384 (-35) assertion verification
        let p384_sk = P384SigningKey::random(&mut OsRng);
        let p384_pt = p384_sk.verifying_key().to_encoded_point(false);
        let p384_sig: P384Sig = p384_sk.sign(&assert_payload);
        let p384_cred = ParsedPasskeyCredential {
            aaguid: [0u8; 16],
            credential_id: b"es384-cred".to_vec(),
            public_key: CosePublicKey::Es384 {
                x: p384_pt.x().unwrap().to_vec(),
                y: p384_pt.y().unwrap().to_vec(),
            },
        };
        verify_cose_signature(&p384_cred.public_key, &assert_payload, p384_sig.as_bytes())
            .expect("ES384 verification failed");

        // 4. crossOrigin=true rejected when allow_cross_origin=false
        let cross_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": true,
        })
        .to_string();
        assert!(verify_assertion(
            &reg.parsed,
            &LegacyAssertionInput {
                stored_counter: 0,
                expected_rp_id: rp_id,
                expected_challenge: challenge,
                expected_origin: origin,
                client_data_json_b64url: &URL_SAFE_NO_PAD.encode(cross_cd.as_bytes()),
                authenticator_data_b64url: &URL_SAFE_NO_PAD.encode(&assert_ad),
                signature_b64url: &URL_SAFE_NO_PAD.encode(assert_sig),
            },
            false,
            false,
        )
        .is_err());
    }
}
