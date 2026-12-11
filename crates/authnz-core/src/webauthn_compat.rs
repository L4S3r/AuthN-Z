use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::Value as CborValue;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AuthNZError, Result};

/// Parsed COSE public key extracted from python-fido2's `AttestedCredentialData` binary format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "UPPERCASE")]
pub enum CosePublicKey {
    /// COSE alg -7 (ES256 / P-256)
    Es256 { x: Vec<u8>, y: Vec<u8> },
    /// COSE alg -8 (EdDSA / Ed25519)
    EdDsa { x: Vec<u8> },
    /// COSE alg -257 (RS256 / RSA)
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl CosePublicKey {
    pub fn cose_alg_id(&self) -> i64 {
        match self {
            Self::Es256 { .. } => -7,
            Self::EdDsa { .. } => -8,
            Self::Rs256 { .. } => -257,
        }
    }
}

/// Decoded legacy Python `AttestedCredentialData` stored in `users.metadata.passkeys[*].public_key`.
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

    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }
}

/// Decode flexible base64url string (with or without `=` padding).
pub fn b64url_decode(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| AuthNZError::WebAuthnVerificationFailed(format!("Invalid base64url: {e}")))
}

/// Parse python-fido2's `AttestedCredentialData` bytes:
/// `aaguid (16B) || cred_id_len (u16 BE) || cred_id (cred_id_len B) || CBOR(COSE_Key)`
pub fn parse_fido2_attested_credential_data(
    public_key_b64url: &str,
) -> Result<ParsedPasskeyCredential> {
    let raw = b64url_decode(public_key_b64url)?;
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
    let cose_bytes = &raw[cose_offset..];

    let cbor_val: CborValue = ciborium::from_reader(cose_bytes).map_err(|e| {
        AuthNZError::WebAuthnVerificationFailed(format!("Failed to decode CBOR COSE key: {e}"))
    })?;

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

    Ok(ParsedPasskeyCredential {
        aaguid,
        credential_id,
        public_key,
    })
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

/// Sign-counter clone detection rule matching Python `WebAuthnService`:
/// if either counter > 0, incoming must be strictly greater than stored.
pub fn verify_sign_counter(stored_counter: u32, incoming_counter: u32) -> Result<u32> {
    if (incoming_counter > 0 || stored_counter > 0) && incoming_counter <= stored_counter {
        return Err(AuthNZError::WebAuthnCloneDetected(format!(
            "WebAuthn sign counter regression detected: incoming counter ({incoming_counter}) <= stored counter ({stored_counter})."
        )));
    }
    Ok(if incoming_counter > 0 {
        incoming_counter
    } else {
        stored_counter.saturating_add(1)
    })
}

/// Input bundle for verifying a WebAuthn assertion against a legacy python-fido2 credential.
pub struct LegacyAssertionInput<'a> {
    pub stored_counter: u32,
    pub expected_rp_id: &'a str,
    pub expected_challenge: &'a str,
    pub expected_origin: &'a str,
    pub client_data_json_b64url: &'a str,
    pub authenticator_data_b64url: &'a str,
    pub signature_b64url: &'a str,
}

/// Verify a WebAuthn assertion (RP ID hash, UP flag, challenge/origin, sign counter, and cryptographic signature)
/// directly against a parsed legacy python-fido2 passkey credential.
pub fn verify_legacy_assertion(
    cred: &ParsedPasskeyCredential,
    input: &LegacyAssertionInput<'_>,
) -> Result<u32> {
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

    let auth_data = b64url_decode(input.authenticator_data_b64url)?;
    if auth_data.len() < 37 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "authenticatorData shorter than 37 bytes.".into(),
        ));
    }

    // Verify RP ID hash (bytes 0..32)
    let expected_rp_hash = Sha256::digest(input.expected_rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "RP ID hash mismatch in authenticatorData.".into(),
        ));
    }

    // Verify User Present (UP) flag bit 0
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(AuthNZError::WebAuthnVerificationFailed(
            "User Present (UP) flag not set.".into(),
        ));
    }

    let incoming_counter = extract_sign_counter(&auth_data)?;
    let new_counter = verify_sign_counter(input.stored_counter, incoming_counter)?;

    let sig_bytes = b64url_decode(input.signature_b64url)?;
    let client_data_hash = Sha256::digest(&client_data_raw);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    match &cred.public_key {
        CosePublicKey::Es256 { x, y } => {
            if x.len() != 32 || y.len() != 32 {
                return Err(AuthNZError::WebAuthnVerificationFailed(
                    "Invalid P-256 coordinate length.".into(),
                ));
            }
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(x);
            sec1[33..65].copy_from_slice(y);
            let point = EncodedPoint::from_bytes(sec1).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-256 point: {e}"))
            })?;
            let vk = P256VerifyingKey::from_encoded_point(&point).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid P-256 key: {e}"))
            })?;
            let sig = DerSignature::from_bytes(&sig_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid DER ECDSA signature: {e}"))
            })?;
            vk.verify(&signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic ES256 signature verification failed.".into(),
                )
            })?;
        }
        CosePublicKey::EdDsa { x } => {
            let key_bytes: [u8; 32] = x.as_slice().try_into().map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed("Invalid Ed25519 key length.".into())
            })?;
            let vk = EdVerifyingKey::from_bytes(&key_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid Ed25519 key: {e}"))
            })?;
            let sig = EdSignature::from_slice(&sig_bytes).map_err(|e| {
                AuthNZError::WebAuthnVerificationFailed(format!("Invalid Ed25519 signature: {e}"))
            })?;
            vk.verify(&signed_payload, &sig).map_err(|_| {
                AuthNZError::WebAuthnVerificationFailed(
                    "Cryptographic EdDSA signature verification failed.".into(),
                )
            })?;
        }
        CosePublicKey::Rs256 { .. } => {
            return Err(AuthNZError::WebAuthnVerificationFailed(
                "RS256 legacy assertion verification should use webauthn-rs conversion path."
                    .into(),
            ));
        }
    }

    Ok(new_counter)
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
