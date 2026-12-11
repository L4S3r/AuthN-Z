//! AES-256-GCM envelope encryption for persisted asymmetric signing keys (`signing_keys`).
//! Ciphertext wire format: `v1:<base64url(12-byte-nonce)>:<base64url(ciphertext+tag)>`.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{AuthNZError, Result};

fn derive_key(key_material: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"authnz:key-encryption:v1:");
    hasher.update(key_material.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Encrypt a secret string (such as a PKCS#8 Ed25519 private key PEM) using AES-256-GCM.
pub fn encrypt_secret(plaintext: &str, key_material: &str) -> Result<String> {
    if key_material.trim().is_empty() {
        return Err(AuthNZError::Crypto(
            "AUTHNZ_KEY_ENCRYPTION_KEY must not be empty.".into(),
        ));
    }
    let mut key_bytes = derive_key(key_material);
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| AuthNZError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    key_bytes.zeroize();

    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| AuthNZError::Crypto(format!("AES-256-GCM encryption failed: {e}")))?;

    Ok(format!(
        "v1:{}:{}",
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(ciphertext)
    ))
}

/// Decrypt a `v1:<nonce>:<ciphertext>` secret produced by [`encrypt_secret`].
pub fn decrypt_secret(encoded: &str, key_material: &str) -> Result<String> {
    let mut parts = encoded.split(':');
    let version = parts.next().unwrap_or("");
    let nonce_b64 = parts
        .next()
        .ok_or_else(|| AuthNZError::Crypto("Malformed encrypted key envelope.".into()))?;
    let ct_b64 = parts
        .next()
        .ok_or_else(|| AuthNZError::Crypto("Malformed encrypted key envelope.".into()))?;
    if version != "v1" || parts.next().is_some() {
        return Err(AuthNZError::Crypto(
            "Unsupported encrypted key envelope version.".into(),
        ));
    }

    let nonce_vec = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|e| AuthNZError::Crypto(format!("Invalid nonce encoding: {e}")))?;
    if nonce_vec.len() != 12 {
        return Err(AuthNZError::Crypto("Invalid AES-GCM nonce length.".into()));
    }
    let ct = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|e| AuthNZError::Crypto(format!("Invalid ciphertext encoding: {e}")))?;

    let mut key_bytes = derive_key(key_material);
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| AuthNZError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    key_bytes.zeroize();

    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_vec), ct.as_ref())
        .map_err(|_| {
            AuthNZError::Crypto(
                "Failed to decrypt key (wrong encryption key or tampered ciphertext).".into(),
            )
        })?;

    String::from_utf8(plaintext)
        .map_err(|e| AuthNZError::Crypto(format!("Decrypted secret is not valid UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_rejection() {
        let key = "super-secret-master-key-for-tests";
        let pem = "-----BEGIN PRIVATE KEY-----\nTESTKEYDATA\n-----END PRIVATE KEY-----\n";
        let enc = encrypt_secret(pem, key).expect("encrypt");
        assert!(enc.starts_with("v1:"));
        assert_ne!(enc, pem);

        let dec = decrypt_secret(&enc, key).expect("decrypt");
        assert_eq!(dec, pem);

        assert!(decrypt_secret(&enc, "wrong-key").is_err());
        assert!(decrypt_secret("v2:abc:def", key).is_err());
    }
}
