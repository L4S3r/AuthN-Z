use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::{rngs::OsRng, Rng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::error::{AuthNZError, Result};

type HmacSha1 = Hmac<Sha1>;

/// Matches Python `urllib.parse.quote(s)` default safe characters (`-`, `_`, `.`, `~`, `/`).
const PYTHON_QUOTE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');

const BACKUP_CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const TOTP_PERIOD_SECONDS: u64 = 30;
const TOTP_DIGITS: u32 = 6;

#[derive(Debug, Default, Clone)]
pub struct MfaService;

impl MfaService {
    pub fn new() -> Self {
        Self
    }

    /// Generate a cryptographically secure 160-bit Base32 uppercase shared secret (32 chars).
    pub fn generate_secret(&self) -> String {
        let mut bytes = [0u8; 20];
        OsRng.fill_bytes(&mut bytes);
        BASE32.encode(&bytes)
    }

    /// Generate an `otpauth://totp/...` URI matching Python `MFAProvider.get_provisioning_uri`.
    pub fn provisioning_uri(&self, secret: &str, account_name: &str, issuer: &str) -> String {
        let clean_issuer = if issuer.is_empty() {
            "Auth N&Z"
        } else {
            issuer
        };
        let clean_account = if account_name.is_empty() {
            "user"
        } else {
            account_name
        };
        let escaped_issuer = utf8_percent_encode(clean_issuer, PYTHON_QUOTE_SET).to_string();
        let escaped_account = utf8_percent_encode(clean_account, PYTHON_QUOTE_SET).to_string();
        format!(
            "otpauth://totp/{escaped_issuer}:{escaped_account}?secret={secret}&issuer={escaped_issuer}&algorithm=SHA1&digits=6&period=30"
        )
    }

    /// Compute the 6-digit RFC 6238 TOTP code for a Base32 secret at a specific Unix timestamp.
    pub fn totp_at(&self, secret_base32: &str, unix_timestamp: u64) -> Result<String> {
        let secret_bytes = decode_base32_flexible(secret_base32)?;
        let counter = unix_timestamp / TOTP_PERIOD_SECONDS;
        Ok(hotp_sha1(&secret_bytes, counter, TOTP_DIGITS))
    }

    /// Verify a TOTP code against a Base32 secret at `unix_timestamp` with ±`tolerance_steps` windows,
    /// returning the matched 30-second time step (for monotonic replay protection).
    pub fn verify_totp_step_at(
        &self,
        secret_base32: &str,
        code: &str,
        unix_timestamp: u64,
        tolerance_steps: u64,
    ) -> Option<u64> {
        let clean: String = code
            .trim()
            .chars()
            .filter(|c| *c != ' ' && *c != '-')
            .collect();
        if clean.len() != TOTP_DIGITS as usize || !clean.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }

        let Ok(secret_bytes) = decode_base32_flexible(secret_base32) else {
            return None;
        };

        let center = unix_timestamp / TOTP_PERIOD_SECONDS;
        let start = center.saturating_sub(tolerance_steps);
        let end = center.saturating_add(tolerance_steps);

        let mut matched_flag = 0u8;
        let mut matched_step = 0u64;
        for step in start..=end {
            let expected = hotp_sha1(&secret_bytes, step, TOTP_DIGITS);
            let is_eq = clean.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8();
            if is_eq == 1 && matched_flag == 0 {
                matched_step = step;
            }
            matched_flag |= is_eq;
        }
        if matched_flag == 1 {
            Some(matched_step)
        } else {
            None
        }
    }

    /// Verify a TOTP code against the current UTC time and return the matched 30-second step.
    pub fn verify_totp_step_now(
        &self,
        secret_base32: &str,
        code: &str,
        tolerance_steps: u64,
    ) -> Option<u64> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.verify_totp_step_at(secret_base32, code, now, tolerance_steps)
    }

    /// Verify a TOTP code against a Base32 secret at `unix_timestamp` with ±`tolerance_steps` windows.
    pub fn verify_totp_at(
        &self,
        secret_base32: &str,
        code: &str,
        unix_timestamp: u64,
        tolerance_steps: u64,
    ) -> bool {
        self.verify_totp_step_at(secret_base32, code, unix_timestamp, tolerance_steps)
            .is_some()
    }

    /// Verify a TOTP code against the current system UTC time.
    pub fn verify_totp_now(&self, secret_base32: &str, code: &str, tolerance_steps: u64) -> bool {
        self.verify_totp_step_now(secret_base32, code, tolerance_steps)
            .is_some()
    }

    /// Generate `count` unique unambiguous alphanumeric recovery codes of length `code_length`.
    pub fn generate_backup_codes(&self, count: usize, code_length: usize) -> Vec<String> {
        let mut unique = HashSet::with_capacity(count);
        let mut rng = OsRng;
        while unique.len() < count {
            let code: String = (0..code_length)
                .map(|_| {
                    let idx = rng.gen_range(0..BACKUP_CODE_ALPHABET.len());
                    BACKUP_CODE_ALPHABET[idx] as char
                })
                .collect();
            unique.insert(code);
        }
        unique.into_iter().collect()
    }

    /// Hash a single backup code using lowercase SHA-256 hex digest.
    pub fn hash_backup_code(&self, code: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(code.trim().as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Constant-time check across all stored hashed backup codes; removes matched code if valid.
    pub fn verify_and_consume_backup_code(
        &self,
        provided_code: &str,
        stored_hashed_codes: &[String],
    ) -> (bool, Vec<String>) {
        let candidate = self.hash_backup_code(provided_code);
        let mut matched_index: Option<usize> = None;

        // Scan every candidate to avoid early-exit timing leaks.
        for (idx, stored) in stored_hashed_codes.iter().enumerate() {
            if candidate.as_bytes().ct_eq(stored.as_bytes()).into() && matched_index.is_none() {
                matched_index = Some(idx);
            }
        }

        let mut remaining = stored_hashed_codes.to_vec();
        if let Some(idx) = matched_index {
            remaining.remove(idx);
            (true, remaining)
        } else {
            (false, remaining)
        }
    }
}

fn decode_base32_flexible(secret: &str) -> Result<Vec<u8>> {
    let mut normalized: String = secret
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    while !normalized.len().is_multiple_of(8) {
        normalized.push('=');
    }
    BASE32
        .decode(normalized.as_bytes())
        .map_err(|e| AuthNZError::Crypto(format!("Invalid Base32 TOTP secret: {e}")))
}

fn hotp_sha1(secret: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any size");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u32.pow(digits);
    let otp = binary % modulus;
    format!("{otp:0width$}", width = digits as usize)
}
