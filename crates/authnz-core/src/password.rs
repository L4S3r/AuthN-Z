use argon2::{
    password_hash::{
        rand_core::OsRng, PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString,
    },
    Algorithm, Argon2, Params, Version,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{AuthNZError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    Argon2id,
    Bcrypt,
}

impl HashAlgorithm {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_lowercase().as_str() {
            "argon2id" | "argon2" => Ok(Self::Argon2id),
            "bcrypt" => Ok(Self::Bcrypt),
            other => Err(AuthNZError::BadRequest(format!(
                "Unsupported password hash algorithm: '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordHasherConfig {
    pub default_algorithm: HashAlgorithm,
    pub bcrypt_work_factor: u32,
    pub argon2_time_cost: u32,
    pub argon2_memory_cost_kib: u32,
    pub argon2_parallelism: u32,
}

impl Default for PasswordHasherConfig {
    fn default() -> Self {
        Self {
            default_algorithm: HashAlgorithm::Argon2id,
            bcrypt_work_factor: 12,
            argon2_time_cost: 3,
            argon2_memory_cost_kib: 65536,
            argon2_parallelism: 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PasswordHasher {
    config: PasswordHasherConfig,
}

impl PasswordHasher {
    pub fn new(config: PasswordHasherConfig) -> Result<Self> {
        // Validate Argon2 parameters up front.
        Params::new(
            config.argon2_memory_cost_kib,
            config.argon2_time_cost,
            config.argon2_parallelism,
            None,
        )
        .map_err(|e| AuthNZError::Crypto(format!("Invalid Argon2id parameters: {e}")))?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &PasswordHasherConfig {
        &self.config
    }

    fn argon2_instance(&self) -> Result<Argon2<'static>> {
        let params = Params::new(
            self.config.argon2_memory_cost_kib,
            self.config.argon2_time_cost,
            self.config.argon2_parallelism,
            None,
        )
        .map_err(|e| AuthNZError::Crypto(format!("Invalid Argon2id parameters: {e}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    /// Hash plaintext password with the default or explicitly chosen algorithm.
    pub fn hash(&self, plain_password: &str, algorithm: Option<HashAlgorithm>) -> Result<String> {
        if plain_password.is_empty() {
            return Err(AuthNZError::BadRequest(
                "Password must not be empty.".into(),
            ));
        }
        let algo = algorithm.unwrap_or(self.config.default_algorithm);
        match algo {
            HashAlgorithm::Argon2id => {
                let salt = SaltString::generate(&mut OsRng);
                let argon2 = self.argon2_instance()?;
                let hash = argon2
                    .hash_password(plain_password.as_bytes(), &salt)
                    .map_err(|e| AuthNZError::Crypto(format!("Argon2id hashing failed: {e}")))?;
                Ok(hash.to_string())
            }
            HashAlgorithm::Bcrypt => {
                if plain_password.len() > 72 {
                    return Err(AuthNZError::BadRequest(
                        "Password exceeds the 72-byte maximum length supported by bcrypt. Use argon2id or a shorter password.".into(),
                    ));
                }
                bcrypt::hash(plain_password, self.config.bcrypt_work_factor)
                    .map_err(|e| AuthNZError::Crypto(format!("Bcrypt hashing failed: {e}")))
            }
        }
    }

    /// Verify plaintext password against an Argon2 (`$argon2...`) or Bcrypt (`$2a$`/`$2b$`/`$2y$`) hash.
    pub fn verify(&self, plain_password: &str, hashed_password: &str) -> bool {
        if plain_password.is_empty() || hashed_password.is_empty() {
            return false;
        }
        if hashed_password.starts_with("$argon2") {
            let Ok(parsed) = PasswordHash::new(hashed_password) else {
                return false;
            };
            Argon2::default()
                .verify_password(plain_password.as_bytes(), &parsed)
                .is_ok()
        } else if hashed_password.starts_with("$2a$")
            || hashed_password.starts_with("$2b$")
            || hashed_password.starts_with("$2y$")
        {
            bcrypt::verify(plain_password, hashed_password).unwrap_or(false)
        } else {
            false
        }
    }

    /// Hash an owned plaintext password and immediately zeroize the buffer on drop/exit.
    pub fn hash_owned(
        &self,
        mut plain_password: String,
        algorithm: Option<HashAlgorithm>,
    ) -> Result<String> {
        let res = self.hash(&plain_password, algorithm);
        plain_password.zeroize();
        res
    }

    /// Verify an owned plaintext password and immediately zeroize the buffer on exit.
    pub fn verify_owned(&self, mut plain_password: String, hashed_password: &str) -> bool {
        let ok = self.verify(&plain_password, hashed_password);
        plain_password.zeroize();
        ok
    }

    /// Check whether a stored hash should be upgraded to the target algorithm/cost parameters.
    pub fn needs_rehash(&self, hashed_password: &str, target: Option<HashAlgorithm>) -> bool {
        if hashed_password.is_empty() {
            return true;
        }
        let algo = target.unwrap_or(self.config.default_algorithm);
        match algo {
            HashAlgorithm::Argon2id => {
                if !hashed_password.starts_with("$argon2id$") {
                    return true;
                }
                let Ok(parsed) = PasswordHash::new(hashed_password) else {
                    return true;
                };
                let m = parsed.params.get_decimal("m");
                let t = parsed.params.get_decimal("t");
                let p = parsed.params.get_decimal("p");
                m != Some(self.config.argon2_memory_cost_kib)
                    || t != Some(self.config.argon2_time_cost)
                    || p != Some(self.config.argon2_parallelism)
            }
            HashAlgorithm::Bcrypt => {
                if !(hashed_password.starts_with("$2a$")
                    || hashed_password.starts_with("$2b$")
                    || hashed_password.starts_with("$2y$"))
                {
                    return true;
                }
                let parts: Vec<&str> = hashed_password.split('$').collect();
                if parts.len() < 4 {
                    return true;
                }
                match parts[2].parse::<u32>() {
                    Ok(cost) => cost != self.config.bcrypt_work_factor,
                    Err(_) => true,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave6_argon2id_default_and_bcrypt_72_byte_guard() {
        let cfg = PasswordHasherConfig {
            argon2_memory_cost_kib: 4096,
            argon2_time_cost: 1,
            argon2_parallelism: 1,
            ..PasswordHasherConfig::default()
        };
        assert_eq!(cfg.default_algorithm, HashAlgorithm::Argon2id);

        let hasher = PasswordHasher::new(cfg).unwrap();
        let default_hash = hasher.hash("Wave6Default!2026", None).unwrap();
        assert!(default_hash.starts_with("$argon2id$"));
        assert!(hasher.verify("Wave6Default!2026", &default_hash));

        // Bcrypt MUST reject >72 UTF-8 bytes instead of silently truncating
        let pw_73 = "a".repeat(73);
        let err = hasher
            .hash(&pw_73, Some(HashAlgorithm::Bcrypt))
            .unwrap_err();
        assert!(matches!(err, AuthNZError::BadRequest(_)));

        // Bcrypt accepts exactly 72 bytes, and Argon2id handles >72 bytes cleanly
        let pw_72 = "b".repeat(72);
        let bc_72 = hasher.hash(&pw_72, Some(HashAlgorithm::Bcrypt)).unwrap();
        assert!(hasher.verify(&pw_72, &bc_72));

        let pw_128 = "c".repeat(128);
        let ar_128 = hasher.hash(&pw_128, Some(HashAlgorithm::Argon2id)).unwrap();
        assert!(hasher.verify(&pw_128, &ar_128));
    }
}
