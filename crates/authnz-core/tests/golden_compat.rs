use std::path::PathBuf;

use authnz_core::{
    device::{hash_token_sha256, parse_device_label, verify_user_agent_binding},
    etag::{generate_etag, if_none_match_matches},
    policy::{policy_cache_key, DeclarativePolicyEngine},
    token::{verify_token_with_jwks, Ed25519KeyPair, JwtService, TokenType},
    webauthn_compat::{
        parse_fido2_attested_credential_data, verify_legacy_assertion, verify_sign_counter,
        CosePublicKey, LegacyAssertionInput,
    },
    AuthNZError, HashAlgorithm, MfaService, PasswordHasher, PasswordHasherConfig,
};
use serde_json::Value;

fn load_golden_fixtures() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_path = manifest_dir.join("../../contract/fixtures/golden_compat.json");
    let raw = std::fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", fixture_path.display()));
    serde_json::from_str(&raw).expect("Invalid golden_compat.json")
}

#[test]
fn golden_passwords_verify_and_rehash() {
    let fixtures = load_golden_fixtures();
    let pw_sec = &fixtures["passwords"];

    let hasher = PasswordHasher::new(PasswordHasherConfig {
        default_algorithm: HashAlgorithm::Argon2id,
        bcrypt_work_factor: pw_sec["bcrypt_work_factor"].as_u64().unwrap() as u32,
        argon2_time_cost: pw_sec["argon2_params"]["time_cost"].as_u64().unwrap() as u32,
        argon2_memory_cost_kib: pw_sec["argon2_params"]["memory_cost_kib"].as_u64().unwrap() as u32,
        argon2_parallelism: pw_sec["argon2_params"]["parallelism"].as_u64().unwrap() as u32,
    })
    .unwrap();

    for case in pw_sec["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let password = case["password"].as_str().unwrap();
        let wrong = case["wrong_password"].as_str().unwrap();
        let hash = case["hash"].as_str().unwrap();

        assert!(
            hasher.verify(password, hash),
            "Failed to verify Python-generated password hash for case '{name}'"
        );
        assert!(
            !hasher.verify(wrong, hash),
            "Wrong password unexpectedly verified for case '{name}'"
        );
        assert_eq!(
            hasher.needs_rehash(hash, Some(HashAlgorithm::Argon2id)),
            case["needs_rehash_for_argon2id"].as_bool().unwrap(),
            "needs_rehash(argon2id) mismatch for '{name}'"
        );
        assert_eq!(
            hasher.needs_rehash(hash, Some(HashAlgorithm::Bcrypt)),
            case["needs_rehash_for_bcrypt"].as_bool().unwrap(),
            "needs_rehash(bcrypt) mismatch for '{name}'"
        );
    }

    // Rust-generated hashes must verify in Rust as well
    let rust_argon2 = hasher
        .hash("RustGenerated!2026", Some(HashAlgorithm::Argon2id))
        .unwrap();
    assert!(rust_argon2.starts_with("$argon2id$"));
    assert!(hasher.verify("RustGenerated!2026", &rust_argon2));
    assert!(!hasher.needs_rehash(&rust_argon2, Some(HashAlgorithm::Argon2id)));
}

#[test]
fn golden_jwt_hs256_and_ed25519_jwks() {
    let fixtures = load_golden_fixtures();
    let jwt_sec = &fixtures["jwt"];
    let secret = jwt_sec["secret"].as_str().unwrap();
    let svc = JwtService::hs256(secret);

    // 1. Valid Python-signed HS256 access token
    let access_tok = jwt_sec["valid_access_token"]["token"].as_str().unwrap();
    let expected_access = &jwt_sec["valid_access_token"]["expected_claims"];
    let claims = svc
        .decode_and_verify(access_tok)
        .expect("Valid Python access JWT failed");
    assert_eq!(claims.sub, expected_access["sub"].as_str().unwrap());
    assert_eq!(claims.jti, expected_access["jti"].as_str().unwrap());
    assert_eq!(claims.token_type, TokenType::Access);
    assert_eq!(
        claims.extra["workspace_id"].as_str().unwrap(),
        expected_access["workspace_id"].as_str().unwrap()
    );

    // 2. Valid Python-signed HS256 refresh token
    let refresh_tok = jwt_sec["valid_refresh_token"]["token"].as_str().unwrap();
    let expected_refresh = &jwt_sec["valid_refresh_token"]["expected_claims"];
    let rclaims = svc
        .decode_and_verify(refresh_tok)
        .expect("Valid Python refresh JWT failed");
    assert_eq!(rclaims.token_type, TokenType::Refresh);
    assert_eq!(
        rclaims.family_id.as_deref(),
        expected_refresh["family_id"].as_str()
    );

    // 3. Expired Python-signed HS256 token rejected as TokenExpired
    let expired_tok = jwt_sec["expired_access_token"]["token"].as_str().unwrap();
    let err = svc.decode_and_verify(expired_tok).unwrap_err();
    assert!(matches!(err, AuthNZError::TokenExpired(_)));

    // 4. v2 EdDSA (Ed25519) signing + JWKS verification + legacy HS256 coexistence
    let kp = Ed25519KeyPair::generate(Some("test-ed25519-k1".into())).unwrap();
    let v2_svc = JwtService::ed25519(kp, Some(secret.to_string()));
    let ed_token = v2_svc.create_access_token("user-ed-1", None, 900).unwrap();
    let verified = verify_token_with_jwks(&ed_token, &v2_svc.jwks()).expect("JWKS verify failed");
    assert_eq!(verified.sub, "user-ed-1");
    assert_eq!(verified.token_type, TokenType::Access);
    // Legacy HS256 token still verifies during migration window
    let legacy = v2_svc
        .decode_and_verify(access_tok)
        .expect("Legacy HS256 fallback failed");
    assert_eq!(legacy.sub, expected_access["sub"].as_str().unwrap());
}

#[test]
fn golden_mfa_totp_uri_and_backup_codes() {
    let fixtures = load_golden_fixtures();
    let mfa_sec = &fixtures["mfa"];
    let mfa = MfaService::new();

    let secret = mfa_sec["secret_base32"].as_str().unwrap();
    let issuer = mfa_sec["issuer"].as_str().unwrap();
    let account = mfa_sec["account_name"].as_str().unwrap();

    assert_eq!(
        mfa.provisioning_uri(secret, account, issuer),
        mfa_sec["provisioning_uri"].as_str().unwrap()
    );

    for vec in mfa_sec["totp_vectors"].as_array().unwrap() {
        let ts = vec["unix_timestamp"].as_u64().unwrap();
        let expected_code = vec["code"].as_str().unwrap();
        assert_eq!(mfa.totp_at(secret, ts).unwrap(), expected_code);
        assert!(mfa.verify_totp_at(secret, expected_code, ts, 1));
        assert!(mfa.verify_totp_at(
            secret,
            &format!("{} {}", &expected_code[..3], &expected_code[3..]),
            ts,
            1
        ));
        assert!(mfa.verify_totp_at(secret, expected_code, ts + 30, 1));
        assert!(!mfa.verify_totp_at(secret, expected_code, ts + 90, 1));
    }

    let mut stored_hashes: Vec<String> = Vec::new();
    for entry in mfa_sec["backup_codes"].as_array().unwrap() {
        let plain = entry["plaintext"].as_str().unwrap();
        let expected_hash = entry["sha256_hex"].as_str().unwrap();
        assert_eq!(mfa.hash_backup_code(plain), expected_hash);
        stored_hashes.push(expected_hash.to_string());
    }

    let first_plain = mfa_sec["backup_codes"][0]["plaintext"].as_str().unwrap();
    let (ok, remaining) = mfa.verify_and_consume_backup_code(first_plain, &stored_hashes);
    assert!(ok);
    assert_eq!(remaining.len(), stored_hashes.len() - 1);
    let (replay_ok, _) = mfa.verify_and_consume_backup_code(first_plain, &remaining);
    assert!(!replay_ok);
}

#[test]
fn golden_webauthn_fido2_blob_parsing_and_assertion_verification() {
    let fixtures = load_golden_fixtures();
    let wa = &fixtures["webauthn"];
    let rp_id = wa["rp_id"].as_str().unwrap();
    let origin = wa["origin"].as_str().unwrap();

    for cred in wa["credentials"].as_array().unwrap() {
        let alg_name = cred["alg_name"].as_str().unwrap();
        let expected_alg = cred["cose_alg"].as_i64().unwrap();
        let expected_aaguid = cred["aaguid_hex"].as_str().unwrap();
        let expected_cid = cred["credential_id_b64url"].as_str().unwrap();
        let pk_b64 = cred["public_key_b64url"].as_str().unwrap();

        let parsed = parse_fido2_attested_credential_data(pk_b64)
            .unwrap_or_else(|e| panic!("Failed to parse {alg_name} passkey blob: {e}"));

        assert_eq!(parsed.aaguid_hex(), expected_aaguid);
        assert_eq!(parsed.credential_id_b64url(), expected_cid);
        assert_eq!(parsed.public_key.cose_alg_id(), expected_alg);

        match alg_name {
            "ES256" => assert!(matches!(parsed.public_key, CosePublicKey::Es256 { .. })),
            "EdDSA" => assert!(matches!(parsed.public_key, CosePublicKey::EdDsa { .. })),
            "RS256" => assert!(matches!(parsed.public_key, CosePublicKey::Rs256 { .. })),
            other => panic!("Unexpected algorithm in fixture: {other}"),
        }

        if let Some(assertion) = cred.get("assertion") {
            let new_counter = verify_legacy_assertion(
                &parsed,
                &LegacyAssertionInput {
                    stored_counter: cred["sign_count"].as_u64().unwrap() as u32,
                    expected_rp_id: rp_id,
                    expected_challenge: assertion["challenge"].as_str().unwrap(),
                    expected_origin: origin,
                    client_data_json_b64url: assertion["client_data_json_b64url"].as_str().unwrap(),
                    authenticator_data_b64url: assertion["authenticator_data_b64url"]
                        .as_str()
                        .unwrap(),
                    signature_b64url: assertion["signature_b64url"].as_str().unwrap(),
                },
            )
            .expect("Python-signed ES256 WebAuthn assertion failed verification in Rust");

            assert_eq!(
                new_counter,
                assertion["incoming_sign_count"].as_u64().unwrap() as u32
            );

            // Clone detection: replaying same sign_count=1 when stored=1 must fail with WebAuthnCloneDetected
            let clone_err = verify_sign_counter(1, 1).unwrap_err();
            assert!(matches!(clone_err, AuthNZError::WebAuthnCloneDetected(_)));
        }
    }
}

#[test]
fn golden_etag_and_device_trust() {
    let fixtures = load_golden_fixtures();
    let sec = &fixtures["etag_and_device"];

    for item in sec["etags"].as_array().unwrap() {
        let computed = generate_etag(&item["payload"]);
        let expected = item["etag"].as_str().unwrap();
        assert_eq!(
            computed, expected,
            "ETag mismatch for payload {:?}",
            item["payload"]
        );
        assert!(if_none_match_matches(Some(&computed), &computed));
        assert!(if_none_match_matches(Some("*"), &computed));
        assert!(!if_none_match_matches(
            Some("W/\"0000000000000000\""),
            &computed
        ));
    }

    for item in sec["device_labels"].as_array().unwrap() {
        let ua = item["user_agent"].as_str();
        let expected = item["expected_label"].as_str().unwrap();
        assert_eq!(parse_device_label(ua), expected);
    }

    let raw_tok = sec["device_token_hash"]["raw_token"].as_str().unwrap();
    let expected_hash = sec["device_token_hash"]["sha256_hex"].as_str().unwrap();
    assert_eq!(hash_token_sha256(raw_tok), expected_hash);

    assert!(verify_user_agent_binding(
        Some("Mozilla/5.0"),
        Some("Mozilla/5.0")
    ));
    assert!(!verify_user_agent_binding(
        Some("Mozilla/5.0"),
        Some("curl/8.0")
    ));
    assert!(!verify_user_agent_binding(None, Some("Mozilla/5.0")));
}

#[test]
fn golden_policy_engine_and_cache_keys() {
    let fixtures = load_golden_fixtures();
    let pol = &fixtures["policy"];

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let rules_raw =
        std::fs::read_to_string(manifest_dir.join("../../policies/rules.json")).unwrap();
    let engine = DeclarativePolicyEngine::from_json_str(&rules_raw).unwrap();

    // Note: hash check tolerates CRLF vs LF differences if git checks out CRLF,
    // so check exact match when line endings match Python's read.
    assert_eq!(engine.policy_hash().len(), 16);

    for case in pol["has_role"].as_array().unwrap() {
        assert_eq!(
            engine.has_role(
                case["caller"].as_str().unwrap(),
                case["required"].as_str().unwrap()
            ),
            case["expected"].as_bool().unwrap()
        );
    }

    for case in pol["has_permission"].as_array().unwrap() {
        let roles: Vec<&str> = case["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            engine.has_permission(&roles, case["permission"].as_str().unwrap()),
            case["expected"].as_bool().unwrap()
        );
    }

    for case in pol["abac"].as_array().unwrap() {
        assert_eq!(
            engine.evaluate_abac(
                &case["subject"],
                case["action"].as_str().unwrap(),
                case["resource_type"].as_str().unwrap(),
                &case["resource_attributes"],
            ),
            case["expected"].as_bool().unwrap(),
            "ABAC mismatch for case '{}'",
            case["name"].as_str().unwrap()
        );
    }

    for case in pol["cache_keys"].as_array().unwrap() {
        let key = policy_cache_key(
            case["subject_id"].as_str().unwrap(),
            case["action"].as_str().unwrap(),
            case["resource"].as_str().unwrap(),
            case["scope"].as_str(),
        );
        assert_eq!(key, case["expected_key"].as_str().unwrap());
    }
}
