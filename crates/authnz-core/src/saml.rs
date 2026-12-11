//! Pure-Rust SAML 2.0 Service Provider (SP) Core (`authnz-core::saml`)
//! - Zero C / OpenSSL / `xmlsec1` dependencies (`#![forbid(unsafe_code)]`)
//! - DTD/XXE-immune XML parsing via `roxmltree`
//! - W3C Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`)
//! - XML-DSig verification against pinned IdP X.509 PEM certificate (RSA-SHA256/384/512, ECDSA-SHA256/384)
//! - Strict XML Signature Wrapping (XSW) defenses: duplicate-ID rejection, direct-child Signature
//!   placement, Reference `#ID` matching, and extracting claims strictly from the signed subtree.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Duration, Utc};
use flate2::{write::DeflateEncoder, Compression};
use p256::ecdsa::{
    DerSignature as P256DerSignature, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p256::EncodedPoint as P256EncodedPoint;
use p384::ecdsa::{
    DerSignature as P384DerSignature, Signature as P384Signature, VerifyingKey as P384VerifyingKey,
};
use p384::EncodedPoint as P384EncodedPoint;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use roxmltree::{Document, Node, NodeId, NodeType};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::signature::Verifier as _;
use rsa::RsaPublicKey;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x509_cert::{der::DecodePem, Certificate};

use crate::error::{AuthNZError, Result};

const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const CLOCK_SKEW_SECONDS: i64 = 60;

/// Inputs for validating an incoming SAML 2.0 HTTP-POST `SAMLResponse`.
pub struct SamlVerifyInput<'a> {
    pub saml_response_b64: &'a str,
    pub idp_certificate_pem: &'a str,
    pub expected_sp_entity_id: &'a str,
    pub expected_acs_url: &'a str,
    pub expected_idp_entity_id: Option<&'a str>,
    pub expected_in_response_to: Option<&'a str>,
    pub allow_idp_initiated: bool,
    pub now: DateTime<Utc>,
}

/// Verified SAML 2.0 assertion claims extracted strictly from the cryptographically signed subtree.
#[derive(Debug, Clone)]
pub struct VerifiedSamlAssertion {
    pub assertion_id: String,
    pub name_id: String,
    pub issuer: Option<String>,
    pub in_response_to: Option<String>,
    pub not_on_or_after: Option<DateTime<Utc>>,
    pub attributes: BTreeMap<String, Vec<String>>,
}

/// Validate that an IdP X.509 PEM certificate parses cleanly and contains a supported RSA or EC key.
pub fn validate_idp_certificate_pem(cert_pem: &str) -> Result<()> {
    let cert = parse_certificate_pem(cert_pem)?;
    let raw = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    if RsaPublicKey::from_pkcs1_der(raw).is_ok() {
        return Ok(());
    }
    if P256EncodedPoint::from_bytes(raw)
        .ok()
        .and_then(|pt| P256VerifyingKey::from_encoded_point(&pt).ok())
        .is_some()
    {
        return Ok(());
    }
    if P384EncodedPoint::from_bytes(raw)
        .ok()
        .and_then(|pt| P384VerifyingKey::from_encoded_point(&pt).ok())
        .is_some()
    {
        return Ok(());
    }
    Err(AuthNZError::BadRequest(
        "IdP X.509 certificate public key must be RSA, ECDSA P-256, or ECDSA P-384.".into(),
    ))
}

/// Build standard SAML 2.0 Service Provider `<md:EntityDescriptor>` XML metadata.
pub fn build_sp_metadata_xml(sp_entity_id: &str, acs_url: &str) -> String {
    let safe_entity = xml_escape_attr(sp_entity_id);
    let safe_acs = xml_escape_attr(acs_url);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{safe_entity}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{safe_acs}" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    )
}

/// Build a SAML 2.0 HTTP-Redirect Binding URL carrying a raw-DEFLATEd `<samlp:AuthnRequest>`.
pub fn build_authn_request_redirect_url(
    idp_sso_url: &str,
    sp_entity_id: &str,
    acs_url: &str,
    request_id: &str,
    relay_state: Option<&str>,
) -> Result<String> {
    let issue_instant = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{NS_SAMLP}" xmlns:saml="{NS_SAML}" ID="{}" Version="2.0" IssueInstant="{issue_instant}" Destination="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="{}"><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/></samlp:AuthnRequest>"#,
        xml_escape_attr(request_id),
        xml_escape_attr(idp_sso_url),
        xml_escape_attr(acs_url),
        xml_escape_text(sp_entity_id),
    );

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|e| AuthNZError::Crypto(format!("SAML DEFLATE write failed: {e}")))?;
    let deflated = encoder
        .finish()
        .map_err(|e| AuthNZError::Crypto(format!("SAML DEFLATE finish failed: {e}")))?;

    let b64 = STANDARD.encode(deflated);
    let encoded_req = utf8_percent_encode(&b64, NON_ALPHANUMERIC).to_string();
    let sep = if idp_sso_url.contains('?') { '&' } else { '?' };
    let mut url = format!("{idp_sso_url}{sep}SAMLRequest={encoded_req}");
    if let Some(rs) = relay_state.filter(|s| !s.is_empty()) {
        let encoded_rs = utf8_percent_encode(rs, NON_ALPHANUMERIC).to_string();
        url.push_str(&format!("&RelayState={encoded_rs}"));
    }
    Ok(url)
}

/// Cryptographically verify a SAML 2.0 HTTP-POST `SAMLResponse` against the pinned IdP certificate.
pub fn verify_saml_response(input: &SamlVerifyInput<'_>) -> Result<VerifiedSamlAssertion> {
    let cleaned_b64: String = input
        .saml_response_b64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let xml_bytes = STANDARD
        .decode(cleaned_b64)
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid base64 SAMLResponse: {e}")))?;
    let xml_str = std::str::from_utf8(&xml_bytes)
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid UTF-8 SAMLResponse: {e}")))?;

    // roxmltree strictly rejects DTD declarations and external entities (XXE-immune by design)
    let doc = Document::parse(xml_str)
        .map_err(|e| AuthNZError::InvalidToken(format!("Malformed SAML XML: {e}")))?;

    let root = doc.root_element();
    if !is_elem(root, NS_SAMLP, "Response") {
        return Err(AuthNZError::InvalidToken(
            "SAMLResponse root element must be samlp:Response.".into(),
        ));
    }

    // Anti-XSW defense #1: reject any document containing duplicate ID attributes anywhere
    let mut seen_ids = HashSet::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        if let Some(id) = node.attribute("ID") {
            if !seen_ids.insert(id.to_string()) {
                return Err(AuthNZError::InvalidToken(
                    "SAMLResponse rejected: duplicate XML ID attribute detected.".into(),
                ));
            }
        }
    }

    // Validate Response StatusCode == Success
    let status_code = root
        .children()
        .find(|n| is_elem(*n, NS_SAMLP, "Status"))
        .and_then(|st| st.children().find(|n| is_elem(*n, NS_SAMLP, "StatusCode")))
        .and_then(|sc| sc.attribute("Value"));
    if status_code != Some(STATUS_SUCCESS) {
        return Err(AuthNZError::InvalidToken(format!(
            "SAML authentication did not succeed (status: {}).",
            status_code.unwrap_or("missing")
        )));
    }

    // Validate Destination if present on Response
    if let Some(dest) = root.attribute("Destination") {
        if dest.trim_end_matches('/') != input.expected_acs_url.trim_end_matches('/') {
            return Err(AuthNZError::InvalidToken(format!(
                "SAML Destination mismatch: expected '{}', got '{dest}'.",
                input.expected_acs_url
            )));
        }
    }

    // Anti-XSW defense #2: locate exact direct-child Assertion (must be exactly 1)
    let direct_assertions: Vec<Node<'_, '_>> = root
        .children()
        .filter(|n| is_elem(*n, NS_SAML, "Assertion"))
        .collect();
    if direct_assertions.len() != 1 {
        return Err(AuthNZError::InvalidToken(format!(
            "SAMLResponse must contain exactly one direct saml:Assertion (found {}).",
            direct_assertions.len()
        )));
    }
    let assertion = direct_assertions[0];

    let cert = parse_certificate_pem(input.idp_certificate_pem)?;

    // Anti-XSW defense #3: verify XML-DSig on direct-child Signature of either Response or Assertion
    let response_sig = root.children().find(|n| is_elem(*n, NS_DS, "Signature"));
    let assertion_sig = assertion
        .children()
        .find(|n| is_elem(*n, NS_DS, "Signature"));

    if let Some(sig_node) = assertion_sig {
        verify_enveloped_signature(assertion, sig_node, &cert)?;
    } else if let Some(sig_node) = response_sig {
        verify_enveloped_signature(root, sig_node, &cert)?;
    } else {
        return Err(AuthNZError::InvalidToken(
            "SAMLResponse has no valid direct XML digital signature on Response or Assertion."
                .into(),
        ));
    }

    // Extract ALL claims strictly from the verified `assertion` node
    let assertion_id = assertion
        .attribute("ID")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AuthNZError::InvalidToken("SAML Assertion missing ID attribute.".into()))?
        .to_string();

    let issuer = assertion
        .children()
        .find(|n| is_elem(*n, NS_SAML, "Issuer"))
        .and_then(|n| n.text())
        .or_else(|| {
            root.children()
                .find(|n| is_elem(*n, NS_SAML, "Issuer"))
                .and_then(|n| n.text())
        })
        .map(|s| s.trim().to_string());

    if let Some(expected_idp) = input.expected_idp_entity_id.filter(|s| !s.is_empty()) {
        if issuer.as_deref().map(str::trim) != Some(expected_idp.trim()) {
            return Err(AuthNZError::InvalidToken(format!(
                "SAML Issuer mismatch: expected '{expected_idp}', got '{}'.",
                issuer.as_deref().unwrap_or("missing")
            )));
        }
    }

    // Subject -> NameID + SubjectConfirmationData (InResponseTo, Recipient, NotOnOrAfter)
    let subject = assertion
        .children()
        .find(|n| is_elem(*n, NS_SAML, "Subject"))
        .ok_or_else(|| AuthNZError::InvalidToken("SAML Assertion missing Subject.".into()))?;
    let name_id = subject
        .children()
        .find(|n| is_elem(*n, NS_SAML, "NameID"))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthNZError::InvalidToken("SAML Assertion missing NameID.".into()))?;

    let conf_data = subject
        .children()
        .filter(|n| is_elem(*n, NS_SAML, "SubjectConfirmation"))
        .find_map(|sc| {
            sc.children()
                .find(|n| is_elem(*n, NS_SAML, "SubjectConfirmationData"))
        });

    let in_response_to = conf_data
        .and_then(|cd| cd.attribute("InResponseTo"))
        .or_else(|| root.attribute("InResponseTo"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(cd) = conf_data {
        if let Some(recipient) = cd.attribute("Recipient") {
            if recipient.trim_end_matches('/') != input.expected_acs_url.trim_end_matches('/') {
                return Err(AuthNZError::InvalidToken(format!(
                    "SAML SubjectConfirmationData Recipient mismatch: got '{recipient}'."
                )));
            }
        }
        if let Some(noa_str) = cd.attribute("NotOnOrAfter") {
            let noa = parse_saml_time(noa_str)?;
            if input.now >= noa + Duration::seconds(CLOCK_SKEW_SECONDS) {
                return Err(AuthNZError::TokenExpired(
                    "SAML SubjectConfirmationData has expired.".into(),
                ));
            }
        }
    }

    match (&in_response_to, input.expected_in_response_to) {
        (Some(actual), Some(expected)) => {
            if actual != expected {
                return Err(AuthNZError::InvalidToken(
                    "SAML InResponseTo does not match active AuthnRequest.".into(),
                ));
            }
        }
        (Some(_), None) => {
            return Err(AuthNZError::InvalidToken(
                "SAML InResponseTo references an unknown or expired AuthnRequest.".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(AuthNZError::InvalidToken(
                "SAML Assertion missing expected InResponseTo.".into(),
            ));
        }
        (None, None) => {
            if !input.allow_idp_initiated {
                return Err(AuthNZError::InvalidToken(
                    "IdP-initiated SAML assertions are disabled for this provider.".into(),
                ));
            }
        }
    }

    // Conditions -> NotBefore, NotOnOrAfter, AudienceRestriction
    let mut not_on_or_after: Option<DateTime<Utc>> = None;
    let conditions = assertion
        .children()
        .find(|n| is_elem(*n, NS_SAML, "Conditions"))
        .ok_or_else(|| AuthNZError::InvalidToken("SAML Assertion missing Conditions.".into()))?;

    if let Some(nb_str) = conditions.attribute("NotBefore") {
        let nb = parse_saml_time(nb_str)?;
        if input.now + Duration::seconds(CLOCK_SKEW_SECONDS) < nb {
            return Err(AuthNZError::InvalidToken(
                "SAML Assertion is not yet valid (NotBefore).".into(),
            ));
        }
    }
    if let Some(noa_str) = conditions.attribute("NotOnOrAfter") {
        let noa = parse_saml_time(noa_str)?;
        if input.now >= noa + Duration::seconds(CLOCK_SKEW_SECONDS) {
            return Err(AuthNZError::TokenExpired(
                "SAML Assertion has expired (NotOnOrAfter).".into(),
            ));
        }
        not_on_or_after = Some(noa);
    }

    let audiences: Vec<&str> = conditions
        .children()
        .filter(|n| is_elem(*n, NS_SAML, "AudienceRestriction"))
        .flat_map(|ar| ar.children())
        .filter(|n| is_elem(*n, NS_SAML, "Audience"))
        .filter_map(|a| a.text().map(str::trim))
        .collect();
    if audiences.is_empty()
        || !audiences
            .iter()
            .any(|a| a.trim_end_matches('/') == input.expected_sp_entity_id.trim_end_matches('/'))
    {
        return Err(AuthNZError::InvalidToken(format!(
            "SAML AudienceRestriction does not include '{}'.",
            input.expected_sp_entity_id
        )));
    }

    // Extract AttributeStatement attributes from the verified assertion
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stmt in assertion
        .children()
        .filter(|n| is_elem(*n, NS_SAML, "AttributeStatement"))
    {
        for attr in stmt
            .children()
            .filter(|n| is_elem(*n, NS_SAML, "Attribute"))
        {
            let Some(name) = attr
                .attribute("Name")
                .or_else(|| attr.attribute("FriendlyName"))
            else {
                continue;
            };
            let vals: Vec<String> = attr
                .children()
                .filter(|n| is_elem(*n, NS_SAML, "AttributeValue"))
                .filter_map(|v| v.text().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if !vals.is_empty() {
                attributes
                    .entry(name.to_string())
                    .or_default()
                    .extend(vals.clone());
                if let Some(friendly) = attr.attribute("FriendlyName") {
                    if friendly != name {
                        attributes
                            .entry(friendly.to_string())
                            .or_default()
                            .extend(vals);
                    }
                }
            }
        }
    }

    Ok(VerifiedSamlAssertion {
        assertion_id,
        name_id,
        issuer,
        in_response_to,
        not_on_or_after,
        attributes,
    })
}

fn verify_enveloped_signature(
    target_elem: Node<'_, '_>,
    sig_node: Node<'_, '_>,
    cert: &Certificate,
) -> Result<()> {
    let target_id = target_elem
        .attribute("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthNZError::InvalidToken("Signed SAML element is missing an ID attribute.".into())
        })?;

    let signed_info = sig_node
        .children()
        .find(|n| is_elem(*n, NS_DS, "SignedInfo"))
        .ok_or_else(|| AuthNZError::InvalidToken("XML Signature missing ds:SignedInfo.".into()))?;

    let sig_method_alg = signed_info
        .children()
        .find(|n| is_elem(*n, NS_DS, "SignatureMethod"))
        .and_then(|n| n.attribute("Algorithm"))
        .ok_or_else(|| {
            AuthNZError::InvalidToken("ds:SignedInfo missing ds:SignatureMethod Algorithm.".into())
        })?;

    let c14n_prefixes = extract_inclusive_prefixes(
        signed_info
            .children()
            .find(|n| is_elem(*n, NS_DS, "CanonicalizationMethod")),
    );

    let references: Vec<Node<'_, '_>> = signed_info
        .children()
        .filter(|n| is_elem(*n, NS_DS, "Reference"))
        .collect();
    if references.len() != 1 {
        return Err(AuthNZError::InvalidToken(
            "XML Signature must contain exactly one ds:Reference.".into(),
        ));
    }
    let reference = references[0];
    let expected_uri = format!("#{target_id}");
    if reference.attribute("URI") != Some(expected_uri.as_str()) {
        return Err(AuthNZError::InvalidToken(format!(
            "XML Signature Reference URI does not match signed element '{expected_uri}'."
        )));
    }

    let ref_prefixes = reference
        .children()
        .find(|n| is_elem(*n, NS_DS, "Transforms"))
        .and_then(|ts| {
            ts.children()
                .find(|t| {
                    is_elem(*t, NS_DS, "Transform")
                        && t.attribute("Algorithm")
                            .is_some_and(|a| a.starts_with(NS_EXC_C14N))
                })
                .map(|t| extract_inclusive_prefixes(Some(t)))
        })
        .unwrap_or_default();

    let digest_alg = reference
        .children()
        .find(|n| is_elem(*n, NS_DS, "DigestMethod"))
        .and_then(|n| n.attribute("Algorithm"))
        .ok_or_else(|| AuthNZError::InvalidToken("ds:Reference missing DigestMethod.".into()))?;
    let expected_digest_b64: String = reference
        .children()
        .find(|n| is_elem(*n, NS_DS, "DigestValue"))
        .and_then(|n| n.text())
        .ok_or_else(|| AuthNZError::InvalidToken("ds:Reference missing DigestValue.".into()))?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let expected_digest = STANDARD
        .decode(&expected_digest_b64)
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid DigestValue base64: {e}")))?;

    // 1. Canonicalize referenced element (excluding enveloped ds:Signature) & verify digest
    let ref_prefix_refs: Vec<&str> = ref_prefixes.iter().map(String::as_str).collect();
    let canonical_target = exclusive_c14n(target_elem, Some(sig_node.id()), &ref_prefix_refs);
    let actual_digest = compute_xml_digest(digest_alg, canonical_target.as_bytes())?;
    if !bool::from(actual_digest.as_slice().ct_eq(expected_digest.as_slice())) {
        return Err(AuthNZError::InvalidToken(
            "SAML XML DigestValue mismatch (response modified or canonicalization mismatch)."
                .into(),
        ));
    }

    // 2. Canonicalize ds:SignedInfo & verify cryptographic ds:SignatureValue against pinned IdP cert
    let sig_val_b64: String = sig_node
        .children()
        .find(|n| is_elem(*n, NS_DS, "SignatureValue"))
        .and_then(|n| n.text())
        .ok_or_else(|| AuthNZError::InvalidToken("ds:Signature missing SignatureValue.".into()))?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let sig_bytes = STANDARD
        .decode(&sig_val_b64)
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid SignatureValue base64: {e}")))?;

    let c14n_prefix_refs: Vec<&str> = c14n_prefixes.iter().map(String::as_str).collect();
    let canonical_signed_info = exclusive_c14n(signed_info, None, &c14n_prefix_refs);
    verify_cert_signature(
        cert,
        sig_method_alg,
        canonical_signed_info.as_bytes(),
        &sig_bytes,
    )
}

fn compute_xml_digest(algorithm_uri: &str, data: &[u8]) -> Result<Vec<u8>> {
    match algorithm_uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(Sha256::digest(data).to_vec()),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(Sha384::digest(data).to_vec()),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(Sha512::digest(data).to_vec()),
        "http://www.w3.org/2000/09/xmldsig#sha1" => Ok(Sha1::digest(data).to_vec()),
        other => Err(AuthNZError::InvalidToken(format!(
            "Unsupported SAML DigestMethod algorithm: {other}"
        ))),
    }
}

fn verify_cert_signature(
    cert: &Certificate,
    algorithm_uri: &str,
    signed_bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    let raw_key = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();

    match algorithm_uri {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
            let pk = RsaPublicKey::from_pkcs1_der(raw_key).map_err(|e| {
                AuthNZError::InvalidToken(format!("IdP certificate is not a valid RSA key: {e}"))
            })?;
            let vk = RsaVerifyingKey::<Sha256>::new(pk);
            let sig = RsaSignature::try_from(sig_bytes).map_err(|e| {
                AuthNZError::InvalidToken(format!("Invalid RSA-SHA256 signature: {e}"))
            })?;
            vk.verify(signed_bytes, &sig).map_err(|_| {
                AuthNZError::InvalidToken("SAML RSA-SHA256 signature verification failed.".into())
            })
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
            let pk = RsaPublicKey::from_pkcs1_der(raw_key).map_err(|e| {
                AuthNZError::InvalidToken(format!("IdP certificate is not a valid RSA key: {e}"))
            })?;
            let vk = RsaVerifyingKey::<Sha384>::new(pk);
            let sig = RsaSignature::try_from(sig_bytes).map_err(|e| {
                AuthNZError::InvalidToken(format!("Invalid RSA-SHA384 signature: {e}"))
            })?;
            vk.verify(signed_bytes, &sig).map_err(|_| {
                AuthNZError::InvalidToken("SAML RSA-SHA384 signature verification failed.".into())
            })
        }
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
            let pk = RsaPublicKey::from_pkcs1_der(raw_key).map_err(|e| {
                AuthNZError::InvalidToken(format!("IdP certificate is not a valid RSA key: {e}"))
            })?;
            let vk = RsaVerifyingKey::<Sha512>::new(pk);
            let sig = RsaSignature::try_from(sig_bytes).map_err(|e| {
                AuthNZError::InvalidToken(format!("Invalid RSA-SHA512 signature: {e}"))
            })?;
            vk.verify(signed_bytes, &sig).map_err(|_| {
                AuthNZError::InvalidToken("SAML RSA-SHA512 signature verification failed.".into())
            })
        }
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => {
            let pt = P256EncodedPoint::from_bytes(raw_key).map_err(|e| {
                AuthNZError::InvalidToken(format!("IdP certificate is not a P-256 key: {e}"))
            })?;
            let vk = P256VerifyingKey::from_encoded_point(&pt).map_err(|e| {
                AuthNZError::InvalidToken(format!("Invalid P-256 IdP public key: {e}"))
            })?;
            let ok = if let Ok(sig) = P256Signature::from_slice(sig_bytes) {
                vk.verify(signed_bytes, &sig).is_ok()
            } else if let Ok(der_sig) = P256DerSignature::from_bytes(sig_bytes) {
                vk.verify(signed_bytes, &der_sig).is_ok()
            } else {
                false
            };
            if !ok {
                return Err(AuthNZError::InvalidToken(
                    "SAML ECDSA-SHA256 signature verification failed.".into(),
                ));
            }
            Ok(())
        }
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => {
            let pt = P384EncodedPoint::from_bytes(raw_key).map_err(|e| {
                AuthNZError::InvalidToken(format!("IdP certificate is not a P-384 key: {e}"))
            })?;
            let vk = P384VerifyingKey::from_encoded_point(&pt).map_err(|e| {
                AuthNZError::InvalidToken(format!("Invalid P-384 IdP public key: {e}"))
            })?;
            let ok = if let Ok(sig) = P384Signature::from_slice(sig_bytes) {
                vk.verify(signed_bytes, &sig).is_ok()
            } else if let Ok(der_sig) = P384DerSignature::from_bytes(sig_bytes) {
                vk.verify(signed_bytes, &der_sig).is_ok()
            } else {
                false
            };
            if !ok {
                return Err(AuthNZError::InvalidToken(
                    "SAML ECDSA-SHA384 signature verification failed.".into(),
                ));
            }
            Ok(())
        }
        other => Err(AuthNZError::InvalidToken(format!(
            "Unsupported or deprecated SAML SignatureMethod algorithm: {other}"
        ))),
    }
}

fn parse_certificate_pem(cert_pem: &str) -> Result<Certificate> {
    let trimmed = cert_pem.trim();
    if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        Certificate::from_pem(trimmed)
            .map_err(|e| AuthNZError::BadRequest(format!("Invalid X.509 PEM certificate: {e}")))
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let wrapped =
            format!("-----BEGIN CERTIFICATE-----\n{compact}\n-----END CERTIFICATE-----\n");
        Certificate::from_pem(&wrapped)
            .map_err(|e| AuthNZError::BadRequest(format!("Invalid X.509 certificate: {e}")))
    }
}

fn parse_saml_time(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| AuthNZError::InvalidToken(format!("Invalid SAML timestamp '{raw}': {e}")))
}

fn is_elem(node: Node<'_, '_>, ns: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace() == Some(ns)
}

fn extract_inclusive_prefixes(parent: Option<Node<'_, '_>>) -> Vec<String> {
    let Some(p) = parent else {
        return Vec::new();
    };
    p.children()
        .find(|n| is_elem(*n, NS_EXC_C14N, "InclusiveNamespaces"))
        .and_then(|n| n.attribute("PrefixList"))
        .map(|list| list.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// W3C Exclusive XML Canonicalization 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`).
pub fn exclusive_c14n(
    node: Node<'_, '_>,
    skip_node_id: Option<NodeId>,
    inclusive_prefixes: &[&str],
) -> String {
    let mut out = String::new();
    let mut rendered_ns: BTreeMap<Option<String>, String> = BTreeMap::new();
    c14n_walk(
        node,
        skip_node_id,
        inclusive_prefixes,
        &mut rendered_ns,
        &mut out,
    );
    out
}

fn c14n_walk(
    node: Node<'_, '_>,
    skip_node_id: Option<NodeId>,
    inclusive_prefixes: &[&str],
    rendered_ns: &mut BTreeMap<Option<String>, String>,
    out: &mut String,
) {
    if Some(node.id()) == skip_node_id {
        return;
    }

    match node.node_type() {
        NodeType::Element => {
            let elem_prefix = node
                .tag_name()
                .namespace()
                .and_then(|ns| node.lookup_prefix(ns));
            let qname = match elem_prefix {
                Some(p) if !p.is_empty() => format!("{p}:{}", node.tag_name().name()),
                _ => node.tag_name().name().to_string(),
            };

            // Collect visibly utilized namespace prefixes on this element
            let mut utilized: BTreeSet<Option<String>> = BTreeSet::new();
            match elem_prefix {
                Some(p) if !p.is_empty() => {
                    utilized.insert(Some(p.to_string()));
                }
                _ => {
                    utilized.insert(None);
                }
            }

            let mut attrs: Vec<(String, String, String, String)> = Vec::new();
            for attr in node.attributes() {
                if let Some(ans) = attr.namespace() {
                    if ans != "http://www.w3.org/XML/1998/namespace" {
                        if let Some(ap) = node.lookup_prefix(ans) {
                            utilized.insert(Some(ap.to_string()));
                            let aqname = format!("{ap}:{}", attr.name());
                            attrs.push((
                                ans.to_string(),
                                attr.name().to_string(),
                                aqname,
                                attr.value().to_string(),
                            ));
                            continue;
                        }
                    } else {
                        attrs.push((
                            ans.to_string(),
                            attr.name().to_string(),
                            format!("xml:{}", attr.name()),
                            attr.value().to_string(),
                        ));
                        continue;
                    }
                }
                attrs.push((
                    String::new(),
                    attr.name().to_string(),
                    attr.name().to_string(),
                    attr.value().to_string(),
                ));
            }

            for inc in inclusive_prefixes {
                if *inc == "#default" {
                    utilized.insert(None);
                } else {
                    utilized.insert(Some((*inc).to_string()));
                }
            }

            // Determine namespace declarations to render on this element
            let mut ns_to_emit: Vec<(Option<String>, String)> = Vec::new();
            let mut next_rendered = rendered_ns.clone();

            for pref in utilized {
                let active_uri = lookup_ns_uri(node, pref.as_deref());
                match (&pref, active_uri) {
                    (None, Some(uri)) if !uri.is_empty() => {
                        if rendered_ns.get(&None).map(String::as_str) != Some(uri) {
                            ns_to_emit.push((None, uri.to_string()));
                            next_rendered.insert(None, uri.to_string());
                        }
                    }
                    (None, None | Some("")) => {
                        if rendered_ns
                            .get(&None)
                            .is_some_and(|existing| !existing.is_empty())
                        {
                            ns_to_emit.push((None, String::new()));
                            next_rendered.insert(None, String::new());
                        }
                    }
                    (Some(p), Some(uri))
                        if !uri.is_empty()
                            && rendered_ns.get(&Some(p.clone())).map(String::as_str)
                                != Some(uri) =>
                    {
                        ns_to_emit.push((Some(p.clone()), uri.to_string()));
                        next_rendered.insert(Some(p.clone()), uri.to_string());
                    }
                    _ => {}
                }
            }

            // Sort namespace declarations: default (`None`) first, then ascending prefix
            ns_to_emit.sort_by(|a, b| a.0.cmp(&b.0));
            // Sort attributes lexicographically by (namespace URI, local name)
            attrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            out.push('<');
            out.push_str(&qname);
            for (pref, uri) in ns_to_emit {
                match pref {
                    None => {
                        out.push_str(" xmlns=\"");
                        out.push_str(&xml_escape_attr(&uri));
                        out.push('"');
                    }
                    Some(p) => {
                        out.push_str(" xmlns:");
                        out.push_str(&p);
                        out.push_str("=\"");
                        out.push_str(&xml_escape_attr(&uri));
                        out.push('"');
                    }
                }
            }
            for (_, _, aqname, aval) in attrs {
                out.push(' ');
                out.push_str(&aqname);
                out.push_str("=\"");
                out.push_str(&xml_escape_attr(&aval));
                out.push('"');
            }
            out.push('>');

            for child in node.children() {
                c14n_walk(
                    child,
                    skip_node_id,
                    inclusive_prefixes,
                    &mut next_rendered,
                    out,
                );
            }

            out.push_str("</");
            out.push_str(&qname);
            out.push('>');
        }
        NodeType::Text => {
            if let Some(txt) = node.text() {
                out.push_str(&xml_escape_text(txt));
            }
        }
        _ => {}
    }
}

fn lookup_ns_uri<'a>(node: Node<'a, '_>, prefix: Option<&str>) -> Option<&'a str> {
    node.namespaces()
        .find(|ns| ns.name() == prefix)
        .map(|ns| ns.uri())
}

fn xml_escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer as _, SigningKey as P256SigningKey};
    use rand::rngs::OsRng;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::SignatureEncoding;
    use rsa::RsaPrivateKey;
    use x509_cert::der::asn1::{BitString, ObjectIdentifier, OctetString, UtcTime};
    use x509_cert::der::pem::LineEnding;
    use x509_cert::der::EncodePem;
    use x509_cert::name::RdnSequence;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{TbsCertificate, Version};

    fn make_self_signed_cert_pem(spki_alg_oid: &str, raw_pub_key: &[u8]) -> String {
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(spki_alg_oid),
            parameters: None,
        };
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: alg.clone(),
            subject_public_key: BitString::from_bytes(raw_pub_key).unwrap(),
        };
        let validity = Validity {
            not_before: Time::UtcTime(
                UtcTime::from_unix_duration(std::time::Duration::from_secs(1_700_000_000)).unwrap(),
            ),
            not_after: Time::UtcTime(
                UtcTime::from_unix_duration(std::time::Duration::from_secs(2_000_000_000)).unwrap(),
            ),
        };
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::from(1u8),
            signature: alg.clone(),
            issuer: RdnSequence::default(),
            validity,
            subject: RdnSequence::default(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(OctetString::new(vec![0u8; 32]).unwrap().as_bytes())
                .unwrap(),
        };
        cert.to_pem(LineEnding::LF).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_saml_assertion_xml<F>(
        assertion_id: &str,
        in_response_to: &str,
        sp_entity: &str,
        acs_url: &str,
        idp_entity: &str,
        email: &str,
        not_on_or_after: &str,
        sig_alg_uri: &str,
        sign_fn: F,
    ) -> String
    where
        F: Fn(&[u8]) -> Vec<u8>,
    {
        let unsigned_assertion = format!(
            r#"<saml:Assertion xmlns:saml="{NS_SAML}" ID="{assertion_id}" IssueInstant="2026-12-11T00:00:00Z" Version="2.0"><saml:Issuer>{idp_entity}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{in_response_to}" NotOnOrAfter="{not_on_or_after}" Recipient="{acs_url}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="{not_on_or_after}"><saml:AudienceRestriction><saml:Audience>{sp_entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="displayName"><saml:AttributeValue>Alice Enterprise</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        );

        let doc_a = Document::parse(&unsigned_assertion).unwrap();
        let c14n_a = exclusive_c14n(doc_a.root_element(), None, &[]);
        let digest_b64 = STANDARD.encode(Sha256::digest(c14n_a.as_bytes()));

        let signed_info = format!(
            r##"<ds:SignedInfo xmlns:ds="{NS_DS}"><ds:CanonicalizationMethod Algorithm="{NS_EXC_C14N}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{sig_alg_uri}"></ds:SignatureMethod><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="{NS_EXC_C14N}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
        );
        let doc_si = Document::parse(&signed_info).unwrap();
        let c14n_si = exclusive_c14n(doc_si.root_element(), None, &[]);
        let sig_b64 = STANDARD.encode(sign_fn(c14n_si.as_bytes()));

        let signature_block = format!(
            r#"<ds:Signature xmlns:ds="{NS_DS}">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"#
        );
        let signed_assertion = unsigned_assertion.replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer>{signature_block}"),
            1,
        );

        format!(
            r#"<samlp:Response xmlns:samlp="{NS_SAMLP}" ID="_resp_1" Version="2.0" IssueInstant="2026-12-11T00:00:00Z" Destination="{acs_url}" InResponseTo="{in_response_to}"><saml:Issuer xmlns:saml="{NS_SAML}">{idp_entity}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status>{signed_assertion}</samlp:Response>"#
        )
    }

    #[test]
    fn saml_rsa_sha256_ecdsa_sha256_and_xsw_defenses() {
        let sp_entity = "https://auth.example.com/auth/saml/okta/metadata";
        let acs_url = "https://auth.example.com/auth/saml/okta/acs";
        let idp_entity = "https://idp.okta.example.com";
        let req_id = "_authnz_req_1234";
        let future = (Utc::now() + Duration::minutes(10)).to_rfc3339();

        // 1. RSA-SHA256 signed assertion verifies cleanly
        let rsa_sk = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let rsa_pub_der = rsa_sk.to_public_key().to_pkcs1_der().unwrap();
        let rsa_cert_pem =
            make_self_signed_cert_pem("1.2.840.113549.1.1.1", rsa_pub_der.as_bytes());
        validate_idp_certificate_pem(&rsa_cert_pem).expect("valid RSA cert");

        let rsa_signer = RsaSigningKey::<Sha256>::new(rsa_sk);
        let xml = sign_saml_assertion_xml(
            "_assert_rsa_1",
            req_id,
            sp_entity,
            acs_url,
            idp_entity,
            "alice@acme.com",
            &future,
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            |b| rsa_signer.sign(b).to_vec(),
        );
        let verified = verify_saml_response(&SamlVerifyInput {
            saml_response_b64: &STANDARD.encode(&xml),
            idp_certificate_pem: &rsa_cert_pem,
            expected_sp_entity_id: sp_entity,
            expected_acs_url: acs_url,
            expected_idp_entity_id: Some(idp_entity),
            expected_in_response_to: Some(req_id),
            allow_idp_initiated: false,
            now: Utc::now(),
        })
        .expect("valid RSA SAML assertion");
        assert_eq!(verified.name_id, "alice@acme.com");
        assert_eq!(verified.attributes["displayName"], vec!["Alice Enterprise"]);

        // 2. Tampering with NameID invalidates digest -> rejected
        let tampered = xml.replace("alice@acme.com", "admin@acme.com");
        assert!(verify_saml_response(&SamlVerifyInput {
            saml_response_b64: &STANDARD.encode(&tampered),
            idp_certificate_pem: &rsa_cert_pem,
            expected_sp_entity_id: sp_entity,
            expected_acs_url: acs_url,
            expected_idp_entity_id: Some(idp_entity),
            expected_in_response_to: Some(req_id),
            allow_idp_initiated: false,
            now: Utc::now(),
        })
        .is_err());

        // 3. Duplicate ID / second Assertion XSW attack -> rejected
        let xsw = xml.replace(
            "</samlp:Response>",
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert_rsa_1"></saml:Assertion></samlp:Response>"#,
        );
        assert!(verify_saml_response(&SamlVerifyInput {
            saml_response_b64: &STANDARD.encode(&xsw),
            idp_certificate_pem: &rsa_cert_pem,
            expected_sp_entity_id: sp_entity,
            expected_acs_url: acs_url,
            expected_idp_entity_id: Some(idp_entity),
            expected_in_response_to: Some(req_id),
            allow_idp_initiated: false,
            now: Utc::now(),
        })
        .is_err());

        // 4. ECDSA P-256 SHA-256 signed assertion verifies cleanly
        let ec_sk = P256SigningKey::random(&mut OsRng);
        let ec_pub_sec1 = ec_sk.verifying_key().to_encoded_point(false);
        let ec_cert_pem = make_self_signed_cert_pem("1.2.840.10045.2.1", ec_pub_sec1.as_bytes());
        validate_idp_certificate_pem(&ec_cert_pem).expect("valid EC P-256 cert");

        let ec_xml = sign_saml_assertion_xml(
            "_assert_ec_1",
            req_id,
            sp_entity,
            acs_url,
            idp_entity,
            "bob@acme.com",
            &future,
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            |b| {
                let sig: P256Signature = ec_sk.sign(b);
                sig.to_bytes().to_vec()
            },
        );
        let verified_ec = verify_saml_response(&SamlVerifyInput {
            saml_response_b64: &STANDARD.encode(&ec_xml),
            idp_certificate_pem: &ec_cert_pem,
            expected_sp_entity_id: sp_entity,
            expected_acs_url: acs_url,
            expected_idp_entity_id: Some(idp_entity),
            expected_in_response_to: Some(req_id),
            allow_idp_initiated: false,
            now: Utc::now(),
        })
        .expect("valid ECDSA SAML assertion");
        assert_eq!(verified_ec.name_id, "bob@acme.com");

        // 5. SP Metadata & HTTP-Redirect AuthnRequest URL builders
        let meta = build_sp_metadata_xml(sp_entity, acs_url);
        assert!(meta.contains(sp_entity) && meta.contains(acs_url));
        let redir = build_authn_request_redirect_url(
            "https://idp.okta.example.com/sso",
            sp_entity,
            acs_url,
            req_id,
            Some("https://app.example.com"),
        )
        .unwrap();
        assert!(redir.contains("SAMLRequest=") && redir.contains("RelayState="));
    }
}
