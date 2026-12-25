//! JWS compact-form encoding for ES256.
//!
//! Implements the JWS spec (RFC 7515) Section 3.1 compact serialization for
//! ES256 (RFC 7518 §3.4) — the only signature algorithm mID supports in v1.
//!
//! ## Compact form
//!
//! ```text
//! base64url(header) || "." || base64url(payload) || "." || base64url(signature)
//! ```
//!
//! Where:
//! - `header` is the JWS header JSON `{"alg":"ES256","typ":"JWT"}`.
//! - `payload` is the application-supplied JSON.
//! - `signature` is 64 bytes: `r || s`, low-s canonical form, over
//!   `SHA-256(base64url(header) || "." || base64url(payload))`.
//!
//! ## Why not the `jsonwebtoken` crate
//!
//! - We already have the ECDSA signing primitive in [`DeviceSigner`]; no
//!   reason to drag in a second crypto dep.
//! - JWS compact form is tiny — implementing it directly is ~50 LOC and
//!   keeps the audit surface in this crate's repo.
//! - `jsonwebtoken` ties signing to its own internal key-handle abstraction,
//!   which can't represent a `DeviceSigner` (Secure Enclave / StrongBox /
//!   software-vault) uniformly.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kms_client::DeviceSigner;
use sha2::{Digest, Sha256};

use crate::error::MidIssuerError;

/// The JWS header. Fixed for v1 — `alg: ES256`, `typ: JWT`. Serializing
/// inline rather than as a struct keeps the header bytes deterministic
/// (no field-ordering ambiguity).
///
/// This exact JSON is committed to as the prehash input; changing it is a
/// wire-format break.
///
/// Minting writes the pre-encoded [`JWS_HEADER_B64`]; this JSON stays as
/// the source of truth the tests encode and compare against.
#[cfg_attr(not(test), allow(dead_code))]
const JWS_HEADER_JSON: &str = r#"{"alg":"ES256","typ":"JWT"}"#;

/// `base64url(JWS_HEADER_JSON)`, the first segment of every token. The
/// header never changes, so it is written once here instead of encoded on
/// every mint; the `header_b64_const_is_the_encoded_header` test pins it to
/// the encoding of [`JWS_HEADER_JSON`].
const JWS_HEADER_B64: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9";

/// Length of the base64url (no padding) form of the 64-byte `r || s`.
const SIGNATURE_B64_LEN: usize = 86;

/// Build a JWS compact-form ES256 token from a JSON payload.
///
/// `payload_json` MUST be a serialized JSON object. The caller is
/// responsible for canonical key ordering — `serde_json` produces a stable
/// output for `BTreeMap`-based structs, which is what
/// [`crate::types::MidJwtPayload`] uses.
///
/// The signer's [`DeviceSigner::sign_prehash`] is called with the SHA-256
/// of the `base64url(header).base64url(payload)` signing input. The
/// resulting 64-byte `r || s` is base64url-encoded and concatenated as the
/// third segment.
pub fn build_jws_compact(
    payload_json: &[u8],
    signer: &dyn DeviceSigner,
) -> Result<String, MidIssuerError> {
    // The whole token is built in one String sized for its final length,
    // so neither the payload nor the signature goes through a String of
    // its own and nothing is reallocated once the signature is appended.
    let payload_b64_len = base64::encoded_len(payload_json.len(), false)
        .expect("integer overflow when calculating buffer size");
    let mut out =
        String::with_capacity(JWS_HEADER_B64.len() + 1 + payload_b64_len + 1 + SIGNATURE_B64_LEN);

    // Signing input: header.payload (no leading or trailing chars). RFC
    // 7515 §5.1 step 7.
    out.push_str(JWS_HEADER_B64);
    out.push('.');
    URL_SAFE_NO_PAD.encode_string(payload_json, &mut out);

    // SHA-256 the signing input before passing to the device. The
    // DeviceSigner contract takes a 32-byte prehash and produces low-s
    // canonical r || s.
    let mut hasher = Sha256::new();
    hasher.update(out.as_bytes());
    let prehash: [u8; 32] = hasher.finalize().into();

    let signature_bytes = signer.sign_prehash(&prehash);

    out.push('.');
    URL_SAFE_NO_PAD.encode_string(signature_bytes, &mut out);

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kms_client::InMemoryDeviceSigner;
    use p256::ecdsa::SigningKey;

    /// Deterministic-from-device-id test signer. The signing key is derived
    /// by hashing the device_id, so tests are reproducible (same id → same
    /// key) and don't rely on kms-client's `generate` convenience method.
    fn make_test_signer(device_id: &str) -> InMemoryDeviceSigner {
        let mut hasher = Sha256::new();
        hasher.update(device_id.as_bytes());
        hasher.update(b"-mid-issuer-test-seed");
        let seed: [u8; 32] = hasher.finalize().into();
        let signing_key = SigningKey::from_bytes(&seed.into()).expect("non-zero test seed");
        InMemoryDeviceSigner::new(device_id, signing_key)
    }

    #[test]
    fn jws_has_three_dot_separated_segments() {
        let signer = make_test_signer("test-device");
        let payload = serde_json::to_vec(&serde_json::json!({"hello": "world"})).unwrap();
        let jws = build_jws_compact(&payload, &signer).unwrap();
        assert_eq!(jws.matches('.').count(), 2, "jws compact form is 3 segments separated by 2 dots");
    }

    #[test]
    fn jws_header_segment_decodes_to_expected_header() {
        let signer = make_test_signer("test-device");
        let payload = serde_json::to_vec(&serde_json::json!({"x": 1})).unwrap();
        let jws = build_jws_compact(&payload, &signer).unwrap();
        let header_segment = jws.split('.').next().unwrap();
        let header_bytes = URL_SAFE_NO_PAD.decode(header_segment).unwrap();
        let header_str = std::str::from_utf8(&header_bytes).unwrap();
        assert_eq!(header_str, r#"{"alg":"ES256","typ":"JWT"}"#);
    }

    #[test]
    fn jws_signature_segment_is_64_bytes_base64url() {
        let signer = make_test_signer("test-device");
        let payload = serde_json::to_vec(&serde_json::json!({"x": 1})).unwrap();
        let jws = build_jws_compact(&payload, &signer).unwrap();
        let sig_segment = jws.split('.').nth(2).unwrap();
        let sig_bytes = URL_SAFE_NO_PAD.decode(sig_segment).unwrap();
        assert_eq!(sig_bytes.len(), 64, "ES256 signature is 64 bytes (r || s)");
    }

    /// The token as it was assembled before the one-buffer build: each
    /// segment encoded into its own String. Kept as the oracle.
    fn build_jws_compact_reference(payload_json: &[u8], signature_bytes: [u8; 64]) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(JWS_HEADER_JSON.as_bytes());
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let signature_b64 = URL_SAFE_NO_PAD.encode(signature_bytes);
        format!("{header_b64}.{payload_b64}.{signature_b64}")
    }

    #[test]
    fn header_b64_const_is_the_encoded_header() {
        assert_eq!(JWS_HEADER_B64, URL_SAFE_NO_PAD.encode(JWS_HEADER_JSON.as_bytes()));
        assert_eq!(SIGNATURE_B64_LEN, URL_SAFE_NO_PAD.encode([0u8; 64]).len());
    }

    /// A signer that returns a fixed signature and records the prehash it
    /// was asked to sign, so the whole token can be compared byte for byte.
    struct FixedSigner {
        signature: [u8; 64],
        seen: std::cell::RefCell<Vec<[u8; 32]>>,
    }

    impl DeviceSigner for FixedSigner {
        fn device_id(&self) -> &str {
            "fixed"
        }

        fn sign_prehash(&self, prehash: &[u8; 32]) -> [u8; 64] {
            self.seen.borrow_mut().push(*prehash);
            self.signature
        }
    }

    #[test]
    fn one_buffer_token_equals_segment_by_segment_token() {
        let mut signature = [0u8; 64];
        for (i, b) in signature.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(250);
        }
        // Payload lengths around every base64 remainder and across the
        // encoder's 768-byte chunk boundary.
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        for len in [0usize, 1, 2, 3, 4, 5, 767, 768, 769, 770, 1536, 1537, 5000] {
            payloads.push((0..len).map(|i| (i * 131 + 7) as u8).collect());
        }
        payloads.push(serde_json::to_vec(&serde_json::json!({"hello": "world"})).unwrap());

        for payload in &payloads {
            let signer = FixedSigner {
                signature,
                seen: std::cell::RefCell::new(Vec::new()),
            };
            let jws = build_jws_compact(payload, &signer).unwrap();
            let expected = build_jws_compact_reference(payload, signature);
            assert_eq!(jws, expected, "payload length {}", payload.len());

            // The prehash is SHA-256 over exactly `header.payload`.
            let signing_input = &expected[..expected.rfind('.').unwrap()];
            let want: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
            assert_eq!(signer.seen.borrow().as_slice(), &[want]);

            // The buffer was sized for the final token: a late reallocation
            // would leave spare capacity behind.
            assert_eq!(jws.len(), jws.capacity());
        }
    }
}
