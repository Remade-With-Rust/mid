//! Key decoding from the wire-format strings.
//!
//! Two surfaces are exposed:
//!
//! - [`pubkey_from_did`] — decodes the genesis public key from the
//!   `did:mata:<base58btc-of-33-byte-compressed-pubkey>` identifier.
//! - [`pubkey_from_multibase`] — decodes a verification method's
//!   `publicKeyMultibase` field (the `z6Mk...` form from the DID-document
//!   spec).
//!
//! Both forms expect a 33-byte SEC1-compressed P-256 public key (first
//! byte `0x02` or `0x03`, next 32 bytes are the X coordinate).
//!
//! v0 keeps things simple: the multibase prefix is `z` (base58btc) and
//! the encoded bytes ARE the raw SEC1-compressed pubkey, no multicodec
//! varint prefix. When we want did:key wire compatibility (future work),
//! we'll prepend the `p256-pub` multicodec varint `[0x80, 0x24]` and
//! decode accordingly. The wire-format bump goes through a follow-on ADR.

use std::sync::Arc;

use mata_ecdsa::PreparedKey;
use p256::ecdsa::VerifyingKey;

use crate::error::VerifyError;

/// Decode the genesis P-256 public key from the DID identifier.
///
/// Expects the form `did:mata:<base58btc>` where the base58 portion
/// decodes to exactly 33 bytes (SEC1 compressed). Any other form
/// (legacy UUID-shaped DIDs from kms-types, malformed bytes, wrong
/// length) is rejected.
pub fn pubkey_from_did(did: &str) -> Result<VerifyingKey, VerifyError> {
    point_for_did(&key_bytes_from_did(did)?, did).map(|k| *k.verifying_key())
}

/// The 33 SEC1-compressed bytes a `did:mata:` names, before they are decoded
/// to a curve point (which costs a square root). Same errors as
/// [`pubkey_from_did`] for everything but an off-curve key.
pub(crate) fn key_bytes_from_did(did: &str) -> Result<[u8; 33], VerifyError> {
    let suffix = did
        .strip_prefix("did:mata:")
        .ok_or_else(|| VerifyError::MalformedDid { did: did.to_string() })?;
    key33_remembered(suffix).ok_or_else(|| VerifyError::MalformedDid { did: did.to_string() })
}

/// [`key33_from_base58`], remembered by the string. Base58 decoding is
/// quadratic in the length, and a verifier decodes the same few DIDs and
/// device keys on every token (two per statement: the signer's DID, the
/// device's multibase). A pure function of the string, and only keys that
/// decoded are kept, so a hit returns exactly what decoding would. Bounded
/// like [`decoded_point`]: cleared at the cap and refilled.
fn key33_remembered(s: &str) -> Option<[u8; 33]> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    const CAP: usize = 4096;
    static KEYS: OnceLock<Mutex<HashMap<String, [u8; 33]>>> = OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    if let Some(k) = keys.lock().ok().and_then(|m| m.get(s).copied()) {
        return Some(k);
    }
    let k = key33_from_base58(s)?;
    if let Ok(mut m) = keys.lock() {
        if m.len() >= CAP {
            m.clear();
        }
        m.insert(s.to_string(), k);
    }
    Some(k)
}

/// Base58 that is exactly 33 bytes of a COMPRESSED SEC1 key (tag 0x02 or 0x03),
/// decoded straight into the array: anything longer overflows it and is refused,
/// anything shorter is refused by length.
///
/// The tag is checked because SEC1 has a second 33-byte form, the compact point
/// (tag 0x05, x only), which `VerifyingKey::from_sec1_bytes` also accepts. A DID is
/// always the compressed form ([`did_from_pubkey`]), so a compact suffix would be a
/// second DID for the same key: two names for one identity at every relying party
/// and in the registry (found 2026-12-24 by the registry's `is_canonical` oracle).
fn key33_from_base58(s: &str) -> Option<[u8; 33]> {
    let mut out = [0u8; 33];
    match bs58::decode(s).onto(&mut out[..]) {
        Ok(33) if matches!(out[0], 0x02 | 0x03) => Some(out),
        _ => None,
    }
}

/// The point behind [`key_bytes_from_did`]'s bytes, prepared for
/// `mata_ecdsa::verify_prehash_prepared`.
pub(crate) fn point_for_did(bytes: &[u8; 33], did: &str) -> Result<Arc<PreparedKey>, VerifyError> {
    decoded_point(bytes).ok_or_else(|| VerifyError::MalformedDid { did: did.to_string() })
}

/// Compressed SEC1 bytes to a verifying key, remembered.
///
/// Decompressing a P-256 key takes a field square root, and a relying party
/// decompresses the same few device keys on every sign-in (the current
/// device's key for the JWS, the roster signers' keys). Decoding is a pure
/// function of the 33 bytes, and only keys that decoded are kept, so a hit
/// returns exactly what decoding would. Bounded like the signature set in
/// `checks`: cleared at the cap and refilled.
///
/// Each key is kept prepared (`mata_ecdsa::PreparedKey`: the key and its odd
/// multiples `Q, 3Q, .., 15Q`), so a verify under a remembered key skips that
/// precomputation too. `PreparedKey::from_sec1_bytes` accepts exactly the
/// keys `VerifyingKey::from_sec1_bytes` does. Memory: an entry is the 33
/// bytes and a pointer in the map plus about 860 bytes behind the `Arc`
/// (the prepared key, about 840, and the counts), and once the key has
/// verified a signature another 768 bytes for the upper half of its table
/// (`2^128 Q` and its odd multiples), so the cap holds about 6.9 MB at most.
fn decoded_point(bytes: &[u8; 33]) -> Option<Arc<PreparedKey>> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    const CAP: usize = 4096;
    static POINTS: OnceLock<Mutex<HashMap<[u8; 33], Arc<PreparedKey>>>> = OnceLock::new();
    let points = POINTS.get_or_init(Default::default);
    if let Some(k) = points.lock().ok().and_then(|m| m.get(bytes).cloned()) {
        return Some(k);
    }
    let key = Arc::new(PreparedKey::from_sec1_bytes(bytes).ok()?);
    if let Ok(mut m) = points.lock() {
        if m.len() >= CAP {
            m.clear();
        }
        m.insert(*bytes, Arc::clone(&key));
    }
    Some(key)
}

/// Decode a verification method's `publicKeyMultibase` field to a
/// P-256 public key.
///
/// Expects the form `z<base58btc>` where the base58 portion decodes to
/// exactly 33 bytes (SEC1 compressed). The `vm_id` is taken purely for
/// error reporting — if decoding fails, the error names which VM was
/// at fault so an RP debugging a forged response can correlate.
pub fn pubkey_from_multibase(mb: &str, vm_id: &str) -> Result<VerifyingKey, VerifyError> {
    point_for_vm(&key_bytes_from_multibase(mb, vm_id)?, vm_id).map(|k| *k.verifying_key())
}

/// The 33 SEC1-compressed bytes a `publicKeyMultibase` holds, before they are
/// decoded to a curve point. Same errors as [`pubkey_from_multibase`] for
/// everything but an off-curve key.
pub(crate) fn key_bytes_from_multibase(mb: &str, vm_id: &str) -> Result<[u8; 33], VerifyError> {
    let suffix = mb
        .strip_prefix('z')
        .ok_or_else(|| VerifyError::MalformedVmPubkey { vm_id: vm_id.to_string() })?;
    key33_remembered(suffix).ok_or_else(|| VerifyError::MalformedVmPubkey { vm_id: vm_id.to_string() })
}

/// The point behind [`key_bytes_from_multibase`]'s bytes, prepared for
/// `mata_ecdsa::verify_prehash_prepared`.
pub(crate) fn point_for_vm(bytes: &[u8; 33], vm_id: &str) -> Result<Arc<PreparedKey>, VerifyError> {
    decoded_point(bytes).ok_or_else(|| VerifyError::MalformedVmPubkey { vm_id: vm_id.to_string() })
}

/// Encode a P-256 verifying key as the DID's base58 suffix. Used in test
/// fixtures to construct valid `did:mata:<...>` identifiers from a
/// generated keypair. Production wallets follow the same encoding when
/// minting their genesis DID.
pub fn did_from_pubkey(verifying_key: &VerifyingKey) -> String {
    let encoded = verifying_key.to_encoded_point(true); // compressed = 33 bytes
    let bytes = encoded.as_bytes();
    debug_assert_eq!(bytes.len(), 33);
    format!("did:mata:{}", bs58::encode(bytes).into_string())
}

/// Encode a P-256 verifying key as the multibase form for a
/// `verificationMethod.publicKeyMultibase` field.
pub fn multibase_from_pubkey(verifying_key: &VerifyingKey) -> String {
    let encoded = verifying_key.to_encoded_point(true);
    let bytes = encoded.as_bytes();
    debug_assert_eq!(bytes.len(), 33);
    format!("z{}", bs58::encode(bytes).into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use sha2::{Digest, Sha256};

    #[test]
    fn key33_decoding_matches_decoding_to_a_vec() {
        // The old decode, plus the compressed-tag rule (see key33_from_base58).
        let old = |s: &str| -> Option<[u8; 33]> {
            let b: [u8; 33] = bs58::decode(s).into_vec().ok()?.try_into().ok()?;
            matches!(b[0], 0x02 | 0x03).then_some(b)
        };
        let mut cases: Vec<String> = Vec::new();
        for len in [0usize, 1, 32, 33, 34, 40] {
            for fill in [0u8, 1, 0x7f, 0xff] {
                let mut v = vec![fill; len];
                if len > 2 {
                    v[0] = 0; // leading zero bytes encode as '1's
                    v[1] = 0;
                }
                cases.push(bs58::encode(&v).into_string());
            }
        }
        // 33 bytes under every interesting tag: the compressed tags decode, the
        // others (zero, uncompressed, compact, hybrid) are refused.
        for tag in [0x00u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xff] {
            for fill in [0u8, 1, 0x7f, 0xff] {
                let mut v = vec![fill; 33];
                v[0] = tag;
                cases.push(bs58::encode(&v).into_string());
            }
        }
        cases.extend(["", "0OIl", "zzzz", "1111111111111111111111111111111111"].map(String::from));
        for c in &cases {
            assert_eq!(key33_from_base58(c), old(c), "{c:?}");
            // Remembered: the same answer the first time and every time after.
            assert_eq!(key33_remembered(c), old(c), "{c:?}");
            assert_eq!(key33_remembered(c), old(c), "{c:?} again");
        }
        assert!(cases.iter().any(|c| key33_from_base58(c).is_some()), "some 33-byte keys decode");
    }

    /// Deterministic test keypair (matches mid-issuer's test helper pattern).
    fn test_key(seed: &str) -> SigningKey {
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        hasher.update(b"-mid-verify-test-seed");
        let bytes: [u8; 32] = hasher.finalize().into();
        SigningKey::from_bytes(&bytes.into()).unwrap()
    }

    #[test]
    fn round_trip_pubkey_through_did() {
        let sk = test_key("device-A");
        let vk = *sk.verifying_key();
        let did = did_from_pubkey(&vk);
        let recovered = pubkey_from_did(&did).unwrap();
        assert_eq!(vk.to_encoded_point(true), recovered.to_encoded_point(true));
    }

    #[test]
    fn round_trip_pubkey_through_multibase() {
        let sk = test_key("device-A");
        let vk = *sk.verifying_key();
        let mb = multibase_from_pubkey(&vk);
        let recovered = pubkey_from_multibase(&mb, "did:mata:abc#dev").unwrap();
        assert_eq!(vk.to_encoded_point(true), recovered.to_encoded_point(true));
    }

    #[test]
    fn pubkey_from_did_rejects_non_mata_prefix() {
        let err = pubkey_from_did("did:key:zFakeKey").unwrap_err();
        matches!(err, VerifyError::MalformedDid { .. });
    }

    #[test]
    fn pubkey_from_did_rejects_uuid_suffix() {
        // Legacy mata-identity UUID DID — valid by kms-types::did but NOT
        // by mid-verify (no pubkey to decode).
        let err = pubkey_from_did("did:mata:550e8400-e29b-41d4-a716-446655440000").unwrap_err();
        matches!(err, VerifyError::MalformedDid { .. });
    }

    #[test]
    fn pubkey_from_did_rejects_random_base58() {
        // Right alphabet, wrong length when decoded.
        let err = pubkey_from_did("did:mata:abc123").unwrap_err();
        matches!(err, VerifyError::MalformedDid { .. });
    }

    #[test]
    fn a_compact_sec1_key_is_not_a_second_name_for_the_same_key() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let vk = *p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap().verifying_key();
        let compressed: [u8; 33] = vk.to_encoded_point(true).as_bytes().try_into().unwrap();
        let mut compact = compressed;
        compact[0] = 0x05;
        assert!(VerifyingKey::from_sec1_bytes(&compact).is_ok(), "p256 takes the compact form, so the tag check is what refuses it");
        let did = did_from_pubkey(&vk);
        assert!(pubkey_from_did(&did).is_ok());
        let compact_b58 = bs58::encode(compact).into_string();
        assert!(pubkey_from_did(&format!("did:mata:{compact_b58}")).is_err());
        assert!(pubkey_from_multibase(&format!("z{compact_b58}"), "did:mata:x#device-0").is_err());
        assert!(pubkey_from_multibase(&multibase_from_pubkey(&vk), "did:mata:x#device-0").is_ok());
    }

    #[test]
    fn pubkey_from_multibase_rejects_missing_z_prefix() {
        let sk = test_key("device-A");
        let vk = *sk.verifying_key();
        let mb_no_z = bs58::encode(vk.to_encoded_point(true).as_bytes()).into_string();
        let err = pubkey_from_multibase(&mb_no_z, "test#vm").unwrap_err();
        matches!(err, VerifyError::MalformedVmPubkey { .. });
    }

    #[test]
    fn two_different_keys_produce_different_dids() {
        let sk_a = test_key("device-A");
        let sk_b = test_key("device-B");
        let did_a = did_from_pubkey(sk_a.verifying_key());
        let did_b = did_from_pubkey(sk_b.verifying_key());
        assert_ne!(did_a, did_b);
    }
}
