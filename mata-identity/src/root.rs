//! Derived personal root identity — `#root` and the DID as a pure function of
//! the vault key (DID-logins plan v2, ADR 0011).
//!
//! Until 2026-09-30 the personal root was the one key on the platform that was
//! **not** derived from the vault key. Milestone 1 (2026-04-22) minted it from OS
//! randomness on whichever device found `registered_public_key` empty and stored
//! it AES-GCM under the vault key, deferring derivation "to a later milestone" to
//! keep the first test users' signatures valid. Every other identity — the
//! `#encryption` key, every company key ([`crate::entity`]) — derives from the
//! vault key and is therefore identical on every device with no handshake. The
//! random root forked three ways on one account (three DIDs, one vault; see
//! `docs/plans/did-logins.md` §2). This module closes that exception.
//!
//! ## Contract — frozen; the vector file is the test of record
//!
//! - `scalar = HKDF-SHA256(salt = "MATA-PKI-v1", ikm = vault_key,
//!   info = "MATA-PKI-v1/root/signing")` via [`derive_subordinate_key`]. The
//!   scalar is the P-256 private key.
//! - `did = "did:mata:" + base58btc(compressed SEC1 public key)` — byte for byte
//!   the encoding `mid_verify::keys::did_from_pubkey` uses, and the one entity
//!   DIDs use (ADR 0010).
//! - `publicKeyMultibase = "z" + base58btc(compressed SEC1)` — byte for byte
//!   `mid_verify::keys::multibase_from_pubkey`.
//! - The genesis roster is version 1 with one verification method
//!   `<did>#device-0` and `signed_at = MID_DERIVED_GENESIS_EPOCH`. With those
//!   inputs the genesis canonical bytes, and so the hash every relying party
//!   anchors on, are a pure function of the vault key. The hash ignores the
//!   signature field, so signature randomness cannot make two devices differ.
//!
//! `tests/vectors/derived_identity_v1.json` records all of the above for one
//! fixed vault key. It is read by this crate, by `mid-issuer` (which produces the
//! genesis hash) and by `mid-verify` (which verifies a JWT minted on it). Any
//! surface that derives differently fails a vector.
//!
//! ## Threat model
//!
//! Unchanged. Whoever holds the vault key could already decrypt the stored random
//! root; derivation makes the coupling explicit and identical everywhere. The
//! derived scalar is still stored on the credential, encrypted under the vault
//! key, so a future vault-key **rotation** can carry the DID forward by
//! re-wrapping it. Derive when absent; never mint randomly again.

use p256::ecdsa::VerifyingKey;

use crate::{derive_subordinate_key, IdentityError};

/// HKDF purpose label of the personal root. Versioned by the `MATA-PKI-v1/`
/// prefix inside [`derive_subordinate_key`]; domain-separated from
/// [`crate::PURPOSE_ENCRYPTION`] and from every `entity/{id}` label.
pub const PURPOSE_ROOT_SIGNING: &str = "root/signing";

/// The `signed_at` every derived genesis roster carries: 2025-09-30T00:00:00Z,
/// the day the design was locked. **Frozen.** Changing it changes every
/// derived genesis hash and therefore every relying party's anchor.
pub const MID_DERIVED_GENESIS_EPOCH: u64 = 1_759_190_400;

/// The kid of the genesis verification method, `<did>#device-0`. The same
/// literal the v1 wallets used; kept so pre-derivation chains stay readable.
pub const MID_GENESIS_DEVICE_KID: &str = "device-0";

// A change to the epoch must be a deliberate, reviewed act: it also has to
// change this pin and regenerate the vector file.
const _: () = assert!(
    MID_DERIVED_GENESIS_EPOCH == 1_759_190_400,
    "MID_DERIVED_GENESIS_EPOCH is frozen; see docs/plans/did-logins.md D2"
);

/// The person's derived root identity. The scalar is sensitive — hold it only
/// as long as a signature needs it. `did`, `public_key_sec1` and
/// `public_key_multibase` are public.
pub struct RootIdentity {
    /// `did:mata:<base58btc(compressed pubkey)>`.
    pub did: String,
    /// Raw 32-byte P-256 private scalar. **Sensitive.**
    pub private_scalar: [u8; 32],
    /// SEC1 uncompressed public key (65 bytes, `0x04 || X || Y`), the form
    /// `RegisteredCredential::registered_public_key` stores.
    pub public_key_sec1: Vec<u8>,
    /// `z<base58btc(compressed pubkey)>`, the form the genesis verification
    /// method carries.
    pub public_key_multibase: String,
}

/// Derive the personal root identity from the vault key. Deterministic: the
/// same vault key yields the same DID on every device, with no transport and
/// no sync. Errors only on an empty vault key or a scalar outside the curve
/// order (probability 2^-128, but the check is real).
pub fn derive_root_identity(vault_key: &[u8]) -> Result<RootIdentity, IdentityError> {
    if vault_key.is_empty() {
        return Err(IdentityError::KeyGenFailed(
            "cannot derive a root identity from an empty vault key".to_string(),
        ));
    }
    let scalar = derive_subordinate_key(vault_key, PURPOSE_ROOT_SIGNING);
    let (_secret, vk) = crate::secret_scalar_and_key(&scalar)?;
    // The DID and the multibase share one body: base58 of the compressed key
    // (as `did_from_verifying_key` and `multibase_from_verifying_key` build
    // them). Encoded once; the frozen vector pins both.
    let b58 = bs58::encode(vk.to_encoded_point(true).as_bytes()).into_string();
    Ok(RootIdentity {
        did: format!("did:mata:{b58}"),
        private_scalar: scalar,
        public_key_sec1: vk.to_encoded_point(false).as_bytes().to_vec(),
        public_key_multibase: format!("z{b58}"),
    })
}

/// The DID a SEC1 public key (compressed or uncompressed) names. This is the
/// one encoding shared by persons, devices and companies; a wallet that
/// computes a DID any other way is wrong.
pub fn did_from_public_key_sec1(public_key_sec1: &[u8]) -> Result<String, IdentityError> {
    let vk = VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|e| IdentityError::InvalidSec1(e.to_string()))?;
    Ok(did_from_verifying_key(&vk))
}

/// The longest base58 text of any 33 bytes: 33 leading zero bytes are 33
/// characters, and a 33-byte number below 256^33 < 58^46 is at most 46.
const MAX_KEY_DID_BASE58: usize = 46;

/// The public key a key-derived `did:mata:<base58btc(compressed key)>` names,
/// as SEC1 uncompressed (65 bytes), the inverse of [`did_from_public_key_sec1`].
/// What a verifier with nothing but the DID uses: an owner ticket on an
/// installer stick (iso-installer P1), a control proof, a Home Computer's pinned
/// owner. A legacy `did:mata:<uuid>` names no key and is refused, as is any
/// other prefix, base58 that is not a 33-byte compressed point, or a point off
/// the curve.
pub fn public_key_sec1_from_did(did: &str) -> Result<Vec<u8>, IdentityError> {
    // An error names the DID only when it is short enough to be one: a
    // megabyte sent as a "DID" is refused with its length, not copied into
    // the error (and from there into logs and replies).
    let shown = |did: &str| {
        if did.len() <= "did:mata:".len() + MAX_KEY_DID_BASE58 {
            format!("{did:?}")
        } else {
            format!("({} bytes)", did.len())
        }
    };
    let Some(suffix) = did.strip_prefix("did:mata:") else {
        return Err(IdentityError::InvalidSec1(format!("not a did:mata DID: {}", shown(did))));
    };
    if suffix.is_empty() || suffix.contains(':') {
        return Err(IdentityError::InvalidSec1(format!("not a key-derived DID: {}", shown(did))));
    }
    // Base58 decoding costs time quadratic in its length, and every DID that
    // names a key is short: any 33 bytes are at most `MAX_KEY_DID_BASE58`
    // characters. A longer suffix (one sent to stall a verifier, say) can only
    // decode to the wrong length, so it is refused before it is decoded, and
    // without echoing it.
    if suffix.len() > MAX_KEY_DID_BASE58 {
        return Err(IdentityError::InvalidSec1(format!(
            "not a key-derived DID ({} base58 characters, a compressed key is at most {MAX_KEY_DID_BASE58})",
            suffix.len()
        )));
    }
    let bytes = bs58::decode(suffix)
        .into_vec()
        .map_err(|e| IdentityError::InvalidSec1(format!("not a key-derived DID ({e}): {did:?}")))?;
    if bytes.len() != 33 {
        return Err(IdentityError::InvalidSec1(format!(
            "not a key-derived DID ({} bytes decoded, a compressed key is 33): {did:?}",
            bytes.len()
        )));
    }
    let vk = VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|e| IdentityError::InvalidSec1(format!("the DID's key is not on the curve ({e}): {did:?}")))?;
    // One key, one DID string: a point in another SEC1 form (the compact tag 5,
    // which the curve library also decompresses) or a non-canonical base58 would
    // name the same key under a string every DID comparison treats as someone
    // else. Only the DID `did_from_public_key_sec1` would produce is accepted.
    if did_from_verifying_key(&vk) != did {
        return Err(IdentityError::InvalidSec1(format!("not the canonical DID of its key: {did:?}")));
    }
    Ok(vk.to_encoded_point(false).as_bytes().to_vec())
}

/// The `publicKeyMultibase` form of a SEC1 public key, as the genesis
/// verification method carries it.
pub fn multibase_from_public_key_sec1(public_key_sec1: &[u8]) -> Result<String, IdentityError> {
    let vk = VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|e| IdentityError::InvalidSec1(e.to_string()))?;
    Ok(multibase_from_verifying_key(&vk))
}

fn did_from_verifying_key(vk: &VerifyingKey) -> String {
    let compressed = vk.to_encoded_point(true);
    debug_assert_eq!(compressed.as_bytes().len(), 33);
    format!(
        "did:mata:{}",
        bs58::encode(compressed.as_bytes()).into_string()
    )
}

fn multibase_from_verifying_key(vk: &VerifyingKey) -> String {
    let compressed = vk.to_encoded_point(true);
    format!("z{}", bs58::encode(compressed.as_bytes()).into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_derived_did_decodes_to_its_key_and_a_legacy_one_does_not() {
        let (_, pk) = crate::keypair_from_scalar_bytes(&[7u8; 32]).unwrap();
        let did = did_from_public_key_sec1(&pk).unwrap();
        assert_eq!(public_key_sec1_from_did(&did).unwrap(), pk, "round trip to the uncompressed key");
        let compressed = VerifyingKey::from_sec1_bytes(&pk).unwrap().to_encoded_point(true);
        assert_eq!(did_from_public_key_sec1(compressed.as_bytes()).unwrap(), did);
        let wrong_length = format!("did:mata:{}", bs58::encode([2u8; 32]).into_string());
        let bad_tag = format!("did:mata:{}", bs58::encode([1u8; 33]).into_string());
        // x = 2^256 - 1 is no field element, so no point has it.
        let mut not_a_point = vec![2u8];
        not_a_point.extend_from_slice(&[0xFFu8; 32]);
        let off_curve = format!("did:mata:{}", bs58::encode(&not_a_point).into_string());
        // The same key in SEC1's compact form (tag 5) decodes, but is not the
        // string `did_from_public_key_sec1` would produce: refused, one DID per key.
        let mut compact = compressed.as_bytes().to_vec();
        compact[0] = 5;
        let other_form = format!("did:mata:{}", bs58::encode(&compact).into_string());
        for bad in [
            "did:mata:75adf781-0000-4000-8000-000000000000",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:mata:",
            "did:mata:entity:abc",
            "did:mata:0OIl",
            wrong_length.as_str(),
            bad_tag.as_str(),
            off_curve.as_str(),
            other_form.as_str(),
        ] {
            assert!(matches!(public_key_sec1_from_did(bad), Err(IdentityError::InvalidSec1(_))), "{bad}");
        }
    }

    /// A megabyte of valid base58 is refused at once (it used to be decoded
    /// first, in time quadratic in its length), and every length a 33-byte
    /// value can take still decodes.
    #[test]
    fn an_overlong_did_is_refused_before_it_is_decoded() {
        let huge = format!("did:mata:{}", "2".repeat(1_000_000));
        let started = std::time::Instant::now();
        let err = public_key_sec1_from_did(&huge).unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "took {:?}", started.elapsed());
        assert!(matches!(&err, IdentityError::InvalidSec1(m) if m.len() < 200), "{err:?}");
        let just_over = format!("did:mata:{}", "2".repeat(MAX_KEY_DID_BASE58 + 1));
        assert!(public_key_sec1_from_did(&just_over).is_err());
        // The bound is no tighter than base58 itself: the longest 33-byte text
        // fits, and the shortest (all zero bytes) too.
        assert_eq!(bs58::encode([0xFFu8; 33]).into_string().len(), MAX_KEY_DID_BASE58);
        assert!(bs58::encode([0u8; 33]).into_string().len() <= MAX_KEY_DID_BASE58);
        // A real key-derived DID, which is at most 45 characters, still decodes.
        for seed in 1u8..=40 {
            let (_, pk) = crate::keypair_from_scalar_bytes(&[seed; 32]).unwrap();
            let did = did_from_public_key_sec1(&pk).unwrap();
            assert!(did.len() - "did:mata:".len() <= MAX_KEY_DID_BASE58);
            assert_eq!(public_key_sec1_from_did(&did).unwrap(), pk);
        }
    }
    use crate::{derive_entity_identity, keypair_from_scalar_bytes, PURPOSE_ENCRYPTION};

    const VAULT: &[u8; 32] = &[0x42u8; 32];

    #[test]
    fn same_vault_key_same_identity() {
        let a = derive_root_identity(VAULT).unwrap();
        let b = derive_root_identity(VAULT).unwrap();
        assert_eq!(a.did, b.did);
        assert_eq!(a.private_scalar, b.private_scalar);
        assert_eq!(a.public_key_sec1, b.public_key_sec1);
        assert_eq!(a.public_key_multibase, b.public_key_multibase);
    }

    #[test]
    fn different_vault_keys_are_different_people() {
        let a = derive_root_identity(&[1u8; 32]).unwrap();
        let b = derive_root_identity(&[2u8; 32]).unwrap();
        assert_ne!(a.did, b.did);
    }

    #[test]
    fn root_is_domain_separated_from_encryption_and_entity_keys() {
        let root = derive_root_identity(VAULT).unwrap();
        let enc_scalar = derive_subordinate_key(VAULT, PURPOSE_ENCRYPTION);
        assert_ne!(
            root.private_scalar, enc_scalar,
            "root/signing must not equal encryption"
        );
        let entity = derive_entity_identity(VAULT, "holding-1").unwrap();
        assert_ne!(
            root.did, entity.entity_did,
            "a person and a company must never collide"
        );
        assert_ne!(root.private_scalar, entity.private_scalar);
    }

    #[test]
    fn did_encoding_is_base58_of_the_compressed_key() {
        let root = derive_root_identity(VAULT).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&root.public_key_sec1).unwrap();
        let expected = format!(
            "did:mata:{}",
            bs58::encode(vk.to_encoded_point(true).as_bytes()).into_string()
        );
        assert_eq!(root.did, expected);
        assert!(root.public_key_multibase.starts_with('z'));
        assert_eq!(
            &root.public_key_multibase[1..],
            &root.did["did:mata:".len()..]
        );
    }

    #[test]
    fn sec1_helpers_agree_with_the_derivation_for_both_point_encodings() {
        let root = derive_root_identity(VAULT).unwrap();
        assert_eq!(
            did_from_public_key_sec1(&root.public_key_sec1).unwrap(),
            root.did
        );
        assert_eq!(
            multibase_from_public_key_sec1(&root.public_key_sec1).unwrap(),
            root.public_key_multibase
        );
        let vk = VerifyingKey::from_sec1_bytes(&root.public_key_sec1).unwrap();
        let compressed = vk.to_encoded_point(true);
        assert_eq!(
            did_from_public_key_sec1(compressed.as_bytes()).unwrap(),
            root.did
        );
    }

    #[test]
    fn empty_vault_key_is_refused() {
        assert!(derive_root_identity(&[]).is_err());
    }

    #[test]
    fn scalar_round_trips_through_keypair_from_scalar_bytes() {
        // The credential stores the scalar; loading it back must yield the
        // same public key the derivation produced.
        let root = derive_root_identity(VAULT).unwrap();
        let (_, pub_sec1) = keypair_from_scalar_bytes(&root.private_scalar).unwrap();
        assert_eq!(pub_sec1, root.public_key_sec1);
    }

    // ─── The vector of record ───────────────────────────────────────────────

    const VECTOR: &str = include_str!("../tests/vectors/derived_identity_v1.json");

    fn vector() -> serde_json::Value {
        serde_json::from_str(VECTOR).expect("derived_identity_v1.json parses")
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        hex::decode(s).expect("vector hex field decodes")
    }

    #[test]
    fn matches_derived_identity_vector_v1() {
        let v = vector();
        assert_eq!(v["version"].as_u64(), Some(1));
        assert_eq!(v["purpose"].as_str(), Some(PURPOSE_ROOT_SIGNING));
        assert_eq!(v["hkdf_salt"].as_str(), Some("MATA-PKI-v1"));
        assert_eq!(
            v["genesis"]["signed_at"].as_u64(),
            Some(MID_DERIVED_GENESIS_EPOCH)
        );
        assert_eq!(
            v["genesis"]["device_kid"].as_str(),
            Some(MID_GENESIS_DEVICE_KID)
        );
        assert_eq!(v["genesis"]["version"].as_u64(), Some(1));

        let vault = hex_decode(v["vault_key_hex"].as_str().unwrap());
        let root = derive_root_identity(&vault).unwrap();

        assert_eq!(
            hex::encode(root.private_scalar),
            v["root_private_scalar_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(&root.public_key_sec1),
            v["root_public_key_sec1_hex"].as_str().unwrap()
        );
        assert_eq!(root.did, v["did"].as_str().unwrap());
        assert_eq!(
            root.public_key_multibase,
            v["public_key_multibase"].as_str().unwrap()
        );

        // The encryption key is pinned beside the root so a change to the HKDF
        // salt or info prefix — which would move BOTH — cannot be mistaken for a
        // root-only defect.
        let enc_scalar = derive_subordinate_key(&vault, PURPOSE_ENCRYPTION);
        let (_, enc_pub) = keypair_from_scalar_bytes(&enc_scalar).unwrap();
        assert_eq!(
            hex::encode(enc_pub),
            v["encryption_public_key_sec1_hex"].as_str().unwrap()
        );
    }

    /// One-shot generator for the vector file. Run with
    /// `cargo test -p mata-identity --target <host> print_vector_material -- --ignored --nocapture`
    /// and paste the fields into `tests/vectors/derived_identity_v1.json`; the
    /// genesis hash is produced by mid-issuer's vector test.
    #[test]
    #[ignore]
    fn print_vector_material() {
        let v = vector();
        let vault = hex_decode(v["vault_key_hex"].as_str().unwrap());
        let root = derive_root_identity(&vault).unwrap();
        let enc_scalar = derive_subordinate_key(&vault, PURPOSE_ENCRYPTION);
        let (_, enc_pub) = keypair_from_scalar_bytes(&enc_scalar).unwrap();
        println!(
            "VECTOR root_private_scalar_hex {}",
            hex::encode(root.private_scalar)
        );
        println!(
            "VECTOR root_public_key_sec1_hex {}",
            hex::encode(&root.public_key_sec1)
        );
        println!("VECTOR did {}", root.did);
        println!("VECTOR public_key_multibase {}", root.public_key_multibase);
        println!(
            "VECTOR encryption_public_key_sec1_hex {}",
            hex::encode(enc_pub)
        );
    }
}
