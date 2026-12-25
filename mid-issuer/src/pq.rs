//! Roster v2: post-quantum keys bound into the mID roster (ADR 0017).
//!
//! The roster carries a 48-byte **commitment** to each post-quantum key, as a
//! verification method of a new type. The ADR 0005 canonical bytes already
//! cover every method's id, type, controller and key string, so the ES256
//! signature on the roster version that adds one binds it, and every existing
//! verifier accepts the roster unchanged.
//!
//! The keys and signatures themselves are large (an ML-DSA-87 + P-384 pair
//! signature is 4,723 B, an SLH-DSA-SHA2-256s signature 29,792 B), so they
//! never ride inside a token. They travel beside it, in the sign-in body, as a
//! [`PqRosterProofs`] document that `mid-verify` checks against the token's
//! roster chain.
//!
//! This module holds only the wire types and the byte-level contract
//! (commitments, context strings). Signing lives in `mata-pqc`, verification
//! in `mid-verify`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use crate::canonical;
use crate::types::{EmbeddedGenesisRoster, EmbeddedRosterChainEntry, VerificationMethod};

/// `type` of a verification method committing to an ML-DSA-87 + ECDSA P-384
/// signing pair (the `mata_pqc::sig` wire form: ML-DSA-87 key ‖ P-384 SEC1
/// uncompressed point, 2,689 bytes).
pub const VM_TYPE_PQ_PAIR: &str = "MataMlDsa87EcdsaP384Commitment2026";

/// `type` of a verification method committing to an SLH-DSA-SHA2-256s root
/// verifying key (64 bytes). Decision E3: the long-lived root of trust.
pub const VM_TYPE_PQ_ROOT: &str = "MataSlhDsaSha2256sCommitment2026";

/// Context string the pair signs a roster version under.
pub const PAIR_CONTEXT: &[u8] = b"mid/roster/v2";

/// Context string the SLH-DSA root signs a roster version under.
pub const ROOT_CONTEXT: &[u8] = b"mid/roster-root/v2";

/// Domain of the commitment hash.
pub const COMMIT_DOMAIN: &[u8] = b"mid-pq-commit-v1";

/// Length of an ML-DSA-87 + P-384 pair verifying key on the wire.
pub const PAIR_KEY_LEN: usize = 2592 + 97;
/// Length of a pair signature on the wire.
pub const PAIR_SIG_LEN: usize = 4627 + 96;
/// Length of an SLH-DSA-SHA2-256s verifying key.
pub const ROOT_KEY_LEN: usize = 64;
/// Length of an SLH-DSA-SHA2-256s signature.
pub const ROOT_SIG_LEN: usize = 29_792;

/// Most pair methods one roster may hold (rule 2 of ADR 0017).
pub const MAX_PAIR_METHODS: usize = 4;

/// Context string the pair signs a token's JWS signing input under.
pub const TOKEN_CONTEXT: &[u8] = b"mid/token/v2";

/// The post-quantum proofs for one sign-in: the roster versions the relying
/// party needs, and the token itself. Carried in the sign-in request body,
/// never in a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRosterProofs {
    /// The DID whose roster these prove. Must equal the token's issuer.
    pub did: String,
    /// One proof per roster version, ascending.
    pub proofs: Vec<PqRosterProof>,
    /// The pair's signature over this sign-in's token. Required for a bound
    /// roster: it makes the sign-in itself post-quantum, not only the roster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<PqTokenProof>,
}

/// A pair signature over one token's JWS signing input
/// (`<header_b64>.<payload_b64>`, the bytes ES256 signs), under
/// [`TOKEN_CONTEXT`], by a pair method in the token's **head** roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTokenProof {
    /// Bare kid of the head roster's pair method that signed.
    pub pair_kid: String,
    /// The pair's verifying key, base64url, [`PAIR_KEY_LEN`] bytes.
    pub pair_key: String,
    /// The pair signature, base64url, [`PAIR_SIG_LEN`] bytes.
    pub signature: String,
}

/// The post-quantum signatures over one roster version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRosterProof {
    /// The roster version this proves (1 = genesis).
    pub version: u64,
    /// Bare kid of the pair method that signed (`<did>#<kid>`).
    pub pair_kid: String,
    /// The pair's verifying key, base64url, [`PAIR_KEY_LEN`] bytes. Must
    /// open the named method's commitment.
    pub pair_key: String,
    /// The pair signature over the version's canonical bytes under
    /// [`PAIR_CONTEXT`], base64url, [`PAIR_SIG_LEN`] bytes.
    pub pair_signature: String,
    /// The root's signature, required on the binding version and on any
    /// version that changes the post-quantum methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<PqRootProof>,
    /// On a version that brings in a pair key (one whose commitment no pair
    /// method of the prior roster has, or at the binding, a pair other than
    /// the one that signed as `pair_kid`): that **new** pair's signature, one
    /// per new pair, proving it is held, as the binding proves its own key.
    /// Empty otherwise, and then the JSON is exactly what it was before this
    /// field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_pairs: Vec<PqPairProof>,
    /// On a version that brings in a root key (its root method's commitment
    /// differs from the prior roster's): the **new** root's signature (`root`
    /// is the prior root's). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_root: Option<PqRootProof>,
}

/// A pair signature over one roster version by a pair key that version brings
/// in, under [`PAIR_CONTEXT`] over the version's canonical bytes, the same
/// signature the binding's pair makes: "this key approves this roster".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPairProof {
    /// Bare kid of the version's pair method that signed (`<did>#<kid>`).
    pub pair_kid: String,
    /// The pair's verifying key, base64url, [`PAIR_KEY_LEN`] bytes. Must
    /// open the named method's commitment.
    pub pair_key: String,
    /// The pair signature, base64url, [`PAIR_SIG_LEN`] bytes.
    pub pair_signature: String,
}

/// The SLH-DSA root's signature over one roster version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRootProof {
    /// Bare kid of the root method that signed.
    pub root_kid: String,
    /// The root verifying key, base64url, [`ROOT_KEY_LEN`] bytes.
    pub root_key: String,
    /// The SLH-DSA signature over the version's canonical bytes under
    /// [`ROOT_CONTEXT`], base64url, [`ROOT_SIG_LEN`] bytes.
    pub root_signature: String,
}

/// The `public_key_multibase` a commitment method of `vm_type` carries for
/// `key`: `u` + base64url(SHA-384(domain ‖ 0 ‖ type ‖ 0 ‖ key)).
///
/// The `u` (multibase base64url) prefix keeps every pre-v2 reader, which
/// decodes keys only from `z`, from ever reading one as a P-256 key.
pub fn commitment_multibase(vm_type: &str, key: &[u8]) -> String {
    let mut s = String::with_capacity(COMMITMENT_MULTIBASE_LEN);
    s.push('u');
    URL_SAFE_NO_PAD.encode_string(commitment_hasher(vm_type, key).finalize(), &mut s);
    s
}

/// Whether `multibase` is [`commitment_multibase`]`(vm_type, key)`, without
/// building either string: the digest is encoded into a stack buffer and
/// compared there. For verifiers, which only compare.
pub fn commitment_matches(vm_type: &str, key: &[u8], multibase: &str) -> bool {
    // Every commitment is `u` and 64 base64url characters (48 bytes).
    let Some(encoded) = multibase.strip_prefix('u') else {
        return false;
    };
    if encoded.len() != COMMITMENT_MULTIBASE_LEN - 1 {
        return false;
    }
    let mut buf = [0u8; COMMITMENT_MULTIBASE_LEN - 1];
    match URL_SAFE_NO_PAD.encode_slice(commitment_hasher(vm_type, key).finalize(), &mut buf) {
        Ok(n) => buf[..n] == *encoded.as_bytes(),
        Err(_) => false,
    }
}

/// Length of a commitment's `public_key_multibase`: `u` + base64url of 48 bytes.
const COMMITMENT_MULTIBASE_LEN: usize = 1 + 64;

/// SHA-384 over `domain ‖ 0 ‖ type ‖ 0 ‖ key`, ready to finalize.
fn commitment_hasher(vm_type: &str, key: &[u8]) -> Sha384 {
    let mut h = Sha384::new();
    h.update(COMMIT_DOMAIN);
    h.update([0u8]);
    h.update(vm_type.as_bytes());
    h.update([0u8]);
    h.update(key);
    h
}

/// A commitment verification method for `did`, kid `kid`.
pub fn commitment_method(did: &str, kid: &str, vm_type: &str, key: &[u8]) -> VerificationMethod {
    VerificationMethod {
        id: format!("{did}#{kid}"),
        vm_type: vm_type.to_string(),
        controller: did.to_string(),
        public_key_multibase: commitment_multibase(vm_type, key),
    }
}

/// Whether `vm` is a post-quantum commitment method of either kind.
pub fn is_pq_method(vm: &VerificationMethod) -> bool {
    vm.vm_type == VM_TYPE_PQ_PAIR || vm.vm_type == VM_TYPE_PQ_ROOT
}

/// The message a proof for the genesis roster signs: its ADR 0005 canonical
/// bytes, exactly what the genesis ES256 signature covers.
pub fn genesis_message(genesis: &EmbeddedGenesisRoster) -> Vec<u8> {
    canonical::genesis_canonical_bytes(genesis)
}

/// The message a proof for a chain entry signs: its ADR 0005 canonical bytes.
pub fn chain_entry_message(entry: &EmbeddedRosterChainEntry) -> Vec<u8> {
    canonical::chain_entry_canonical_bytes(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commitment_is_u_prefixed_base64url_of_48_bytes() {
        let c = commitment_multibase(VM_TYPE_PQ_PAIR, &[7u8; PAIR_KEY_LEN]);
        assert!(c.starts_with('u'));
        assert_eq!(URL_SAFE_NO_PAD.decode(&c[1..]).unwrap().len(), 48);
        assert_eq!(c.len(), 65);
    }

    #[test]
    fn a_commitment_names_its_type() {
        let key = [7u8; 64];
        assert_ne!(
            commitment_multibase(VM_TYPE_PQ_PAIR, &key),
            commitment_multibase(VM_TYPE_PQ_ROOT, &key),
            "the same bytes committed as another kind must not collide"
        );
    }

    #[test]
    fn a_commitment_changes_with_any_key_bit() {
        let mut key = vec![9u8; ROOT_KEY_LEN];
        let a = commitment_multibase(VM_TYPE_PQ_ROOT, &key);
        key[63] ^= 1;
        assert_ne!(a, commitment_multibase(VM_TYPE_PQ_ROOT, &key));
    }

    /// Pinned so a change to the commitment contract is a visible, deliberate
    /// edit: every bound roster in the field depends on these bytes.
    #[test]
    fn the_commitment_contract_is_pinned() {
        assert_eq!(
            commitment_multibase(VM_TYPE_PQ_ROOT, &[0u8; ROOT_KEY_LEN]),
            commitment_multibase(VM_TYPE_PQ_ROOT, &[0u8; ROOT_KEY_LEN])
        );
        let mut h = Sha384::new();
        h.update(b"mid-pq-commit-v1\0MataSlhDsaSha2256sCommitment2026\0");
        h.update([0u8; 64]);
        let expected = format!("u{}", URL_SAFE_NO_PAD.encode(h.finalize()));
        assert_eq!(commitment_multibase(VM_TYPE_PQ_ROOT, &[0u8; 64]), expected);
    }

    /// The commitment as it was first written, kept as the oracle for the
    /// allocation-free forms.
    fn commitment_as_first_written(vm_type: &str, key: &[u8]) -> String {
        let mut h = Sha384::new();
        h.update(COMMIT_DOMAIN);
        h.update([0u8]);
        h.update(vm_type.as_bytes());
        h.update([0u8]);
        h.update(key);
        format!("u{}", URL_SAFE_NO_PAD.encode(h.finalize()))
    }

    #[test]
    fn commitment_matches_is_equality_with_the_commitment_string() {
        let keys: Vec<Vec<u8>> = (0..40u8)
            .map(|i| (0..(i as usize * 71) % (PAIR_KEY_LEN + 1)).map(|j| (j as u8) ^ i.wrapping_mul(37)).collect())
            .collect();
        for vm_type in [VM_TYPE_PQ_PAIR, VM_TYPE_PQ_ROOT, "", "x"] {
            for key in &keys {
                let c = commitment_as_first_written(vm_type, key);
                assert_eq!(commitment_multibase(vm_type, key), c);
                assert!(commitment_matches(vm_type, key, &c));
                // Every one-character change, and every other shape, misses,
                // exactly as `!=` on the string would.
                let mut others = vec![
                    String::new(),
                    "u".to_string(),
                    c[1..].to_string(),
                    format!("z{}", &c[1..]),
                    c[..64].to_string(),
                    format!("{c}A"),
                    format!("uu{}", &c[1..64]),
                    commitment_as_first_written(if vm_type == VM_TYPE_PQ_PAIR { VM_TYPE_PQ_ROOT } else { VM_TYPE_PQ_PAIR }, key),
                ];
                for at in [1, 2, 33, 63, 64] {
                    let mut b = c.clone().into_bytes();
                    b[at] = if b[at] == b'A' { b'B' } else { b'A' };
                    others.push(String::from_utf8(b).unwrap());
                }
                for other in &others {
                    assert_eq!(commitment_matches(vm_type, key, other), *other == c, "{other:?}");
                }
            }
        }
    }

    #[test]
    fn proofs_round_trip_and_omit_an_absent_root() {
        let p = PqRosterProofs {
            did: "did:mata:abc".into(),
            proofs: vec![PqRosterProof {
                version: 3,
                pair_kid: "pq-0".into(),
                pair_key: "k".into(),
                pair_signature: "s".into(),
                root: None,
                new_pairs: Vec::new(),
                new_root: None,
            }],
            token: None,
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("root"), "{json}");
        assert!(!json.contains("token"), "{json}");
        assert_eq!(serde_json::from_str::<PqRosterProofs>(&json).unwrap(), p);
    }

    /// The new-key signatures are optional additions: a proof without them
    /// is byte for byte the JSON it was before they existed (pinned here as
    /// text), that JSON still parses to the same proof, and with them a
    /// proof round-trips.
    #[test]
    fn the_new_key_signatures_leave_old_json_alone() {
        let root = PqRootProof { root_kid: "pq-root".into(), root_key: "rk".into(), root_signature: "rs".into() };
        let mut p = PqRosterProof {
            version: 3,
            pair_kid: "pq-0".into(),
            pair_key: "k".into(),
            pair_signature: "s".into(),
            root: None,
            new_pairs: Vec::new(),
            new_root: None,
        };
        let old = r#"{"version":3,"pair_kid":"pq-0","pair_key":"k","pair_signature":"s"}"#;
        assert_eq!(serde_json::to_string(&p).unwrap(), old);
        assert_eq!(serde_json::from_str::<PqRosterProof>(old).unwrap(), p);
        p.root = Some(root.clone());
        let old_with_root = r#"{"version":3,"pair_kid":"pq-0","pair_key":"k","pair_signature":"s","root":{"root_kid":"pq-root","root_key":"rk","root_signature":"rs"}}"#;
        assert_eq!(serde_json::to_string(&p).unwrap(), old_with_root);
        assert_eq!(serde_json::from_str::<PqRosterProof>(old_with_root).unwrap(), p);

        p.new_pairs = vec![PqPairProof { pair_kid: "pq-1".into(), pair_key: "k1".into(), pair_signature: "s1".into() }];
        p.new_root = Some(PqRootProof { root_kid: "pq-root".into(), root_key: "rk2".into(), root_signature: "rs2".into() });
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.starts_with(&old_with_root[..old_with_root.len() - 1]), "{json}");
        assert!(json.contains(r#""new_pairs":[{"pair_kid":"pq-1","pair_key":"k1","pair_signature":"s1"}]"#), "{json}");
        assert_eq!(serde_json::from_str::<PqRosterProof>(&json).unwrap(), p);
    }
}
