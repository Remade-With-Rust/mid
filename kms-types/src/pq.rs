//! Roster v2 for the KMS control plane: post-quantum keys bound into a DID's
//! registry roster (ADR 0017 §5).
//!
//! The control-plane roster lives in one place, the registry, which is both
//! the only writer and the anchor every verifier resolves against. So unlike
//! the mID roster (which rides inside tokens and carries only commitments),
//! a v2 envelope names the post-quantum public keys themselves, the registry
//! stores them beside the document, and the registry holds the ratchet: once
//! a DID has keys, only v2 envelopes signed by them change its roster.
//!
//! A [`RosterUpdateV2`] is a v1 [`RosterUpdate`] at `envelope_version: 2`
//! (flattened, so the JSON is the v1 envelope plus two fields), with:
//! - `pq`: the DID's post-quantum keys **after** this update;
//! - `pq_proof`: the post-quantum signatures over [`RosterUpdateV2::canonical_bytes`].
//!
//! Its ES256 `signature` covers the v2 canonical bytes, so the ES256 signer
//! (a device in the prior roster) authorises the keys, exactly as it
//! authorises a device. The proof rules (verified by `kms-verifier`):
//! - **Binding** (the DID has no keys yet): the pair in `pq` signs (proof of
//!   possession) and the root in `pq` signs.
//! - **Later updates**: the pair the registry already holds signs; if `pq`
//!   changes the keys, the root the registry already holds signs too.
//! - **A rotation** (later update that changes the keys) also proves the new
//!   keys are held, as the binding does: the new pair signs if the pair
//!   changes, the new root if the root changes (`new_pair_signature`,
//!   `new_root_signature`). There is no unbind, so a rotation to a key nobody
//!   holds would lock the DID's roster for good.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{b64, RosterUpdate, VerifyError};

/// Length of an ML-DSA-87 + ECDSA P-384 pair verifying key (the
/// `mata_pqc::sig` wire form).
pub const PQ_PAIR_KEY_LEN: usize = 2592 + 97;
/// Length of a pair signature.
pub const PQ_PAIR_SIG_LEN: usize = 4627 + 96;
/// Length of an SLH-DSA-SHA2-256s verifying key.
pub const PQ_ROOT_KEY_LEN: usize = 64;
/// Length of an SLH-DSA-SHA2-256s signature.
pub const PQ_ROOT_SIG_LEN: usize = 29_792;

/// Context string the pair signs a v2 roster envelope under.
pub const PQ_ROSTER_PAIR_CONTEXT: &[u8] = b"kms/roster/v2";
/// Context string the root signs a v2 roster envelope under.
pub const PQ_ROSTER_ROOT_CONTEXT: &[u8] = b"kms/roster-root/v2";

/// A DID's post-quantum public keys, as the registry stores them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKeys {
    /// ML-DSA-87 + P-384 pair verifying key, base64url, [`PQ_PAIR_KEY_LEN`] bytes.
    #[serde(with = "b64")]
    pub pair_key: Vec<u8>,
    /// SLH-DSA-SHA2-256s root verifying key, base64url, [`PQ_ROOT_KEY_LEN`] bytes.
    #[serde(with = "b64")]
    pub root_key: Vec<u8>,
}

impl PqKeys {
    fn validate(&self) -> Result<(), VerifyError> {
        if self.pair_key.len() != PQ_PAIR_KEY_LEN || self.root_key.len() != PQ_ROOT_KEY_LEN {
            return Err(VerifyError::MalformedEnvelope);
        }
        Ok(())
    }
}

/// The post-quantum signatures over a v2 envelope's canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRosterProof {
    /// Pair signature under [`PQ_ROSTER_PAIR_CONTEXT`], [`PQ_PAIR_SIG_LEN`] bytes.
    #[serde(with = "b64")]
    pub pair_signature: Vec<u8>,
    /// Root signature under [`PQ_ROSTER_ROOT_CONTEXT`], [`PQ_ROOT_SIG_LEN`]
    /// bytes. Required at the binding and whenever the keys change.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub root_signature: Option<Vec<u8>>,
    /// At a rotation that changes the pair: the **new** pair's signature
    /// under [`PQ_ROSTER_PAIR_CONTEXT`], [`PQ_PAIR_SIG_LEN`] bytes, proving
    /// the new pair is held (`pair_signature` is the held pair's). Absent
    /// otherwise, and then the JSON is exactly what it was before this field.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub new_pair_signature: Option<Vec<u8>>,
    /// At a rotation that changes the root: the **new** root's signature
    /// under [`PQ_ROSTER_ROOT_CONTEXT`], [`PQ_ROOT_SIG_LEN`] bytes
    /// (`root_signature` is the held root's). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub new_root_signature: Option<Vec<u8>>,
}

/// A v2 roster envelope: the v1 envelope (at `envelope_version: 2`) plus the
/// DID's post-quantum keys and their proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterUpdateV2 {
    /// The v1 fields, unchanged but for `envelope_version`, which is 2. Its
    /// `signature` (ES256) covers [`Self::canonical_bytes`].
    #[serde(flatten)]
    pub update: RosterUpdate,
    /// The DID's post-quantum keys after this update.
    pub pq: PqKeys,
    /// The post-quantum signatures over [`Self::canonical_bytes`].
    pub pq_proof: PqRosterProof,
}

impl RosterUpdateV2 {
    /// The `envelope_version` of a v2 envelope.
    pub const VERSION: u8 = 2;

    /// The bytes both the ES256 signature and the post-quantum proof sign:
    ///
    /// ```text
    /// sha256(
    ///   "kms-roster-v2\n" ||
    ///   <the v1 body, exactly as RosterUpdate::canonical_bytes hashes it after its domain line> ||
    ///   len(pair_key) (2 bytes, BE) || pair_key ||
    ///   len(root_key) (2 bytes, BE) || root_key
    /// )
    /// ```
    ///
    /// The domain line differs from v1's, so a v1 signature never verifies as
    /// a v2 one or the reverse.
    pub fn canonical_bytes(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kms-roster-v2\n");
        self.update.write_body(&mut h);
        h.update((self.pq.pair_key.len() as u16).to_be_bytes());
        h.update(&self.pq.pair_key);
        h.update((self.pq.root_key.len() as u16).to_be_bytes());
        h.update(&self.pq.root_key);
        h.finalize().into()
    }

    /// Shape only: the v1 rules at version 2, key and signature lengths. The
    /// verifier checks the signatures and the rules against the stored keys.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.update.validate_as(Self::VERSION)?;
        self.pq.validate()?;
        if self.pq_proof.pair_signature.len() != PQ_PAIR_SIG_LEN {
            return Err(VerifyError::MalformedEnvelope);
        }
        if self.pq_proof.root_signature.as_ref().is_some_and(|s| s.len() != PQ_ROOT_SIG_LEN) {
            return Err(VerifyError::MalformedEnvelope);
        }
        if self.pq_proof.new_pair_signature.as_ref().is_some_and(|s| s.len() != PQ_PAIR_SIG_LEN) {
            return Err(VerifyError::MalformedEnvelope);
        }
        if self.pq_proof.new_root_signature.as_ref().is_some_and(|s| s.len() != PQ_ROOT_SIG_LEN) {
            return Err(VerifyError::MalformedEnvelope);
        }
        Ok(())
    }
}

/// The envelope version a roster-update body declares, read without parsing
/// the rest, so an endpoint can route v1 and v2 bodies. `None` when the body
/// is not a JSON object with a numeric `envelope_version`.
pub fn envelope_version_of(body: &[u8]) -> Option<u8> {
    #[derive(Deserialize)]
    struct V {
        envelope_version: u8,
    }
    serde_json::from_slice::<V>(body).ok().map(|v| v.envelope_version)
}

mod opt_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::b64;

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => b64::serialize_slice(bytes, s),
            None => s.serialize_none(),
        }
    }

    /// Decoded straight from the deserializer's text (see [`b64`]), with the
    /// decode error raised after `Option::deserialize` returns, where it was
    /// raised when the text was first copied into a `String`.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let text: Option<b64::Decoded> = Option::deserialize(d)?;
        text.map(|t| t.0.map_err(serde::de::Error::custom)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RosterEntry;

    fn v1() -> RosterUpdate {
        let mut pubkey = vec![0x04];
        pubkey.extend(vec![0x42; 64]);
        RosterUpdate {
            envelope_version: 2,
            envelope_type: RosterUpdate::TYPE.into(),
            did: "did:mata:123456789ABCDEFGHJKLMNPQRSTUVWXYZ".into(),
            prior_version: 7,
            new_version: 8,
            new_roster: vec![RosterEntry {
                device_id: "dev-a".into(),
                pubkey,
                added_at: 1_716_580_000,
                label: "laptop".into(),
            }],
            signed_at: 1_716_583_200,
            signer_device_id: "dev-a".into(),
            signature: vec![1u8; 64],
        }
    }

    fn sample() -> RosterUpdateV2 {
        RosterUpdateV2 {
            update: v1(),
            pq: PqKeys { pair_key: vec![7u8; PQ_PAIR_KEY_LEN], root_key: vec![9u8; PQ_ROOT_KEY_LEN] },
            pq_proof: PqRosterProof {
                pair_signature: vec![3u8; PQ_PAIR_SIG_LEN],
                root_signature: None,
                new_pair_signature: None,
                new_root_signature: None,
            },
        }
    }

    /// The rotation fields are optional additions: an envelope without them
    /// is the same JSON as before they existed (no new keys, and the old
    /// shape parses), and with them it round-trips and is length-checked.
    #[test]
    fn the_rotation_signatures_are_optional_and_leave_old_json_alone() {
        let json = serde_json::to_value(sample()).unwrap();
        let proof = json["pq_proof"].as_object().unwrap();
        assert_eq!(proof.keys().map(String::as_str).collect::<Vec<_>>(), ["pair_signature"]);
        let pair = json["pq_proof"]["pair_signature"].clone();
        let old_shape = serde_json::json!({ "pair_signature": pair });
        let parsed: PqRosterProof = serde_json::from_value(old_shape).unwrap();
        assert_eq!(parsed, sample().pq_proof);

        let mut s = sample();
        s.pq_proof.new_pair_signature = Some(vec![4u8; PQ_PAIR_SIG_LEN]);
        s.pq_proof.new_root_signature = Some(vec![6u8; PQ_ROOT_SIG_LEN]);
        assert!(s.validate().is_ok());
        let back: RosterUpdateV2 = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        assert_eq!(s.canonical_bytes(), sample().canonical_bytes(), "the proof is not what it signs");

        let mut bad = s.clone();
        bad.pq_proof.new_pair_signature.as_mut().unwrap().pop();
        assert_eq!(bad.validate(), Err(VerifyError::MalformedEnvelope));
        let mut bad = s;
        bad.pq_proof.new_root_signature = Some(vec![0u8; 10]);
        assert_eq!(bad.validate(), Err(VerifyError::MalformedEnvelope));
    }

    #[test]
    fn a_v2_envelope_is_the_v1_json_plus_two_fields() {
        let json = serde_json::to_value(sample()).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj["envelope_version"], 2);
        assert!(obj.contains_key("new_roster") && obj.contains_key("pq") && obj.contains_key("pq_proof"));
        assert!(!obj["pq_proof"].as_object().unwrap().contains_key("root_signature"));
        let back: RosterUpdateV2 = serde_json::from_value(json).unwrap();
        assert_eq!(back, sample());
        assert_eq!(envelope_version_of(&serde_json::to_vec(&sample()).unwrap()), Some(2));
        assert_eq!(envelope_version_of(b"not json"), None);
    }

    #[test]
    fn a_v2_envelope_validates_only_at_version_2_with_right_lengths() {
        assert!(sample().validate().is_ok());
        let mut s = sample();
        s.update.envelope_version = 1;
        assert_eq!(s.validate(), Err(VerifyError::UnknownEnvelopeVersion));
        let mut s = sample();
        s.pq.pair_key.pop();
        assert_eq!(s.validate(), Err(VerifyError::MalformedEnvelope));
        let mut s = sample();
        s.pq_proof.root_signature = Some(vec![0u8; 10]);
        assert_eq!(s.validate(), Err(VerifyError::MalformedEnvelope));
        // A v1 envelope is not mistaken for v2, nor v2 for v1.
        assert_eq!(v1().validate(), Err(VerifyError::UnknownEnvelopeVersion));
    }

    #[test]
    fn the_v2_signing_bytes_cover_the_keys_and_differ_from_v1() {
        let base = sample().canonical_bytes();
        let mut s = sample();
        s.pq.pair_key[100] ^= 1;
        assert_ne!(s.canonical_bytes(), base, "pair key");
        let mut s = sample();
        s.pq.root_key[0] ^= 1;
        assert_ne!(s.canonical_bytes(), base, "root key");
        let mut s = sample();
        s.update.new_roster[0].label = "renamed".into();
        assert_ne!(s.canonical_bytes(), base, "v1 body");
        // The proof is not part of what it signs.
        let mut s = sample();
        s.pq_proof.pair_signature[0] ^= 1;
        assert_eq!(s.canonical_bytes(), base);
        // Same body under the v1 domain is a different digest.
        let mut as_v1 = v1();
        as_v1.envelope_version = 2;
        assert_ne!(as_v1.canonical_bytes(), base);
    }

    /// The optional field adapter as it was: `Option<String>`, then decode.
    mod old_opt_b64 {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(bytes) => s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            let text: Option<String> = Option::deserialize(d)?;
            text.map(|t| URL_SAFE_NO_PAD.decode(t).map_err(serde::de::Error::custom)).transpose()
        }
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "P")]
    struct NewOpt {
        a: u8,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "super::opt_b64")]
        r: Option<Vec<u8>>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "P")]
    struct OldOpt {
        a: u8,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "old_opt_b64")]
        r: Option<Vec<u8>>,
    }

    /// The optional base64 field reads and writes exactly as before: same
    /// values, same JSON, same error text (position included).
    #[test]
    fn optional_field_matches_the_option_string_adapter() {
        let values = [
            "\"\"", "\"AQID\"", "\"A\"", "\"AA==\"", "\"+/\"", "null", "5", "[]", "{}", "true",
            "\"\\u0041Q\"", "\"unterminated",
        ];
        for val in values {
            for json in [
                format!("{{\"a\":1,\"r\":{val}}}"),
                format!("{{\"r\":{val} \n ,\"a\":1}}"),
                format!("{{ \"a\" : 1 , \"r\" : {val}   }}"),
                format!("[1,{val}]"),
            ] {
                let n: Result<NewOpt, _> = serde_json::from_str(&json);
                let o: Result<OldOpt, _> = serde_json::from_str(&json);
                match (n, o) {
                    (Ok(n), Ok(o)) => assert_eq!((n.a, n.r), (o.a, o.r), "{json}"),
                    (Err(n), Err(o)) => assert_eq!(n.to_string(), o.to_string(), "{json}"),
                    (n, o) => panic!("{json}: new {n:?}, old {o:?}"),
                }
            }
        }
        for r in [None, Some(Vec::new()), Some(vec![1u8; 70]), Some(vec![2u8; 30_000])] {
            let new = NewOpt { a: 3, r: r.clone() };
            let old = OldOpt { a: 3, r };
            assert_eq!(serde_json::to_string(&new).unwrap(), serde_json::to_string(&old).unwrap());
        }
        // The real envelope round-trips with a root signature present.
        let mut s = sample();
        s.pq_proof.root_signature = Some(vec![5u8; PQ_ROOT_SIG_LEN]);
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<RosterUpdateV2>(&json).unwrap(), s);
    }
}
