//! [`RosterEntry`] — one device's roster slot.
//! [`RosterUpdate`] — a signed mutation of a DID's roster.

use crate::{b64, did, VerifyError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hard upper bound on roster size per
/// [did_document_v2.md §"Roster size limits"](../../../docs/kms/did_document_v2.md).
pub const ROSTER_HARD_CAP: usize = 64;

/// Maximum tolerated clock skew on `signed_at` (seconds).
pub const ROSTER_SIGNED_AT_TOLERANCE_SECS: u64 = 300;

/// The longest a length-prefixed field of the signed bytes may be. Its prefix
/// is two bytes, so a longer field would wrap the prefix (65,536 bytes is
/// written as 0) and the signed bytes would stop naming one envelope: two
/// different envelopes could share a digest, and so a signature.
///
/// Real fields are far shorter: device ids are uuids (36 bytes), labels are
/// host or device names (a DNS name is at most 253 bytes), DIDs at most 57.
/// The cap is the prefix's own limit rather than a smaller policy number,
/// because every update re-sends the whole roster: a smaller cap would wedge
/// a DID whose stored roster already held a longer label.
pub(crate) const MAX_PREFIXED_LEN: usize = u16::MAX as usize;

/// One device's slot in a DID's roster.
///
/// Wire format per [envelope_spec.md §"RosterUpdate"](../../../docs/kms/envelope_spec.md):
///
/// ```json
/// {
///   "device_id": "<string>",
///   "pubkey": "<base64url, 32 bytes>",
///   "added_at": 1716580000,
///   "label": "Tim's MacBook Pro"
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    /// Stable identifier used in `SignedAssertion.device_id` lookups.
    pub device_id: String,
    /// 65-byte SEC1-uncompressed ECDSA P-256 public key
    /// (`0x04 || x[32] || y[32]`). The signature on a `SignedAssertion`
    /// from this device verifies under this key.
    #[serde(with = "b64")]
    pub pubkey: Vec<u8>,
    /// When this entry was added to the roster (Unix seconds, UTC).
    pub added_at: u64,
    /// Human label (e.g., "Tim's MacBook Pro"). Not used for verification.
    pub label: String,
}

impl RosterEntry {
    /// Expected pubkey length (ECDSA P-256 SEC1-uncompressed = 65 bytes).
    pub const PUBKEY_LEN: usize = 65;
}

/// A signed mutation of a DID's roster.
///
/// Wire format per [envelope_spec.md §"RosterUpdate"](../../../docs/kms/envelope_spec.md):
///
/// ```json
/// {
///   "envelope_version": 1,
///   "envelope_type": "roster_update",
///   "did": "did:mata:<base58-pubkey>",
///   "prior_version": 7,
///   "new_version": 8,
///   "new_roster": [ ... ],
///   "signed_at": 1716583200,
///   "signer_device_id": "<string>",
///   "signature": "<base64url, 64 bytes Ed25519>"
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterUpdate {
    /// Envelope version. Always [`RosterUpdate::CURRENT_VERSION`] in v1.
    pub envelope_version: u8,
    /// Discriminant. Always `"roster_update"`.
    pub envelope_type: String,
    /// The DID being updated.
    pub did: String,
    /// Must equal the current `roster_version` in `kms_did_documents`.
    pub prior_version: u64,
    /// Must equal `prior_version + 1`.
    pub new_version: u64,
    /// The complete new roster after the update. Adds, removes, and renames
    /// are all expressed by listing/omitting entries.
    pub new_roster: Vec<RosterEntry>,
    /// Update timestamp (Unix seconds, UTC).
    pub signed_at: u64,
    /// Must be present in the *prior* roster.
    pub signer_device_id: String,
    /// 64-byte ECDSA P-256 signature (raw `r || s`) over `canonical_bytes()`,
    /// via prehash mode (signs the SHA-256 digest produced by
    /// `canonical_bytes()` directly).
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

impl RosterUpdate {
    /// Discriminant value for `envelope_type`.
    pub const TYPE: &'static str = "roster_update";

    /// Current envelope version.
    pub const CURRENT_VERSION: u8 = 1;

    /// Expected signature length (ECDSA P-256 raw `r || s` = 64 bytes).
    pub const SIGNATURE_LEN: usize = 64;

    /// Bytes covered by the signature.
    ///
    /// Per [envelope_spec.md](../../../docs/kms/envelope_spec.md):
    ///
    /// ```text
    /// sha256(
    ///   "kms-roster-v1\n" ||
    ///   envelope_version (1 byte) ||
    ///   len(did) (2 bytes, BE) || did_utf8 ||
    ///   prior_version (8 bytes, BE) ||
    ///   new_version (8 bytes, BE) ||
    ///   signed_at (8 bytes, BE) ||
    ///   len(signer_device_id) (2 bytes, BE) || signer_device_id_utf8 ||
    ///   roster_count (2 bytes, BE) ||
    ///   for each entry (sorted by device_id ascending):
    ///     len(device_id) (2 bytes, BE) || device_id_utf8 ||
    ///     pubkey (65 bytes, SEC1 uncompressed) ||
    ///     added_at (8 bytes, BE) ||
    ///     len(label) (2 bytes, BE) || label_utf8
    /// )
    /// ```
    ///
    /// Returns the 32-byte SHA-256 digest.
    pub fn canonical_bytes(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kms-roster-v1\n");
        self.write_body(&mut h);
        h.finalize().into()
    }

    /// Everything [`Self::canonical_bytes`] hashes after its domain line. Roster
    /// v2 ([`crate::RosterUpdateV2`]) hashes the same body under its own domain,
    /// then its post-quantum keys.
    pub(crate) fn write_body(&self, h: &mut Sha256) {
        h.update([self.envelope_version]);
        write_lp(h, self.did.as_bytes());
        h.update(self.prior_version.to_be_bytes());
        h.update(self.new_version.to_be_bytes());
        h.update(self.signed_at.to_be_bytes());
        write_lp(h, self.signer_device_id.as_bytes());

        // Sort entries by device_id ascending so on-wire order is irrelevant.
        let mut sorted: Vec<&RosterEntry> = self.new_roster.iter().collect();
        sorted.sort_by(|a, b| a.device_id.cmp(&b.device_id));

        let count = sorted.len() as u16;
        h.update(count.to_be_bytes());
        for entry in sorted {
            write_lp(h, entry.device_id.as_bytes());
            // pubkey: no length prefix per spec (fixed 65 bytes SEC1).
            h.update(&entry.pubkey);
            h.update(entry.added_at.to_be_bytes());
            write_lp(h, entry.label.as_bytes());
        }
    }

    /// Shape-only validation. Verifier adds:
    /// - signature verification under the signer's prior-roster pubkey,
    /// - `signed_at` freshness check (`abs(now - signed_at) <= 300s`),
    /// - signer-membership check against the prior roster.
    pub fn validate(&self) -> Result<(), VerifyError> {
        self.validate_as(Self::CURRENT_VERSION)
    }

    /// [`Self::validate`] for an envelope of `version` (1 here, 2 inside a
    /// [`crate::RosterUpdateV2`]). Every other rule is the same.
    pub(crate) fn validate_as(&self, version: u8) -> Result<(), VerifyError> {
        if self.envelope_version != version {
            return Err(VerifyError::UnknownEnvelopeVersion);
        }
        if self.envelope_type != Self::TYPE {
            return Err(VerifyError::WrongEnvelopeType);
        }
        if !did::is_valid_did(&self.did) {
            return Err(VerifyError::MalformedDid);
        }
        // Checked: `prior_version + 1` overflowed on u64::MAX (a panic where
        // overflow is checked, and in release a wrap that let prior u64::MAX
        // with new 0 pass). No version follows u64::MAX.
        if self.prior_version.checked_add(1) != Some(self.new_version) {
            return Err(VerifyError::NonMonotonicVersion);
        }
        if self.new_roster.is_empty() {
            return Err(VerifyError::EmptyRoster);
        }
        if self.new_roster.len() > ROSTER_HARD_CAP {
            return Err(VerifyError::MalformedEnvelope);
        }
        if self.signature.len() != Self::SIGNATURE_LEN {
            return Err(VerifyError::MalformedEnvelope);
        }
        if self.signer_device_id.is_empty() {
            return Err(VerifyError::MalformedEnvelope);
        }
        for entry in &self.new_roster {
            if entry.pubkey.len() != RosterEntry::PUBKEY_LEN {
                return Err(VerifyError::MalformedEnvelope);
            }
            if entry.device_id.is_empty() {
                return Err(VerifyError::MalformedEnvelope);
            }
        }
        // Every field the signed bytes length-prefix must fit its two-byte
        // prefix (see MAX_PREFIXED_LEN). The DID is already at most 57 bytes.
        let too_long = |s: &str| s.len() > MAX_PREFIXED_LEN;
        if too_long(&self.signer_device_id)
            || self
                .new_roster
                .iter()
                .any(|e| too_long(&e.device_id) || too_long(&e.label))
        {
            return Err(VerifyError::MalformedEnvelope);
        }
        // Each device id at most once. A repeated id left the second entry's
        // key dead (a lookup by device id finds the first), and the signed
        // bytes, which sort entries by device id, kept the two in wire
        // order, so the same roster sent in two orders had two digests. At
        // most ROSTER_HARD_CAP ids, checked above.
        let mut ids: Vec<&str> = self.new_roster.iter().map(|e| e.device_id.as_str()).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(VerifyError::MalformedEnvelope);
        }
        Ok(())
    }
}

fn write_lp(h: &mut Sha256, bytes: &[u8]) {
    let len = bytes.len() as u16;
    h.update(len.to_be_bytes());
    h.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(device_id: &str) -> RosterEntry {
        // 65-byte SEC1 uncompressed P-256 pubkey: 0x04 || x[32] || y[32].
        // Tests use dummy bytes; signature-validity isn't checked at the
        // type-validation level, only at the verifier level.
        let mut pubkey = vec![0x04];
        pubkey.extend(vec![0x42; 64]);
        RosterEntry {
            device_id: device_id.into(),
            pubkey,
            added_at: 1_716_580_000,
            label: format!("label for {}", device_id),
        }
    }

    fn sample() -> RosterUpdate {
        RosterUpdate {
            envelope_version: 1,
            envelope_type: RosterUpdate::TYPE.into(),
            did: "did:mata:123456789ABCDEFGHJKLMNPQRSTUVWXYZ".into(),
            prior_version: 7,
            new_version: 8,
            new_roster: vec![sample_entry("dev-a"), sample_entry("dev-b")],
            signed_at: 1_716_583_200,
            signer_device_id: "dev-a".into(),
            signature: vec![0u8; 64],
        }
    }

    #[test]
    fn roundtrip_json() {
        let upd = sample();
        let json = serde_json::to_string(&upd).unwrap();
        let decoded: RosterUpdate = serde_json::from_str(&json).unwrap();
        assert_eq!(upd, decoded);
    }

    #[test]
    fn validates_well_formed() {
        assert!(sample().validate().is_ok());
    }

    #[test]
    fn rejects_non_monotonic_version() {
        let mut u = sample();
        u.new_version = u.prior_version + 2;
        assert_eq!(u.validate(), Err(VerifyError::NonMonotonicVersion));
    }

    /// Body JSON can claim any prior version. At u64::MAX the old
    /// `prior_version + 1` panicked with "attempt to add with overflow"
    /// where overflow is checked (tests, debug servers), and in release
    /// wrapped to 0, so prior u64::MAX with new 0 passed this check.
    #[test]
    fn rejects_a_version_after_the_last_without_overflowing() {
        for new_version in [0, 1, u64::MAX - 1, u64::MAX] {
            let mut u = sample();
            u.prior_version = u64::MAX;
            u.new_version = new_version;
            assert_eq!(u.validate(), Err(VerifyError::NonMonotonicVersion), "new {new_version}");
        }
        let mut u = sample();
        u.prior_version = u64::MAX - 1;
        u.new_version = u64::MAX;
        assert!(u.validate().is_ok(), "the last step up is still a step up");
    }

    #[test]
    fn rejects_empty_roster() {
        let mut u = sample();
        u.new_roster = vec![];
        assert_eq!(u.validate(), Err(VerifyError::EmptyRoster));
    }

    #[test]
    fn rejects_oversized_roster() {
        let mut u = sample();
        u.new_roster = (0..(ROSTER_HARD_CAP + 1))
            .map(|i| sample_entry(&format!("dev-{}", i)))
            .collect();
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope));
    }

    /// Each length-prefixed field may be 65,535 bytes (the prefix's limit)
    /// and no more.
    #[test]
    fn rejects_a_field_longer_than_its_length_prefix() {
        let long = "a".repeat(MAX_PREFIXED_LEN + 1);
        let longest = "a".repeat(MAX_PREFIXED_LEN);

        let mut u = sample();
        u.new_roster[1].label = longest.clone();
        assert_eq!(u.validate(), Ok(()));
        u.new_roster[1].label = long.clone();
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope), "label");

        let mut u = sample();
        u.new_roster[1].device_id = longest.clone();
        assert_eq!(u.validate(), Ok(()));
        u.new_roster[1].device_id = long.clone();
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope), "device_id");

        let mut u = sample();
        u.signer_device_id = longest;
        assert_eq!(u.validate(), Ok(()));
        u.signer_device_id = long;
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope), "signer_device_id");
    }

    /// Why: with a field of 65,536 bytes or more the two-byte prefix wraps,
    /// and two different envelopes hash to one digest. Here envelope A's
    /// signer_device_id is "dev-a" plus 65,536 surplus bytes (its prefix
    /// reads 5), and those surplus bytes are, byte for byte, envelope B's
    /// roster count and three entries, whose last label ends with A's own
    /// count and entry. One signature would cover both. B is a well-formed
    /// envelope and still validates; A is now refused (it validated before).
    #[test]
    fn a_wrapped_length_prefix_would_let_two_envelopes_share_a_digest() {
        // An entry's bytes exactly as write_body hashes them.
        fn entry_bytes(e: &RosterEntry) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend((e.device_id.len() as u16).to_be_bytes());
            out.extend(e.device_id.as_bytes());
            out.extend(&e.pubkey);
            out.extend(e.added_at.to_be_bytes());
            out.extend((e.label.len() as u16).to_be_bytes());
            out.extend(e.label.as_bytes());
            out
        }
        // Every byte below is ASCII (key 0x04 0x42.., time 0x66501020,
        // lengths whose two bytes are under 0x80), so byte runs can sit
        // inside String fields.
        let entry = |id: &str, label: String| {
            let mut pubkey = vec![0x04];
            pubkey.extend(vec![0x42; 64]);
            RosterEntry { device_id: id.into(), pubkey, added_at: 0x6650_1020, label }
        };

        let a_entry = entry("dev-a", "x".into());
        let mut tail_a = 1u16.to_be_bytes().to_vec();
        tail_a.extend(entry_bytes(&a_entry));

        // B's three entries take 2 + 3 * 78 bytes plus their labels, and
        // must fill the 65,536 surplus bytes and then A's tail.
        let l1 = "p".repeat(0x7F00);
        let l2 = "q".repeat(0x7E00);
        let l3_len = 65_536 + tail_a.len() - 2 - 3 * 78 - l1.len() - l2.len();
        let mut l3 = "r".repeat(l3_len - tail_a.len());
        l3.push_str(std::str::from_utf8(&tail_a).unwrap());
        let b_roster = vec![entry("a", l1), entry("b", l2), entry("c", l3)];

        let mut surplus = 3u16.to_be_bytes().to_vec();
        for e in &b_roster {
            surplus.extend(entry_bytes(e));
        }
        assert!(surplus.ends_with(&tail_a));
        surplus.truncate(surplus.len() - tail_a.len());
        assert_eq!(surplus.len(), 65_536);

        let mut b = sample();
        b.signer_device_id = "dev-a".into();
        b.new_roster = b_roster;
        let mut a = sample();
        a.signer_device_id = format!("dev-a{}", std::str::from_utf8(&surplus).unwrap());
        a.new_roster = vec![a_entry];

        assert_ne!(a, b);
        assert_eq!(a.canonical_bytes(), b.canonical_bytes(), "one digest for two envelopes");
        assert_eq!(b.validate(), Ok(()));
        assert_eq!(a.validate(), Err(VerifyError::MalformedEnvelope));
    }

    /// A device id listed twice is refused. It validated before, and then
    /// the second key could never sign (the roster lookup takes the first),
    /// and the "order independent" signed bytes were not: the two entries
    /// hash in wire order.
    #[test]
    fn rejects_a_device_id_listed_twice() {
        let mut u = sample();
        let mut twin = sample_entry("dev-a");
        twin.pubkey[1] = 0x43;
        twin.label = "a second key for dev-a".into();
        u.new_roster.push(twin);
        let mut swapped = u.clone();
        let n = swapped.new_roster.len();
        swapped.new_roster.swap(0, n - 1);
        assert_ne!(u.canonical_bytes(), swapped.canonical_bytes(), "order mattered for twins");
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope));
        assert_eq!(swapped.validate(), Err(VerifyError::MalformedEnvelope));

        // Ids that differ only in case or by a suffix are different ids.
        let mut u = sample();
        u.new_roster.push(sample_entry("DEV-A"));
        u.new_roster.push(sample_entry("dev-a2"));
        assert_eq!(u.validate(), Ok(()));
    }

    #[test]
    fn rejects_bad_pubkey_length() {
        let mut u = sample();
        u.new_roster[0].pubkey = vec![0u8; 32]; // wrong: was Ed25519-shaped
        assert_eq!(u.validate(), Err(VerifyError::MalformedEnvelope));
    }

    /// The v1 signing bytes, pinned against an independent implementation of
    /// envelope_spec.md (Python hashlib, 12 December 2026). Every roster in the
    /// registry was signed over these bytes: they must never move.
    #[test]
    fn v1_canonical_bytes_are_pinned_to_the_spec() {
        let digest: String = sample().canonical_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, "77db0f4936d02492851b3dc3255f1e90b82602dfb3f0cee07d3dfaf0fd39add7");
    }

    #[test]
    fn canonical_bytes_are_deterministic() {
        let u = sample();
        assert_eq!(u.canonical_bytes(), u.canonical_bytes());
    }

    #[test]
    fn canonical_bytes_are_order_independent_within_new_roster() {
        let mut u1 = sample();
        let mut u2 = sample();
        u2.new_roster.reverse();
        assert_eq!(u1.canonical_bytes(), u2.canonical_bytes());

        // Sanity: the reversed input is observably different in struct form.
        assert_ne!(u1.new_roster, u2.new_roster);
        let _ = &mut u1;
    }

    #[test]
    fn canonical_bytes_change_when_any_field_changes() {
        let baseline = sample().canonical_bytes();

        let mut u = sample();
        u.did = "did:mata:abcdefghijkmnpqrstuvwxyzABCDEFGH".into();
        assert_ne!(u.canonical_bytes(), baseline, "did");

        let mut u = sample();
        u.prior_version += 1;
        u.new_version += 1;
        assert_ne!(u.canonical_bytes(), baseline, "version");

        let mut u = sample();
        u.signed_at += 1;
        assert_ne!(u.canonical_bytes(), baseline, "signed_at");

        let mut u = sample();
        u.signer_device_id = "dev-b".into();
        assert_ne!(u.canonical_bytes(), baseline, "signer_device_id");

        let mut u = sample();
        u.new_roster[0].pubkey[0] ^= 0x01;
        assert_ne!(u.canonical_bytes(), baseline, "pubkey");

        let mut u = sample();
        u.new_roster[0].label = "different label".into();
        assert_ne!(u.canonical_bytes(), baseline, "label");

        let mut u = sample();
        u.new_roster[0].added_at += 1;
        assert_ne!(u.canonical_bytes(), baseline, "added_at");
    }

    #[test]
    fn nonce_and_roster_canonical_bytes_use_distinct_domain_separators() {
        // A RosterUpdate's canonical_bytes prefixes with "kms-roster-v1\n";
        // a NonceEnvelope's with "kms-nonce-v1\n". A forged RosterUpdate
        // crafted to match a NonceEnvelope's other fields still produces a
        // different SHA-256 because the prefix differs.
        use crate::NonceEnvelope;

        let nonce = NonceEnvelope {
            envelope_version: 1,
            envelope_type: NonceEnvelope::TYPE.into(),
            nonce: vec![0x11; 32],
            did: "did:mata:123456789ABCDEFGHJKLMNPQRSTUVWXYZ".into(),
            audience: "kms-banking".into(),
            purpose: "get_accounts".into(),
            issued_at: 1_716_583_200,
            expires_at: 1_716_583_230,
            issuer: "kms-banking-proxy".into(),
        };

        let roster = sample();

        assert_ne!(
            nonce.canonical_bytes(),
            roster.canonical_bytes(),
            "domain separator must prevent cross-envelope signature reuse"
        );
    }
}
