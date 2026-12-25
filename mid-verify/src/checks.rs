//! The four cryptographic checks per ADR 0005 Decision 1.
//!
//! Each check is a pure function isolated from the others — easier to
//! reason about, easier to test in isolation. The orchestrator in
//! [`crate::verify`] runs them in order; if any fails, verification
//! short-circuits.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use mid_issuer::{EmbeddedGenesisRoster, EmbeddedRosterChainEntry, MidJwtPayload, VerificationMethod};
use p256::ecdsa::Signature;
use sha2::{Digest, Sha256};

use crate::error::VerifyError;
use crate::keys::{key_bytes_from_did, key_bytes_from_multibase, point_for_did, point_for_vm};

/// Roster signatures this process has already verified.
///
/// A relying party verifies the same identity's genesis roster and chain
/// entries on EVERY sign-in: they ride inside every token, unchanged until a
/// device is added or removed. Each is a full ECDSA verification -- by far
/// the largest cost of `verify_mid_response` -- so a person signing in five
/// times paid for the same proofs five times.
///
/// **Why remembering is sound.** A roster signature check is a pure function
/// of three inputs: the canonical bytes that were signed, the signer's key,
/// and the signature. An entry here is exactly those three, byte for byte
/// (the key as the SEC1 bytes it was decoded from, the signature as the
/// base64url text it arrived as), written only AFTER the signature verified,
/// and it keeps the SHA-256 of those canonical bytes, the hash the check
/// answers with. So an entry admits precisely the inputs that already passed,
/// a hit answers with the hash hashing would give, and any change -- one bit
/// of the roster, of the signature, or of the key -- misses and is verified
/// (and hashed) in full. Nothing about trust is cached: which key must sign
/// (the DID, the prior roster) is still decided by the checks around this, on
/// every call. Only roster signatures are kept; the JWS signature is new on
/// every token and is never looked up.
///
/// Bounded by bytes, since a roster has no size limit: past [`CAP_BYTES`]
/// the set is cleared and refills, and an entry larger than that is never
/// kept. An adversary minting identities can cost memory up to the cap and
/// time no worse than before this existed.
mod verified {
    use std::collections::HashMap;
    use std::hash::{Hash, Hasher};
    use std::sync::{Mutex, OnceLock};

    use mid_issuer::canonical;
    use mid_issuer::{EmbeddedGenesisRoster, EmbeddedRosterChainEntry};

    const CAP_BYTES: usize = 4 << 20;
    /// What one entry costs beyond its buffer: the entry itself, the hash it
    /// maps to and the table's own slot, rounded up.
    const OVERHEAD: usize = std::mem::size_of::<Entry>() + 32 + 16;

    /// The canonical bytes, then the signer key (SEC1 compressed, 33 bytes),
    /// then the signature text, in one buffer. `canonical_len` says where the
    /// canonical bytes end, so the three parts are recovered exactly and two
    /// different triples are never the same entry.
    pub(super) struct Entry {
        bytes: Vec<u8>,
        canonical_len: usize,
    }

    impl Entry {
        /// The entry for these inputs, built in the canonical bytes' own buffer.
        pub(super) fn new(mut canonical: Vec<u8>, key: &[u8; 33], sig_b64: &str) -> Entry {
            let canonical_len = canonical.len();
            canonical.reserve_exact(key.len() + sig_b64.len());
            canonical.extend_from_slice(key);
            canonical.extend_from_slice(sig_b64.as_bytes());
            Entry { bytes: canonical, canonical_len }
        }

        /// The entry for a genesis roster, its canonical bytes written into a
        /// buffer sized for the whole entry, so it is allocated once.
        pub(super) fn genesis(genesis: &EmbeddedGenesisRoster, key: &[u8; 33], sig_b64: &str) -> Entry {
            let mut bytes =
                Vec::with_capacity(canonical::genesis_canonical_len(genesis) + key.len() + sig_b64.len());
            canonical::genesis_canonical_bytes_into(genesis, &mut bytes);
            Entry::new(bytes, key, sig_b64)
        }

        /// [`Entry::genesis`] for a chain entry.
        pub(super) fn chain_entry(entry: &EmbeddedRosterChainEntry, key: &[u8; 33], sig_b64: &str) -> Entry {
            let mut bytes =
                Vec::with_capacity(canonical::chain_entry_canonical_len(entry) + key.len() + sig_b64.len());
            canonical::chain_entry_canonical_bytes_into(entry, &mut bytes);
            Entry::new(bytes, key, sig_b64)
        }

        /// The canonical bytes the signature covers.
        pub(super) fn canonical(&self) -> &[u8] {
            &self.bytes[..self.canonical_len]
        }

        fn cost(&self) -> usize {
            self.bytes.capacity() + OVERHEAD
        }
    }

    impl PartialEq for Entry {
        fn eq(&self, other: &Self) -> bool {
            self.canonical_len == other.canonical_len && self.bytes == other.bytes
        }
    }

    impl Eq for Entry {}

    /// Hashes the key and the signature only; equality still compares every
    /// byte. Equal entries have equal tails, so equal entries hash alike. The
    /// canonical bytes add nothing to the spread: one key and one signature
    /// verify for at most two message hashes, so the set never holds more
    /// than two entries that share a tail, and the table's hasher is keyed
    /// per process as before.
    impl Hash for Entry {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.bytes[self.canonical_len..].hash(state);
        }
    }

    #[derive(Default)]
    struct Remembered {
        map: HashMap<Entry, [u8; 32]>,
        bytes: usize,
    }

    impl Remembered {
        fn get(&self, e: &Entry) -> Option<[u8; 32]> {
            self.map.get(e).copied()
        }

        fn insert(&mut self, e: Entry, prehash: [u8; 32], cap: usize) {
            let cost = e.cost();
            if cost > cap {
                return;
            }
            if self.bytes + cost > cap {
                self.map.clear();
                self.bytes = 0;
            }
            if self.map.insert(e, prehash).is_none() {
                self.bytes += cost;
            }
        }
    }

    fn set() -> &'static Mutex<Remembered> {
        static SET: OnceLock<Mutex<Remembered>> = OnceLock::new();
        SET.get_or_init(Default::default)
    }

    /// The hash of the canonical bytes, when exactly these inputs verified
    /// before.
    pub(super) fn verified_before(e: &Entry) -> Option<[u8; 32]> {
        set().lock().ok().and_then(|s| s.get(e))
    }

    /// Record a signature that has just verified, with the hash of its
    /// canonical bytes. Call only after success.
    pub(super) fn remember(e: Entry, prehash: [u8; 32]) {
        if let Ok(mut s) = set().lock() {
            s.insert(e, prehash, CAP_BYTES);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn entry(canonical: &[u8], key_byte: u8, sig: &str) -> Entry {
            Entry::new(canonical.to_vec(), &[key_byte; 33], sig)
        }

        #[test]
        fn an_entry_matches_only_its_own_three_inputs() {
            let mut r = Remembered::default();
            r.insert(entry(b"roster", 2, "sig"), [7; 32], CAP_BYTES);
            assert_eq!(r.get(&entry(b"roster", 2, "sig")), Some([7; 32]));
            assert_eq!(entry(b"roster", 2, "sig").canonical(), b"roster");
            // One part changed, or a byte moved across a boundary between
            // parts: never the remembered entry.
            for other in [
                entry(b"rostex", 2, "sig"),
                entry(b"roster", 3, "sig"),
                entry(b"roster", 2, "sih"),
                entry(b"roste", 2, "sig"),
                entry(b"roster", 2, "si"),
                entry(b"roster\x02", 2, "sig"),
            ] {
                assert_eq!(r.get(&other), None);
            }
            // The same buffer split in another place is another entry.
            let mut bytes = b"roster".to_vec();
            bytes.extend_from_slice(&[2; 33]);
            bytes.extend_from_slice(b"sig");
            let shifted = Entry { bytes, canonical_len: 5 };
            assert_eq!(r.get(&shifted), None);
        }

        /// Built in one buffer: the same entry as from the canonical bytes
        /// alone, allocated once at its exact size.
        #[test]
        fn entries_built_in_place_are_the_same_entries() {
            let vm = |id: &str| mid_issuer::VerificationMethod {
                id: id.into(),
                vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
                controller: "did:mata:abc".into(),
                public_key_multibase: "zFake".into(),
            };
            let genesis = EmbeddedGenesisRoster {
                version: 1,
                did: "did:mata:abc".into(),
                verification_methods: vec![vm("did:mata:abc#a"), vm("did:mata:abc#b")],
                signed_at: 1000,
                self_signed_by_genesis_key: "unused".into(),
            };
            let chain = EmbeddedRosterChainEntry {
                version: 2,
                did: "did:mata:abc".into(),
                verification_methods: vec![vm("did:mata:abc#a")],
                signed_at: 2000,
                signed_by_signer_in_prior_roster: "unused".into(),
                signer_kid: "a".into(),
            };
            let sig = "s".repeat(86);
            let built = Entry::genesis(&genesis, &[2; 33], &sig);
            assert!(built == Entry::new(canonical::genesis_canonical_bytes(&genesis), &[2; 33], &sig));
            assert_eq!(built.canonical(), canonical::genesis_canonical_bytes(&genesis).as_slice());
            assert_eq!(built.bytes.capacity(), built.bytes.len());
            let built = Entry::chain_entry(&chain, &[3; 33], &sig);
            assert!(built == Entry::new(canonical::chain_entry_canonical_bytes(&chain), &[3; 33], &sig));
            assert_eq!(built.canonical(), canonical::chain_entry_canonical_bytes(&chain).as_slice());
            assert_eq!(built.bytes.capacity(), built.bytes.len());
        }

        #[test]
        fn the_set_is_bounded_by_bytes() {
            let one = entry(b"roster", 2, "sig").cost();
            let cap = 3 * one;
            let mut r = Remembered::default();
            for i in 0..3u8 {
                r.insert(entry(&[i; 6], 2, "sig"), [i; 32], cap);
            }
            assert_eq!(r.map.len(), 3);
            assert!(r.bytes <= cap);
            // The fourth does not fit: the set is cleared and holds it alone.
            r.insert(entry(&[9; 6], 2, "sig"), [9; 32], cap);
            assert_eq!(r.map.len(), 1);
            assert_eq!(r.get(&entry(&[9; 6], 2, "sig")), Some([9; 32]));
            assert_eq!(r.bytes, one);
            // Inserting what is already there costs nothing more.
            r.insert(entry(&[9; 6], 2, "sig"), [9; 32], cap);
            assert_eq!(r.bytes, one);
            // An entry larger than the whole cap is never kept.
            r.insert(entry(&[1; 64], 2, "sig"), [1; 32], one);
            assert_eq!(r.get(&entry(&[1; 64], 2, "sig")), None);
            assert_eq!(r.map.len(), 1);
        }
    }
}

/// Decode a base64url-encoded ECDSA P-256 signature into the
/// `p256::ecdsa::Signature` type used by `verify_prehash`.
fn decode_signature(b64: &str) -> Result<Signature, VerifyError> {
    with_decoded(b64, "signature", signature_from_raw)
}

/// Decode a base64url segment and hand the bytes to `f`, decoding onto the
/// stack when the segment is short enough to fit (a signature, a JWS header).
///
/// The heap decode stays the answer for everything else: a segment too long
/// for the buffer, and any segment the stack decode refuses, goes through
/// `decode`, so the bytes `f` sees and every error are the ones it gives.
/// (The stack buffer is at least base64's own size estimate for any input
/// that takes this path, the size `decode` allocates, so a refusal there is
/// a decode error, the same one `decode` reports.)
fn with_decoded<T>(
    b64: &str,
    segment: &'static str,
    f: impl FnOnce(&[u8]) -> Result<T, VerifyError>,
) -> Result<T, VerifyError> {
    const STACK: usize = 66;
    if b64.len() <= STACK / 3 * 4 {
        let mut buf = [0u8; STACK];
        if let Ok(n) = URL_SAFE_NO_PAD.decode_slice(b64, &mut buf) {
            return f(&buf[..n]);
        }
    }
    let bytes =
        URL_SAFE_NO_PAD.decode(b64).map_err(|source| VerifyError::Base64Decode { segment, source })?;
    f(&bytes)
}

/// Build a `Signature` from raw `r || s` bytes, rejecting the degenerate cases.
///
/// The all-zero check is not redundant with `from_slice`: a wallet whose vault
/// is locked, or whose signing call failed, commonly returns 64 zero bytes as a
/// placeholder. Without this, such a placeholder reaches the verifier as an
/// ordinary signature failure instead of the distinguishable condition it is.
fn signature_from_raw(bytes: &[u8]) -> Result<Signature, VerifyError> {
    if bytes.len() != 64 {
        return Err(VerifyError::SignatureWrongLength {
            actual: bytes.len(),
        });
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err(VerifyError::SignatureInvalidScalars);
    }
    Signature::from_slice(bytes).map_err(|_| VerifyError::SignatureInvalidScalars)
}

/// The most chain links a token's roster history may carry.
///
/// A link is one change to an account's device list (a device added or
/// removed). The registry already refuses a published roster past 200 links
/// (`kms_registry::MAX_ROSTER_LINKS`), which is far above any real account,
/// so 512 is never a real history. Every link costs a full ECDSA
/// verification, so without a limit one token could make a verifier check
/// thousands of signatures before its own signature or nonce was looked at.
pub const MAX_CHAIN_LINKS: usize = 512;

/// The most verification methods one roster may list.
///
/// A real account lists a handful of devices, plus, once it is post-quantum
/// bound, at most [`mid_issuer::pq::MAX_PAIR_METHODS`] (4) pair methods and
/// one root method.
pub const MAX_ROSTER_METHODS: usize = 64;

/// Refuse a roster history larger than any real account's:
/// more than [`MAX_CHAIN_LINKS`] chain links, or a roster (the genesis or
/// any link) with more than [`MAX_ROSTER_METHODS`] methods. It only counts,
/// so it runs before any signature is checked.
pub fn check_roster_size(
    genesis: &EmbeddedGenesisRoster,
    chain: &[EmbeddedRosterChainEntry],
) -> Result<(), VerifyError> {
    if chain.len() > MAX_CHAIN_LINKS {
        return Err(VerifyError::RosterTooLarge {
            what: "chain links",
            count: chain.len(),
            max: MAX_CHAIN_LINKS,
        });
    }
    let most = chain
        .iter()
        .map(|entry| entry.verification_methods.len())
        .fold(genesis.verification_methods.len(), usize::max);
    if most > MAX_ROSTER_METHODS {
        return Err(VerifyError::RosterTooLarge {
            what: "verification methods in one roster",
            count: most,
            max: MAX_ROSTER_METHODS,
        });
    }
    Ok(())
}

/// **Check 1.** Verify the genesis roster's self-signature against the
/// public key recoverable from the DID. Proves "this genesis roster was
/// authored by the holder of the genesis key" — and the genesis key is
/// recoverable from the DID itself, so this is a fully self-contained
/// check (no MATA dependency).
pub fn check_genesis_self_signature(payload: &MidJwtPayload) -> Result<(), VerifyError> {
    genesis_verified_hash(payload).map(|_| ())
}

/// [`check_genesis_self_signature`], answering with the hash the signature
/// was checked over -- which is the genesis roster hash the RP anchors on, so
/// [`crate::verify_mid_response`] does not canonicalize and hash it again.
/// Public for verifiers of other tokens over the same roster (`mata-sign`
/// statements), which anchor on the same hash.
///
/// This is the first check a token meets, so it is also where the size of
/// the whole roster history is refused ([`check_roster_size`]), before any
/// signature is checked.
pub fn genesis_verified_hash(payload: &MidJwtPayload) -> Result<[u8; 32], VerifyError> {
    check_roster_size(&payload.embedded_genesis_roster, &payload.embedded_roster_chain)?;
    genesis_verified_hash_parts(&payload.iss, &payload.embedded_genesis_roster)
}

/// [`genesis_verified_hash`] over the two parts of a payload it reads, the
/// `iss` DID and the genesis roster, for a caller that holds them without a
/// token (a store of published rosters) and need not copy them into one.
pub fn genesis_verified_hash_parts(
    iss: &str,
    genesis: &EmbeddedGenesisRoster,
) -> Result<[u8; 32], VerifyError> {
    // The genesis roster is this DID's own, at version 1 (as every chain
    // link must name this DID). Its signature alone does not say so: the
    // holder of the DID's key could sign a genesis naming another DID, or
    // claiming a later version, and the history would read wrongly.
    if genesis.did != iss {
        return Err(VerifyError::GenesisDidMismatch { genesis_did: genesis.did.clone() });
    }
    if genesis.version != 1 {
        return Err(VerifyError::GenesisVersionNotOne { got: genesis.version });
    }

    // The DID's iss claim encodes the genesis pubkey.
    let genesis_key = key_bytes_from_did(iss)?;

    // The signed bytes are the domain-separated canonical form (excludes
    // the signature field itself). They, the key and the signature are the
    // whole input of the check, so exactly those are looked up.
    let sig_b64 = &genesis.self_signed_by_genesis_key;
    let seen = verified::Entry::genesis(genesis, &genesis_key, sig_b64);
    if let Some(prehash) = verified::verified_before(&seen) {
        return Ok(prehash);
    }
    let prehash: [u8; 32] = Sha256::digest(seen.canonical()).into();
    let genesis_pubkey = point_for_did(&genesis_key, iss)?;
    let signature = decode_signature(sig_b64)?;

    mata_ecdsa::verify_prehash_prepared(&genesis_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::GenesisSignatureInvalid)?;
    verified::remember(seen, prehash);
    Ok(prehash)
}

/// **Check 2.** Verify the roster chain — each entry must be signed by
/// a verification method present in the prior entry's roster, and
/// versions must strictly increase. Proves "the current roster
/// legitimately descends from genesis via signer-in-prior-roster
/// signatures."
pub fn check_roster_chain(payload: &MidJwtPayload) -> Result<(), VerifyError> {
    roster_chain_hashes(payload, &mut Vec::new())
}

/// [`check_roster_chain`], pushing `(version, hash)` for each entry as it is
/// verified: the hashes the signatures were checked over are the roster
/// hashes the RP records, so they are kept rather than computed twice.
/// Public for the same reason as [`genesis_verified_hash`].
pub fn roster_chain_hashes(
    payload: &MidJwtPayload,
    out: &mut Vec<(u64, [u8; 32])>,
) -> Result<(), VerifyError> {
    roster_chain_hashes_parts(
        &payload.iss,
        &payload.embedded_genesis_roster,
        &payload.embedded_roster_chain,
        out,
    )
}

/// [`roster_chain_hashes`] over the three parts of a payload it reads, the
/// `iss` DID, the genesis roster and the chain, for the same callers as
/// [`genesis_verified_hash_parts`].
pub fn roster_chain_hashes_parts(
    iss: &str,
    genesis: &EmbeddedGenesisRoster,
    chain: &[EmbeddedRosterChainEntry],
    out: &mut Vec<(u64, [u8; 32])>,
) -> Result<(), VerifyError> {
    // Counted again here for callers that check the chain alone; it only
    // counts, before any signature.
    check_roster_size(genesis, chain)?;
    let mut prior_vms: &[VerificationMethod] = &genesis.verification_methods;
    let mut prior_version: u64 = genesis.version;

    for entry in chain {
        // Every entry is a roster of this identity: a link that names another DID
        // has no business in its history.
        if entry.did != iss {
            return Err(VerifyError::ChainEntryDidMismatch {
                entry_version: entry.version,
                entry_did: entry.did.clone(),
            });
        }
        out.push((entry.version, check_one_chain_entry(entry, prior_vms, prior_version)?));
        prior_vms = &entry.verification_methods;
        prior_version = entry.version;
    }

    Ok(())
}

fn check_one_chain_entry(
    entry: &EmbeddedRosterChainEntry,
    prior_vms: &[VerificationMethod],
    prior_version: u64,
) -> Result<[u8; 32], VerifyError> {
    // 1. Monotonic version
    if entry.version <= prior_version {
        return Err(VerifyError::ChainVersionNotMonotonic {
            entry_version: entry.version,
            prior_version,
        });
    }

    // 2. Find the signer's VM in the prior roster.
    //
    // `signer_kid` is the bare device kid (e.g., "dev-laptop"); the VM
    // ID in the prior roster is `<did>#<kid>`, exactly. (A suffix match
    // would also accept `<anything>#<kid>`.)
    let signer_vm = prior_vms
        .iter()
        .find(|vm| is_did_and_kid(&vm.id, &entry.did, &entry.signer_kid))
        .ok_or_else(|| VerifyError::ChainSignerNotInPriorRoster {
            entry_version: entry.version,
            signer_kid: entry.signer_kid.clone(),
        })?;

    // 3. Decode the signer's pubkey and verify the signature (or find that
    //    exactly this key, message and signature verified before).
    let signer_key = key_bytes_from_multibase(&signer_vm.public_key_multibase, &signer_vm.id)?;
    let sig_b64 = &entry.signed_by_signer_in_prior_roster;
    let seen = verified::Entry::chain_entry(entry, &signer_key, sig_b64);
    if let Some(prehash) = verified::verified_before(&seen) {
        return Ok(prehash);
    }
    let prehash: [u8; 32] = Sha256::digest(seen.canonical()).into();
    let signer_pubkey = point_for_vm(&signer_key, &signer_vm.id)?;
    let signature = decode_signature(sig_b64)?;

    mata_ecdsa::verify_prehash_prepared(&signer_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::ChainSignatureInvalid { entry_version: entry.version })?;
    verified::remember(seen, prehash);
    Ok(prehash)
}

/// `id == format!("{did}#{kid}")`, without building the string: the same
/// length, `did` first, then `#`, then `kid`, compared as bytes.
fn is_did_and_kid(id: &str, did: &str, kid: &str) -> bool {
    let (id, did, kid) = (id.as_bytes(), did.as_bytes(), kid.as_bytes());
    id.len() == did.len() + 1 + kid.len()
        && id.starts_with(did)
        && id[did.len()] == b'#'
        && id.ends_with(kid)
}

/// **Check 3.** Verify the embedded verification method (the device that
/// signed this JWT) is present in the head roster. Proves "this device's
/// key is currently authorized for this DID."
///
/// The head roster is the last entry of the chain, or the genesis roster
/// if the chain is empty.
///
/// The whole method must match, key included, not only its id. Check 4
/// verifies the JWS with the key *the token carries*, and rosters are public
/// (every token embeds its owner's), so an id-only match let anyone copy a
/// roster, keep a rostered device id, put their own key beside it and sign:
/// all four checks passed (found 2026-10-05; test
/// `a_rostered_id_with_a_strangers_key_is_rejected`).
pub fn check_current_vm_in_head(payload: &MidJwtPayload) -> Result<(), VerifyError> {
    let head_vms: &[VerificationMethod] = match payload.embedded_roster_chain.last() {
        Some(head) => &head.verification_methods,
        None => &payload.embedded_genesis_roster.verification_methods,
    };
    let current = &payload.embedded_verification_method;
    let current_id = &current.id;
    let rostered = head_vms.iter().any(|vm| {
        vm.id == current.id
            && vm.public_key_multibase == current.public_key_multibase
            && vm.vm_type == current.vm_type
            && vm.controller == current.controller
    });
    if !rostered {
        return Err(VerifyError::CurrentVmNotInHeadRoster {
            vm_id: current_id.clone(),
        });
    }
    Ok(())
}

/// **Check 4.** Verify the JWS outer signature against the embedded
/// verification method's public key. Standard ES256 verification: SHA-256
/// the `header.payload` signing input, verify the ECDSA signature.
///
/// `signing_input` is the `<header_b64>.<payload_b64>` bytes (no leading
/// or trailing chars). `signature_b64` is the third JWS segment.
pub fn check_jws_signature(
    payload: &MidJwtPayload,
    signing_input: &str,
    signature_b64: &str,
) -> Result<(), VerifyError> {
    let current_vm = &payload.embedded_verification_method;
    // `pubkey_from_multibase`, step for step (the same errors in the same
    // order), keeping the remembered key prepared.
    let current_key = key_bytes_from_multibase(&current_vm.public_key_multibase, &current_vm.id)?;
    let current_pubkey = point_for_vm(&current_key, &current_vm.id)?;

    let prehash: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
    let signature = decode_signature(signature_b64)?;

    mata_ecdsa::verify_prehash_prepared(&current_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::JwtSignatureInvalid)
}

// ─── Shape: parse the JWS into (header_b64, payload_b64, signature_b64) ────

/// Decompose a JWS compact-form string into its three base64url-encoded
/// segments. Returns the bytes of the decoded header + payload alongside
/// the still-encoded signing_input + signature_b64 (the latter two are
/// needed verbatim for check 4).
pub fn split_jws(jwt: &str) -> Result<JwsParts<'_>, VerifyError> {
    let segments = jws_segments(jwt)?;
    let header_bytes = URL_SAFE_NO_PAD.decode(segments.header_b64).map_err(|source| {
        VerifyError::Base64Decode { segment: "header", source }
    })?;
    let payload_bytes = decode_payload(segments.payload_b64)?;

    Ok(JwsParts {
        header_bytes,
        payload_bytes,
        signing_input: segments.signing_input,
        signature_b64: segments.signature_b64,
    })
}

/// [`split_jws`] then [`validate_jws_header`], with the same errors in the
/// same order (shape, header decoding, payload decoding, header contents),
/// for a caller that reads the header only to validate it: a short header is
/// decoded onto the stack rather than into a Vec.
pub fn split_jws_checking_header(jwt: &str) -> Result<CheckedJws<'_>, VerifyError> {
    let segments = jws_segments(jwt)?;
    // Decoding errors first; the header's contents are judged after the payload
    // decoded, where `validate_jws_header` ran after `split_jws`.
    let header = with_decoded(segments.header_b64, "header", |h| Ok(validate_jws_header(h)))?;
    let payload_bytes = decode_payload(segments.payload_b64)?;
    header?;
    Ok(CheckedJws {
        payload_bytes,
        signing_input: segments.signing_input,
        signature_b64: segments.signature_b64,
    })
}

/// The three segments of a compact JWS, still encoded, and the signing input.
struct JwsSegments<'a> {
    header_b64: &'a str,
    payload_b64: &'a str,
    signing_input: &'a str,
    signature_b64: &'a str,
}

fn jws_segments(jwt: &str) -> Result<JwsSegments<'_>, VerifyError> {
    // Three segments, found without collecting them into a Vec; a bad shape
    // is counted only on the way out, so the error says what it always did.
    let shape = || VerifyError::InvalidJwsShape(jwt.split('.').count());
    let (header_b64, rest) = jwt.split_once('.').ok_or_else(shape)?;
    let (payload_b64, signature_b64) = rest.split_once('.').ok_or_else(shape)?;
    if signature_b64.contains('.') {
        return Err(shape());
    }

    // Signing input is what the JWS signature was computed over.
    // Equivalent to &jwt[..jwt.rfind('.').unwrap()].
    let signing_input_end = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &jwt[..signing_input_end];
    Ok(JwsSegments { header_b64, payload_b64, signing_input, signature_b64 })
}

fn decode_payload(payload_b64: &str) -> Result<Vec<u8>, VerifyError> {
    URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|source| VerifyError::Base64Decode { segment: "payload", source })
}

/// Decomposed JWS pieces ready for verification.
pub struct JwsParts<'a> {
    /// Decoded header JSON bytes.
    pub header_bytes: Vec<u8>,
    /// Decoded payload JSON bytes.
    pub payload_bytes: Vec<u8>,
    /// `<header_b64>.<payload_b64>` — the bytes the signature covers.
    pub signing_input: &'a str,
    /// The third JWS segment, still base64url-encoded.
    pub signature_b64: &'a str,
}

/// A JWS whose shape and header [`split_jws_checking_header`] accepted.
pub struct CheckedJws<'a> {
    /// Decoded payload JSON bytes.
    pub payload_bytes: Vec<u8>,
    /// `<header_b64>.<payload_b64>` — the bytes the signature covers.
    pub signing_input: &'a str,
    /// The third JWS segment, still base64url-encoded.
    pub signature_b64: &'a str,
}

/// Validate the JWS header asserts the expected algorithm + type. mID v1
/// requires `alg: ES256` and `typ: JWT` exactly.
pub fn validate_jws_header(header_bytes: &[u8]) -> Result<(), VerifyError> {
    // The two fields, borrowed where they need no unescaping. The header was
    // parsed into a `serde_json::Value` map (every key and value allocated) to
    // read them. Other fields are still ignored; a repeated `alg` or `typ` is
    // now refused rather than resolved last-one-wins.
    #[derive(serde::Deserialize)]
    struct Header<'a> {
        #[serde(borrow)]
        alg: std::borrow::Cow<'a, str>,
        #[serde(borrow)]
        typ: std::borrow::Cow<'a, str>,
    }
    // A derived struct also deserializes from an array, positionally, and
    // `["ES256","JWT"]` is not a header: an object, as the map read required.
    if !header_bytes.trim_ascii_start().starts_with(b"{") {
        return Err(VerifyError::InvalidJwsHeader);
    }
    let header: Header<'_> = serde_json::from_slice(header_bytes).map_err(|_| VerifyError::InvalidJwsHeader)?;
    if header.alg != "ES256" || header.typ != "JWT" {
        return Err(VerifyError::InvalidJwsHeader);
    }
    Ok(())
}

#[cfg(test)]
mod signature_tests {
    use super::*;

    #[test]
    fn a_jws_has_exactly_three_segments() {
        for (jwt, n) in [("abc", 1), ("a.b", 2), ("a.b.c.d", 4), ("....", 5)] {
            assert!(matches!(split_jws(jwt), Err(VerifyError::InvalidJwsShape(got)) if got == n), "{jwt}");
        }
        // e30 is `{}`; the signing input is everything before the last dot.
        let parts = split_jws("e30.e30.c2ln").unwrap();
        assert_eq!((parts.signing_input, parts.signature_b64), ("e30.e30", "c2ln"));
        assert_eq!((parts.header_bytes.as_slice(), parts.payload_bytes.as_slice()), (b"{}".as_slice(), b"{}".as_slice()));
    }

    #[test]
    fn the_header_must_name_es256_and_jwt() {
        for ok in [
            br#"{"alg":"ES256","typ":"JWT"}"#.as_slice(),
            br#"{"typ":"JWT","kid":"x","alg":"ES256"}"#,
            br#"{"alg":"ES256","typ":"JWT"}"#,
        ] {
            assert!(validate_jws_header(ok).is_ok(), "{}", String::from_utf8_lossy(ok));
        }
        for bad in [
            br#"{"alg":"HS256","typ":"JWT"}"#.as_slice(),
            br#"{"alg":"ES256"}"#,
            br#"{"alg":256,"typ":"JWT"}"#,
            br#"["ES256","JWT"]"#,
            br#"not json"#,
        ] {
            assert!(matches!(validate_jws_header(bad), Err(VerifyError::InvalidJwsHeader)), "{}", String::from_utf8_lossy(bad));
        }
    }

    /// The stack decode gives the bytes and the errors the heap decode gives,
    /// on both sides of the stack buffer's size and for refused input.
    #[test]
    fn stack_decoding_matches_heap_decoding() {
        let mut cases: Vec<String> = Vec::new();
        for len in 0..=72usize {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let enc = URL_SAFE_NO_PAD.encode(&bytes);
            cases.push(format!("{enc}!"));
            cases.push(format!("{enc}A"));
            cases.push(format!("{enc}AB"));
            cases.push(format!("{enc}="));
            if let Some(last) = enc.chars().last() {
                // Same length, last character moved: often non-zero trailing bits.
                let mut moved = enc[..enc.len() - 1].to_string();
                moved.push(if last == 'B' { 'C' } else { 'B' });
                cases.push(moved);
            }
            cases.push(enc);
        }
        cases.extend(["", "=", "e30", "e30=", "e31", "+/+/", "-_-_", " e30"].map(String::from));
        for c in &cases {
            let stack = with_decoded(c, "signature", |b| Ok(b.to_vec()));
            let heap = URL_SAFE_NO_PAD
                .decode(c)
                .map_err(|source| VerifyError::Base64Decode { segment: "signature", source });
            assert_eq!(format!("{stack:?}"), format!("{heap:?}"), "{c:?}");
            let old = URL_SAFE_NO_PAD
                .decode(c)
                .map_err(|source| VerifyError::Base64Decode { segment: "signature", source })
                .and_then(|b| signature_from_raw(&b));
            assert_eq!(format!("{:?}", decode_signature(c)), format!("{old:?}"), "{c:?}");
        }
        assert!(cases.iter().any(|c| c.len() == 86 && decode_signature(c).is_ok()), "a real-length signature decodes");
    }

    /// Splitting and checking the header together answers what `split_jws`
    /// then `validate_jws_header` answer, error for error.
    #[test]
    fn split_and_header_check_match_the_two_steps() {
        let e = |s: &[u8]| URL_SAFE_NO_PAD.encode(s);
        let good = e(br#"{"alg":"ES256","typ":"JWT"}"#);
        let long = e(format!(r#"{{"alg":"ES256","typ":"JWT","pad":"{}"}}"#, "x".repeat(60)).as_bytes());
        let mut headers = vec![
            good,
            long.clone(),
            e(br#"{"alg":"HS256","typ":"JWT"}"#),
            e(br#"["ES256","JWT"]"#),
            "e30!".to_string(),
            format!("{long}!"),
            String::new(),
        ];
        for pad in 40..=70 {
            headers.push(e(format!(r#"{{"alg":"ES256","typ":"JWT","p":"{}"}}"#, "y".repeat(pad - 35)).as_bytes()));
        }
        let payloads = [e(b"{}"), "e30!".to_string(), String::new()];
        let mut jwts = vec!["abc".to_string(), "a.b".to_string(), "a.b.c.d".to_string()];
        for h in &headers {
            for p in &payloads {
                jwts.push(format!("{h}.{p}.c2ln"));
            }
        }
        for jwt in &jwts {
            let old = split_jws(jwt).and_then(|parts| {
                validate_jws_header(&parts.header_bytes)?;
                Ok((parts.payload_bytes, parts.signing_input, parts.signature_b64))
            });
            let new = split_jws_checking_header(jwt)
                .map(|parts| (parts.payload_bytes, parts.signing_input, parts.signature_b64));
            assert_eq!(format!("{new:?}"), format!("{old:?}"), "{jwt:?}");
        }
        assert!(jwts.iter().any(|j| split_jws_checking_header(j).is_ok()));
        assert!(headers.iter().any(|h| h.len() > 88), "a header too long for the stack");
    }

    #[test]
    fn signer_id_match_is_exactly_did_hash_kid() {
        let parts = ["", "#", "##", "a", "a#", "#a", "did:mata:abc", "did:mata:abc#", "dev", "dev#x", "é", "é#"];
        let mut ids: Vec<String> = Vec::new();
        for a in parts {
            for b in parts {
                ids.push(format!("{a}#{b}"));
                ids.push(format!("{a}{b}"));
                ids.push(format!("{a}##{b}"));
            }
        }
        for id in &ids {
            for did in parts {
                for kid in parts {
                    assert_eq!(
                        is_did_and_kid(id, did, kid),
                        *id == format!("{did}#{kid}"),
                        "{id:?} {did:?} {kid:?}"
                    );
                }
            }
        }
    }

    /// A wallet with a locked vault, or whose signing call failed, returns 64
    /// zero bytes as a placeholder. That must be rejected as its own condition,
    /// not accepted and left to fail later as an ordinary bad signature.
    #[test]
    fn all_zero_signature_is_rejected() {
        let zeros = [0u8; 64];
        assert!(matches!(
            signature_from_raw(&zeros),
            Err(VerifyError::SignatureInvalidScalars)
        ));
    }

    #[test]
    fn wrong_length_is_reported_as_length_not_scalars() {
        assert!(matches!(
            signature_from_raw(&[1u8; 63]),
            Err(VerifyError::SignatureWrongLength { actual: 63 })
        ));
    }

    /// Guards the boundary: 64 non-zero bytes must not be rejected by the
    /// all-zero check itself. (They may still fail scalar validation, which is
    /// a different error path.)
    #[test]
    fn a_nonzero_64_byte_input_passes_the_zero_check() {
        let mut sig = [0u8; 64];
        sig[0] = 1;
        sig[32] = 1;
        assert!(!matches!(
            signature_from_raw(&sig),
            Err(VerifyError::SignatureWrongLength { .. })
        ));
    }
}
