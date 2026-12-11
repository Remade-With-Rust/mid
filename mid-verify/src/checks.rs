//! The four cryptographic checks per ADR 0005 Decision 1.
//!
//! Each check is a pure function isolated from the others — easier to
//! reason about, easier to test in isolation. The orchestrator in
//! [`crate::verify`] runs them in order; if any fails, verification
//! short-circuits.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use mid_issuer::canonical;
use mid_issuer::{EmbeddedRosterChainEntry, MidJwtPayload, VerificationMethod};
use p256::ecdsa::Signature;
use sha2::{Digest, Sha256};

use crate::error::VerifyError;
use crate::keys::{
    key_bytes_from_did, key_bytes_from_multibase, point_for_did, point_for_vm,
    pubkey_from_multibase,
};

/// Roster signatures this process has already verified.
///
/// A relying party verifies the same identity's genesis roster and chain
/// entries on EVERY sign-in: they ride inside every token, unchanged until a
/// device is added or removed. Each is a full ECDSA verification -- by far
/// the largest cost of `verify_mid_response` -- so a person signing in five
/// times paid for the same proofs five times.
///
/// **Why remembering is sound.** ECDSA verification is a pure function of
/// three inputs: the signer's key, the 32-byte message hash, and the 64-byte
/// signature. An entry here is exactly those three, byte for byte (the key as
/// the SEC1 bytes it was decoded from), written only AFTER the signature
/// verified. So an entry admits precisely the inputs that already passed, and
/// any change -- one bit of the roster (the hash moves), of the signature, or
/// of the key -- misses and is verified in full. Nothing about trust is
/// cached: which key must sign (the DID, the prior roster) is still decided by
/// the checks around this, on every call. Only roster signatures are kept;
/// the JWS signature is new on every token and is never looked up.
///
/// Bounded: at [`CAP`] entries the set is cleared and refills, so an
/// adversary minting identities can cost memory up to the cap and time no
/// worse than before this existed.
mod verified {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    /// Signer key (SEC1 compressed) | message hash | signature (r | s).
    pub(super) type Entry = [u8; 33 + 32 + 64];
    const CAP: usize = 4096;

    fn set() -> &'static Mutex<HashSet<Entry>> {
        static SET: OnceLock<Mutex<HashSet<Entry>>> = OnceLock::new();
        SET.get_or_init(Default::default)
    }

    /// The entry for these inputs, or `None` when the signature is not even
    /// 64 bytes of base64url (then the full check reports it).
    pub(super) fn entry(key: &[u8; 33], prehash: &[u8; 32], sig_b64: &str) -> Option<Entry> {
        let mut sig = [0u8; 66];
        match URL_SAFE_NO_PAD.decode_slice(sig_b64, &mut sig) {
            Ok(64) => {}
            _ => return None,
        }
        let mut e = [0u8; 33 + 32 + 64];
        e[..33].copy_from_slice(key);
        e[33..65].copy_from_slice(prehash);
        e[65..].copy_from_slice(&sig[..64]);
        Some(e)
    }

    pub(super) fn verified_before(e: &Entry) -> bool {
        set().lock().map(|s| s.contains(e)).unwrap_or(false)
    }

    /// Record a signature that has just verified. Call only after success.
    pub(super) fn remember(e: Entry) {
        if let Ok(mut s) = set().lock() {
            if s.len() >= CAP {
                s.clear();
            }
            s.insert(e);
        }
    }
}

/// Decode a base64url-encoded ECDSA P-256 signature into the
/// `p256::ecdsa::Signature` type used by `verify_prehash`.
fn decode_signature(b64: &str) -> Result<Signature, VerifyError> {
    let bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|source| VerifyError::Base64Decode {
        segment: "signature",
        source,
    })?;
    signature_from_raw(&bytes)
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
pub fn genesis_verified_hash(payload: &MidJwtPayload) -> Result<[u8; 32], VerifyError> {
    // The DID's iss claim encodes the genesis pubkey.
    let genesis_key = key_bytes_from_did(&payload.iss)?;

    // The signed bytes are the domain-separated canonical form (excludes
    // the signature field itself).
    let canonical_bytes = canonical::genesis_canonical_bytes(&payload.embedded_genesis_roster);
    let prehash: [u8; 32] = Sha256::digest(&canonical_bytes).into();

    let sig_b64 = &payload.embedded_genesis_roster.self_signed_by_genesis_key;
    let seen = verified::entry(&genesis_key, &prehash, sig_b64);
    if seen.as_ref().is_some_and(verified::verified_before) {
        return Ok(prehash);
    }
    let genesis_pubkey = point_for_did(&genesis_key, &payload.iss)?;
    let signature = decode_signature(sig_b64)?;

    mata_ecdsa::verify_prehash(&genesis_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::GenesisSignatureInvalid)?;
    if let Some(e) = seen {
        verified::remember(e);
    }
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
    let mut prior_vms: &[VerificationMethod] =
        &payload.embedded_genesis_roster.verification_methods;
    let mut prior_version: u64 = payload.embedded_genesis_roster.version;

    for entry in &payload.embedded_roster_chain {
        // Every entry is a roster of this identity: a link that names another DID
        // has no business in its history.
        if entry.did != payload.iss {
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
    let signer_id = format!("{}#{}", entry.did, entry.signer_kid);
    let signer_vm = prior_vms
        .iter()
        .find(|vm| vm.id == signer_id)
        .ok_or_else(|| VerifyError::ChainSignerNotInPriorRoster {
            entry_version: entry.version,
            signer_kid: entry.signer_kid.clone(),
        })?;

    // 3. Decode the signer's pubkey and verify the signature (or find that
    //    exactly this key, message and signature verified before).
    let signer_key = key_bytes_from_multibase(&signer_vm.public_key_multibase, &signer_vm.id)?;
    let canonical_bytes = canonical::chain_entry_canonical_bytes(entry);
    let prehash: [u8; 32] = Sha256::digest(&canonical_bytes).into();
    let sig_b64 = &entry.signed_by_signer_in_prior_roster;
    let seen = verified::entry(&signer_key, &prehash, sig_b64);
    if seen.as_ref().is_some_and(verified::verified_before) {
        return Ok(prehash);
    }
    let signer_pubkey = point_for_vm(&signer_key, &signer_vm.id)?;
    let signature = decode_signature(sig_b64)?;

    mata_ecdsa::verify_prehash(&signer_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::ChainSignatureInvalid { entry_version: entry.version })?;
    if let Some(e) = seen {
        verified::remember(e);
    }
    Ok(prehash)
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
    let current_pubkey = pubkey_from_multibase(&current_vm.public_key_multibase, &current_vm.id)?;

    let prehash: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
    let signature_bytes =
        URL_SAFE_NO_PAD.decode(signature_b64).map_err(|source| VerifyError::Base64Decode {
            segment: "signature",
            source,
        })?;
    let signature = signature_from_raw(&signature_bytes)?;

    mata_ecdsa::verify_prehash(&current_pubkey, &prehash, &signature)
        .map_err(|_| VerifyError::JwtSignatureInvalid)
}

// ─── Shape: parse the JWS into (header_b64, payload_b64, signature_b64) ────

/// Decompose a JWS compact-form string into its three base64url-encoded
/// segments. Returns the bytes of the decoded header + payload alongside
/// the still-encoded signing_input + signature_b64 (the latter two are
/// needed verbatim for check 4).
pub fn split_jws(jwt: &str) -> Result<JwsParts<'_>, VerifyError> {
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

    let header_bytes = URL_SAFE_NO_PAD.decode(header_b64).map_err(|source| {
        VerifyError::Base64Decode { segment: "header", source }
    })?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|source| {
        VerifyError::Base64Decode { segment: "payload", source }
    })?;

    Ok(JwsParts {
        header_bytes,
        payload_bytes,
        signing_input,
        signature_b64,
    })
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
