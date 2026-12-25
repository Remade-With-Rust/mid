//! The pure sign-an-envelope transformation.

use kms_types::{NonceEnvelope, RosterEntry, RosterUpdate, SignedAssertion, VerifyError};

use crate::DeviceSigner;

/// Produce a [`SignedAssertion`] from a [`NonceEnvelope`] using the given
/// signer's M5 key.
///
/// Validates the envelope's shape before signing — a malformed envelope from
/// a hostile server cannot trick the device into producing a signature over
/// garbage.
///
/// The returned assertion's signature is in canonical low-s form (enforced
/// by [`DeviceSigner::sign_prehash`]). The verifier will accept it.
pub fn sign_assertion(
    signer: &dyn DeviceSigner,
    envelope: NonceEnvelope,
) -> Result<SignedAssertion, VerifyError> {
    envelope.validate()?;
    let canonical = envelope.canonical_bytes();
    let signature = signer.sign_prehash(&canonical);
    Ok(SignedAssertion {
        envelope_version: SignedAssertion::CURRENT_VERSION,
        envelope_type: SignedAssertion::TYPE.to_string(),
        nonce_envelope: envelope,
        device_id: signer.device_id().to_string(),
        signature: signature.to_vec(),
    })
}

/// Build and sign a [`RosterUpdate`] using the given signer's M5 key.
///
/// `signer` must be a device currently in the DID's roster (the proxy's
/// `verify_roster_update` will reject otherwise). `prior_version` is the
/// `roster_version` the caller just resolved — on `StaleRosterVersion`
/// failure the caller should re-resolve and retry.
///
/// `signed_at` is in seconds since the Unix epoch. The proxy accepts
/// `|now - signed_at| <= 300s`; callers should stamp it just before
/// posting.
///
/// The returned update's signature is canonical low-s (the verifier
/// rejects high-s). Shape-validates the envelope pre-sign so a buggy
/// caller can't sign garbage.
pub fn sign_roster_update(
    signer: &dyn DeviceSigner,
    did: String,
    prior_version: u64,
    new_roster: Vec<RosterEntry>,
    signed_at: u64,
) -> Result<RosterUpdate, VerifyError> {
    // Stub a zero-signature first so `validate()` accepts the shape
    // (signature length is checked in validate). The real signature
    // overwrites it after canonical_bytes() is computed.
    let new_version = next_version(prior_version)?;
    let mut update = RosterUpdate {
        envelope_version: RosterUpdate::CURRENT_VERSION,
        envelope_type: RosterUpdate::TYPE.to_string(),
        did,
        prior_version,
        new_version,
        new_roster,
        signed_at,
        signer_device_id: signer.device_id().to_string(),
        signature: vec![0u8; RosterUpdate::SIGNATURE_LEN],
    };
    update.validate()?;
    let canonical = update.canonical_bytes();
    let signature = signer.sign_prehash(&canonical);
    update.signature = signature.to_vec();
    Ok(update)
}

/// [`sign_roster_update`] for a v2 envelope (ADR 0017 §5): the ES256 device
/// signature and the post-quantum proof over the same v2 canonical bytes.
///
/// `pq` is the DID's post-quantum keys **after** this update. `prove` makes
/// the proof over the 32-byte canonical digest: the caller signs it with
/// `mata_pqc` (the pair under `kms/roster/v2`, and the root under
/// `kms/roster-root/v2` at the binding or when the keys change). A rotation
/// (the keys change after the binding) is signed by the held pair and root,
/// and also by the new pair (`new_pair_signature`) if the pair changes and
/// the new root (`new_root_signature`) if the root changes, so the registry
/// knows the new keys are held. It lives with the caller because this crate
/// is published and `mata-pqc` is not.
pub fn sign_roster_update_v2(
    signer: &dyn DeviceSigner,
    did: String,
    prior_version: u64,
    new_roster: Vec<RosterEntry>,
    signed_at: u64,
    pq: kms_types::PqKeys,
    prove: impl FnOnce(&[u8; 32]) -> kms_types::PqRosterProof,
) -> Result<kms_types::RosterUpdateV2, VerifyError> {
    let new_version = next_version(prior_version)?;
    let mut v2 = kms_types::RosterUpdateV2 {
        update: RosterUpdate {
            envelope_version: kms_types::RosterUpdateV2::VERSION,
            envelope_type: RosterUpdate::TYPE.to_string(),
            did,
            prior_version,
            new_version,
            new_roster,
            signed_at,
            signer_device_id: signer.device_id().to_string(),
            signature: vec![0u8; RosterUpdate::SIGNATURE_LEN],
        },
        pq,
        pq_proof: kms_types::PqRosterProof {
            pair_signature: vec![0u8; kms_types::PQ_PAIR_SIG_LEN],
            root_signature: None,
            new_pair_signature: None,
            new_root_signature: None,
        },
    };
    v2.validate()?;
    let canonical = v2.canonical_bytes();
    v2.update.signature = signer.sign_prehash(&canonical).to_vec();
    v2.pq_proof = prove(&canonical);
    v2.validate()?;
    Ok(v2)
}

/// The version after `prior_version`, which the caller read from a server.
/// `prior_version + 1` panicked on u64::MAX where overflow is checked, and
/// wrapped to 0 in release (which `validate` then let through as a step up);
/// no version follows u64::MAX, so that is refused as non-monotonic.
fn next_version(prior_version: u64) -> Result<u64, VerifyError> {
    prior_version.checked_add(1).ok_or(VerifyError::NonMonotonicVersion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InMemoryDeviceSigner;

    fn valid_envelope() -> NonceEnvelope {
        NonceEnvelope {
            envelope_version: NonceEnvelope::CURRENT_VERSION,
            envelope_type: NonceEnvelope::TYPE.into(),
            nonce: vec![0xAB; 32],
            did: "did:mata:123456789ABCDEFGHJKLMNPQRSTUVWXY".into(),
            audience: "kms-banking".into(),
            purpose: "get_accounts".into(),
            issued_at: 1_716_583_200,
            expires_at: 1_716_583_230,
            issuer: "kms-banking-proxy".into(),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sign_produces_well_formed_assertion() {
        let signer = InMemoryDeviceSigner::generate("dev-laptop");
        let assertion = sign_assertion(&signer, valid_envelope()).unwrap();
        assert_eq!(assertion.envelope_version, SignedAssertion::CURRENT_VERSION);
        assert_eq!(assertion.envelope_type, SignedAssertion::TYPE);
        assert_eq!(assertion.device_id, "dev-laptop");
        assert_eq!(assertion.signature.len(), SignedAssertion::SIGNATURE_LEN);
        assert_eq!(assertion.nonce_envelope, valid_envelope());
        assertion.validate().unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sign_rejects_invalid_envelope() {
        let signer = InMemoryDeviceSigner::generate("dev-laptop");
        let mut bad = valid_envelope();
        bad.envelope_version = 99;
        let err = sign_assertion(&signer, bad).unwrap_err();
        assert_eq!(err, VerifyError::UnknownEnvelopeVersion);
    }

    /// A resolved document claiming roster version u64::MAX: signing the
    /// next update is refused, where `prior_version + 1` panicked with
    /// "attempt to add with overflow" (tests, debug builds) or wrapped.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_prior_version_of_u64_max_is_refused_not_overflowed() {
        let signer = InMemoryDeviceSigner::generate("dev-laptop");
        let entry = RosterEntry {
            device_id: "dev-laptop".into(),
            pubkey: signer.pubkey_sec1(),
            added_at: 1_716_580_000,
            label: "laptop".into(),
        };
        let did = "did:mata:123456789ABCDEFGHJKLMNPQRSTUVWXY".to_string();
        let err = sign_roster_update(&signer, did.clone(), u64::MAX, vec![entry.clone()], 1_716_583_200)
            .unwrap_err();
        assert_eq!(err, VerifyError::NonMonotonicVersion);
        let err = sign_roster_update_v2(
            &signer,
            did.clone(),
            u64::MAX,
            vec![entry.clone()],
            1_716_583_200,
            kms_types::PqKeys {
                pair_key: vec![7u8; kms_types::PQ_PAIR_KEY_LEN],
                root_key: vec![9u8; kms_types::PQ_ROOT_KEY_LEN],
            },
            |_| panic!("nothing is signed for a refused envelope"),
        )
        .unwrap_err();
        assert_eq!(err, VerifyError::NonMonotonicVersion);
        // The step below it still signs.
        let update = sign_roster_update(&signer, did, u64::MAX - 1, vec![entry], 1_716_583_200).unwrap();
        assert_eq!(update.new_version, u64::MAX);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn signature_is_deterministic_for_rfc6979() {
        // The p256 crate uses RFC 6979 deterministic ECDSA. Same key, same
        // input → same signature. Useful for test vectors.
        let signer = InMemoryDeviceSigner::generate("dev-laptop");
        let env = valid_envelope();
        let a = sign_assertion(&signer, env.clone()).unwrap();
        let b = sign_assertion(&signer, env).unwrap();
        assert_eq!(a.signature, b.signature);
    }
}
