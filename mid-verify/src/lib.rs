//! # `mid-verify` — RP-side mID JWT verifier
//!
//! Phase 0 of the [mID Mission](../../../docs/plans/phase%201%20sso_permissionless_mission.md).
//! Implements the four-step verification from
//! [ADR 0005 Decision 1](../../../docs/adr/0005-mid-protocol-v1-phase-0-spec-lockin.md):
//! given a JWS compact-form mID token and a [`VerifyConfig`], run all
//! cryptographic checks entirely locally and return a [`VerifiedMid`]
//! that captures the user's DID, current roster version, and disclosed
//! claims.
//!
//! ## The four-step verification
//!
//! 1. **Genesis self-signature.** Decode the genesis public key from the
//!    DID's base58 suffix; verify the genesis roster envelope's
//!    `self_signed_by_genesis_key` against it.
//! 2. **Roster chain.** Each chain entry signed by a VM present in the
//!    prior entry's roster; versions strictly monotonic.
//! 3. **Current VM in head.** The device that signed this JWT is in the
//!    head (current) roster.
//! 4. **JWS outer signature.** Standard ES256 verification against the
//!    embedded verification method's public key.
//!
//! ## Zero MATA runtime calls
//!
//! Per ADR 0005, RPs make zero HTTP requests to MATA infrastructure
//! during verification. Every cryptographic input the verifier needs
//! travels inside the JWT itself; everything else is RP-local
//! configuration ([`VerifyConfig`]) or RP-local state (the optional
//! rollback check the RP runs against its own database AFTER calling
//! [`verify_mid_response`]).
//!
//! ## Usage
//!
//! ```ignore
//! use mid_verify::{verify_mid_response, VerifyConfig};
//!
//! let config = VerifyConfig {
//!     expected_audience: "https://acme.com".to_string(),
//!     expected_nonce: my_session_nonce.clone(),
//!     max_iat_skew_secs: 120,
//!     now_unix_secs: current_wall_clock_secs(),
//! };
//!
//! let verified = verify_mid_response(&incoming_jwt, &config)?;
//!
//! // Optional rollback check — look up the highest version this RP has
//! // seen for this DID in its own database, then:
//! let last_seen = db.lookup_last_seen_version(&verified.did).await?;
//! verified.check_rollback(last_seen)?;
//!
//! // Persist user, issue session...
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checks;
mod error;
pub mod keys;
pub mod pq;

pub use error::VerifyError;
pub use mid_issuer::pq::{PqPairProof, PqRootProof, PqRosterProof, PqRosterProofs};
pub use pq::PqRosterStatus;
pub use keys::{did_from_pubkey, multibase_from_pubkey, pubkey_from_did, pubkey_from_multibase};

// Re-export the wire-format types from mid-issuer so RPs only need one
// `cargo add mid-verify` to access everything they need.
pub use mid_issuer::{
    AttestedBy, ClaimValue, EmbeddedGenesisRoster, EmbeddedRosterChainEntry,
    EmbeddedVerificationMethod, MidJwtPayload, VerificationMethod,
};

use std::collections::BTreeMap;

// ─── Public API ────────────────────────────────────────────────────────────

/// Configuration the RP supplies to [`verify_mid_response`].
///
/// All fields are RP-supplied and reflect RP-local policy. The verifier
/// never reaches out to MATA infrastructure to populate any of these.
#[derive(Debug, Clone)]
pub struct VerifyConfig {
    /// The RP's bare origin (e.g. `"https://acme.com"`). Must equal the
    /// JWT's `aud` claim exactly. The wallet sets `aud` from the
    /// `rp_origin` field in the original sign-in request; this check
    /// catches a token issued to one RP being replayed at another.
    pub expected_audience: String,
    /// The single-use nonce the RP issued for this sign-in session. Must
    /// equal the JWT's `nonce` claim exactly. The RP fetches this from
    /// its own per-session store (e.g. the `auth_nonces` table).
    pub expected_nonce: String,
    /// Maximum allowed forward clock skew between the wallet's `iat`
    /// and the verifier's wall clock, in seconds. Tokens with `iat >
    /// now + max_iat_skew_secs` are rejected as "not yet valid"; this
    /// guards against forward-dated tokens. 120s is a reasonable
    /// default.
    pub max_iat_skew_secs: u64,
    /// The verifier's current wall-clock time in Unix seconds. Passed
    /// in by the caller (rather than read here) so the verifier stays a
    /// pure function — testable with fixed clocks, deterministic in
    /// production retries.
    pub now_unix_secs: u64,
}

/// The result of a successful verification. Carries everything an RP
/// needs to upsert a user row, issue a session, and (optionally) run a
/// rollback check.
#[derive(Debug, Clone)]
pub struct VerifiedMid {
    /// The user's DID. Stable across the user's lifetime; the RP's user
    /// table primary key.
    pub did: String,
    /// SHA-256 of the canonical genesis-roster bytes. The RP records
    /// this on first sight as the user's anchor; on subsequent sign-ins
    /// the same DID MUST produce the same `genesis_roster_hash` (the
    /// RP's upsert can guard the invariant).
    pub genesis_roster_hash: [u8; 32],
    /// The head roster's version. Monotonically increases as the user
    /// adds / revokes devices. The RP can record this and reject lower
    /// versions on subsequent sign-ins to defeat stolen-device replay.
    pub current_version: u64,
    /// The claim values the user consented to disclose, exactly as the
    /// wallet asserted them.
    pub claims: BTreeMap<String, ClaimValue>,
    /// The JWT's issued-at, Unix seconds.
    pub iat: u64,
    /// The JWT's expiry, Unix seconds.
    pub exp: u64,
    /// The JWT's audience — equals `config.expected_audience` after
    /// successful verify.
    pub aud: String,
    /// `(version, SHA-256 of its canonical bytes)` for every roster the token
    /// carries, genesis first, head last. An RP records the head's pair and
    /// passes it to [`VerifiedMid::check_continuity`] next time, which is what
    /// catches a history branched off an older roster.
    pub roster_hashes: Vec<(u64, [u8; 32])>,
}

impl VerifiedMid {
    /// Check that the current roster version is at least as new as the
    /// last version the RP has seen for this DID.
    ///
    /// The RP fetches `last_seen_version` from its own per-DID store
    /// (typically a `users.last_seen_roster_version` column). Pass
    /// `None` if this is a DID the RP has never seen — in that case
    /// the check trivially passes and the RP records the current
    /// version as the new high-water mark.
    pub fn check_rollback(&self, last_seen_version: Option<u64>) -> Result<(), VerifyError> {
        match last_seen_version {
            Some(seen) if seen > self.current_version => Err(VerifyError::RollbackDetected {
                current: self.current_version,
                last_seen: seen,
            }),
            _ => Ok(()),
        }
    }

    /// The head roster's `(version, hash)`: what an RP records as its mark.
    pub fn head(&self) -> (u64, [u8; 32]) {
        *self.roster_hashes.last().expect("a verified token carries at least its genesis roster")
    }

    /// Check that this token's roster history continues the one the RP saw
    /// last. `mark` is the `(version, hash)` the RP recorded ([`Self::head`]
    /// of an earlier token), or `None` for a DID it has never seen.
    ///
    /// Refuses an older head ([`VerifyError::RollbackDetected`], as
    /// [`Self::check_rollback`]) and, unlike it, a history that does not carry
    /// the recorded roster at the recorded version ([`VerifyError::ForkDetected`]).
    /// Every token carries its full chain from genesis, so the recorded roster
    /// must be in it.
    pub fn check_continuity(&self, mark: Option<(u64, [u8; 32])>) -> Result<(), VerifyError> {
        let Some((version, hash)) = mark else {
            return Ok(());
        };
        self.check_rollback(Some(version))?;
        match self.roster_hashes.iter().find(|(v, _)| *v == version) {
            Some((_, carried)) if *carried == hash => Ok(()),
            _ => Err(VerifyError::ForkDetected { version }),
        }
    }
}

/// Run the four-step mID verification against `jwt` per [`VerifyConfig`].
///
/// On success, returns a [`VerifiedMid`]. On any failure, returns the
/// specific [`VerifyError`] variant — caller can `match` to log /
/// respond distinctly.
///
/// This function is a pure function of its inputs. It does no I/O,
/// reads no clock, makes no remote calls. The caller supplies the
/// wall-clock time via [`VerifyConfig::now_unix_secs`].
pub fn verify_mid_response(jwt: &str, config: &VerifyConfig) -> Result<VerifiedMid, VerifyError> {
    verify_inner(
        jwt,
        &config.expected_audience,
        Some(&config.expected_nonce),
        config.now_unix_secs,
        config.max_iat_skew_secs,
        None,
    )
    .map(|(verified, _, _)| verified)
}

/// [`verify_mid_response`] for a relying party that reads the nonce out of
/// the token instead of holding it beside the session: every check except the
/// nonce comparison, and the token's nonce handed back.
///
/// **The caller MUST then prove that nonce is one it issued and consume it**
/// (single use) -- that is what makes the token fresh. `mid-signin`'s
/// `Authenticator::authenticate_with_embedded_nonce` does exactly that. It
/// used to read the nonce in a first pass (decode and parse the payload) and
/// verify in a second (decode and parse it again); this is the one pass.
pub fn verify_mid_response_echoed_nonce(
    jwt: &str,
    expected_audience: &str,
    now_unix_secs: u64,
    max_iat_skew_secs: u64,
) -> Result<(VerifiedMid, String), VerifyError> {
    verify_inner(jwt, expected_audience, None, now_unix_secs, max_iat_skew_secs, None)
        .map(|(verified, nonce, _)| (verified, nonce))
}

/// What a relying party knows about a DID's post-quantum binding, from its
/// own anchor (ADR 0017 §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PqAnchor {
    /// The binding version this RP verified for the DID
    /// ([`PqRosterStatus::Bound::binding_version`]). `Some` makes the binding
    /// mandatory from then on (the ratchet), at that same version.
    pub bound_at: Option<u64>,
    /// The highest roster version whose proofs this RP has verified, so only
    /// later versions need proofs. Only meaningful together with
    /// [`VerifiedMid::check_continuity`] against the same anchor, which proves
    /// the presented history contains the roster the RP verified.
    pub verified_through: Option<u64>,
}

/// [`verify_mid_response`] plus the roster v2 post-quantum checks (ADR 0017).
///
/// `proofs` is the [`PqRosterProofs`] document from the sign-in body, if the
/// wallet sent one. After the four ES256 checks pass, the post-quantum
/// layer is checked against `anchor`:
///
/// - a DID this RP has seen bound (`anchor.bound_at`) must present valid
///   proofs for every version above `anchor.verified_through`, or the call
///   fails with [`VerifyError::PqDowngrade`];
/// - otherwise an unbound or unproven roster signs in as today, and a proved
///   one returns [`PqRosterStatus::Bound`] for the RP to record.
///
/// The RP must still run [`VerifiedMid::check_continuity`] against its
/// anchor, exactly as before.
pub fn verify_mid_response_pq(
    jwt: &str,
    config: &VerifyConfig,
    proofs: Option<&PqRosterProofs>,
    anchor: PqAnchor,
) -> Result<(VerifiedMid, PqRosterStatus), VerifyError> {
    verify_inner(
        jwt,
        &config.expected_audience,
        Some(&config.expected_nonce),
        config.now_unix_secs,
        config.max_iat_skew_secs,
        Some((proofs, anchor)),
    )
    .map(|(verified, _, status)| (verified, status.expect("asked for a post-quantum status")))
}

/// [`verify_mid_response_echoed_nonce`] plus the roster v2 checks, as
/// [`verify_mid_response_pq`]. The caller must still prove and consume the
/// returned nonce.
pub fn verify_mid_response_echoed_nonce_pq(
    jwt: &str,
    expected_audience: &str,
    now_unix_secs: u64,
    max_iat_skew_secs: u64,
    proofs: Option<&PqRosterProofs>,
    anchor: PqAnchor,
) -> Result<(VerifiedMid, String, PqRosterStatus), VerifyError> {
    verify_inner(jwt, expected_audience, None, now_unix_secs, max_iat_skew_secs, Some((proofs, anchor)))
        .map(|(verified, nonce, status)| (verified, nonce, status.expect("asked for a post-quantum status")))
}

type PqRequest<'a> = Option<(Option<&'a PqRosterProofs>, PqAnchor)>;

fn verify_inner(
    jwt: &str,
    expected_audience: &str,
    expected_nonce: Option<&str>,
    now_unix_secs: u64,
    max_iat_skew_secs: u64,
    pq_request: PqRequest<'_>,
) -> Result<(VerifiedMid, String, Option<PqRosterStatus>), VerifyError> {
    // 1. Split JWS into segments + decode header/payload.
    let parts = checks::split_jws_checking_header(jwt)?;
    let mut payload: MidJwtPayload = serde_json::from_slice(&parts.payload_bytes)?;

    // 2. Metadata checks: audience, nonce, expiry, not-yet-valid.
    if payload.aud != expected_audience {
        return Err(VerifyError::AudienceMismatch {
            expected: expected_audience.to_string(),
            // Moved, not copied: the payload is dropped on this return.
            actual: payload.aud,
        });
    }
    if expected_nonce.is_some_and(|n| payload.nonce != n) {
        return Err(VerifyError::NonceMismatch);
    }
    if now_unix_secs >= payload.exp {
        return Err(VerifyError::Expired {
            exp: payload.exp,
            now: now_unix_secs,
        });
    }
    if payload.iat > now_unix_secs.saturating_add(max_iat_skew_secs) {
        return Err(VerifyError::NotYetValid {
            iat: payload.iat,
            now: now_unix_secs,
            max_skew_secs: max_iat_skew_secs,
        });
    }

    // 3. The four cryptographic checks. Each is isolated; the
    //    orchestrator just calls them in order.
    //    The genesis and chain checks hand back the hashes their signatures
    //    were verified over: those ARE the roster hashes the RP anchors on
    //    (step 4), so nothing is canonicalized or hashed twice.
    let genesis_roster_hash = checks::genesis_verified_hash(&payload)?;
    let mut roster_hashes = Vec::with_capacity(1 + payload.embedded_roster_chain.len());
    roster_hashes.push((payload.embedded_genesis_roster.version, genesis_roster_hash));
    checks::roster_chain_hashes(&payload, &mut roster_hashes)?;
    checks::check_current_vm_in_head(&payload)?;
    checks::check_jws_signature(&payload, parts.signing_input, parts.signature_b64)?;

    // 3b. Roster v2 (ADR 0017), on the chain the ES256 checks just accepted.
    let pq_status = match pq_request {
        None => None,
        Some((proofs, anchor)) => Some(pq::check_pq_against_anchor(
            &payload.iss,
            &payload.embedded_genesis_roster,
            &payload.embedded_roster_chain,
            proofs,
            anchor,
            parts.signing_input,
        )?),
    };

    // 4. current_version for the RP's anchoring + rollback detection; the
    //    roster hashes came out of step 3.
    let current_version = payload
        .embedded_roster_chain
        .last()
        .map(|e| e.version)
        .unwrap_or(payload.embedded_genesis_roster.version);

    let nonce = std::mem::take(&mut payload.nonce);
    let verified = VerifiedMid {
        // Moved out, as claims and aud are: nothing reads the payload after.
        did: payload.iss,
        genesis_roster_hash,
        current_version,
        claims: payload.claims,
        iat: payload.iat,
        exp: payload.exp,
        aud: payload.aud,
        roster_hashes,
    };
    Ok((verified, nonce, pq_status))
}

// ─── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use kms_client::{DeviceSigner, InMemoryDeviceSigner};
    use mid_issuer::{
        build_mid_jwt, AttestedBy, ClaimRequest, ClaimValue, EmbeddedGenesisRoster,
        EmbeddedRosterChainEntry, EmbeddedVerificationMethod, IdentitySnapshot, RpRequest,
        VerificationMethod,
    };
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey};
    use std::collections::BTreeMap;

    // ─── Fixture builders ──────────────────────────────────────────────────

    /// Build a deterministic signing key from a seed string (matches
    /// the mid-issuer test helper).
    fn make_signing_key(seed: &str) -> SigningKey {
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        hasher.update(b"-mid-verify-test-seed");
        let bytes: [u8; 32] = hasher.finalize().into();
        SigningKey::from_bytes(&bytes.into()).unwrap()
    }

    /// A single device's key material. The DID it belongs to is owned
    /// by [`IdentityFixture`] — a device's `signing_key` is its own,
    /// but it serves whatever identity it's been added to.
    struct DeviceKey {
        device_id: String,
        signing_key: SigningKey,
    }

    impl DeviceKey {
        fn new(seed: &str, device_id: &str) -> Self {
            Self {
                device_id: device_id.into(),
                signing_key: make_signing_key(seed),
            }
        }
    }

    /// A test identity centered on a genesis device. Additional devices
    /// are added to the SAME DID — they don't bring their own DID.
    struct IdentityFixture {
        genesis: DeviceKey,
    }

    impl IdentityFixture {
        fn new(genesis_seed: &str, genesis_device_id: &str) -> Self {
            Self {
                genesis: DeviceKey::new(genesis_seed, genesis_device_id),
            }
        }

        /// The DID derived from the genesis key. Every device added to
        /// this identity serves this DID — its VM's `controller` is this
        /// DID, its VM's `id` is `<this_did>#<its_device_id>`.
        fn did(&self) -> String {
            keys::did_from_pubkey(self.genesis.signing_key.verifying_key())
        }

        /// Build a verification method for any device under this identity.
        fn vm_for(&self, device: &DeviceKey) -> VerificationMethod {
            let did = self.did();
            VerificationMethod {
                id: format!("{did}#{}", device.device_id),
                vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
                controller: did,
                public_key_multibase: keys::multibase_from_pubkey(
                    device.signing_key.verifying_key(),
                ),
            }
        }

        /// Build the embedded-VM form (the JWT's current_verification_method).
        fn embedded_vm_for(&self, device: &DeviceKey) -> EmbeddedVerificationMethod {
            let did = self.did();
            EmbeddedVerificationMethod {
                id: format!("{did}#{}", device.device_id),
                vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
                controller: did,
                public_key_multibase: keys::multibase_from_pubkey(
                    device.signing_key.verifying_key(),
                ),
            }
        }
    }

    /// Sign the canonical bytes of a genesis roster with the given key,
    /// returning the base64url-encoded `r || s`.
    fn sign_genesis(roster: &EmbeddedGenesisRoster, signing_key: &SigningKey) -> String {
        let canonical = mid_issuer::canonical::genesis_canonical_bytes(roster);
        let prehash: [u8; 32] = Sha256::digest(&canonical).into();
        let sig: Signature = signing_key.sign_prehash(&prehash).unwrap();
        let normalized = sig.normalize_s().unwrap_or(sig);
        let bytes = normalized.to_bytes();
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Sign the canonical bytes of a chain entry with the given key.
    fn sign_chain_entry(entry: &EmbeddedRosterChainEntry, signing_key: &SigningKey) -> String {
        let canonical = mid_issuer::canonical::chain_entry_canonical_bytes(entry);
        let prehash: [u8; 32] = Sha256::digest(&canonical).into();
        let sig: Signature = signing_key.sign_prehash(&prehash).unwrap();
        let normalized = sig.normalize_s().unwrap_or(sig);
        let bytes = normalized.to_bytes();
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Build a single-device identity snapshot (genesis only, no chain).
    fn fresh_identity(identity: &IdentityFixture) -> IdentitySnapshot {
        let genesis_vm = identity.vm_for(&identity.genesis);
        let mut genesis = EmbeddedGenesisRoster {
            version: 1,
            did: identity.did(),
            verification_methods: vec![genesis_vm],
            signed_at: 1_700_000_000,
            self_signed_by_genesis_key: String::new(),
        };
        genesis.self_signed_by_genesis_key =
            sign_genesis(&genesis, &identity.genesis.signing_key);

        let mut approved = BTreeMap::new();
        approved.insert(
            "did".into(),
            ClaimValue {
                value: serde_json::Value::String(identity.did()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: None,
                formula_version: None,
            },
        );

        IdentitySnapshot {
            did: identity.did(),
            genesis_roster: genesis,
            roster_chain: vec![],
            current_verification_method: identity.embedded_vm_for(&identity.genesis),
            approved_claims: approved,
        }
    }

    /// Build a two-device identity snapshot: genesis + one chain entry
    /// adding the second device. Signs the chain entry with the genesis
    /// device's key (the only one in the prior roster).
    fn two_device_identity(
        identity: &IdentityFixture,
        new_device: &DeviceKey,
    ) -> IdentitySnapshot {
        let mut base = fresh_identity(identity);

        let mut chain_entry = EmbeddedRosterChainEntry {
            version: 2,
            did: identity.did(),
            verification_methods: vec![
                identity.vm_for(&identity.genesis),
                identity.vm_for(new_device),
            ],
            signed_at: 1_710_000_000,
            signed_by_signer_in_prior_roster: String::new(),
            signer_kid: identity.genesis.device_id.clone(),
        };
        chain_entry.signed_by_signer_in_prior_roster =
            sign_chain_entry(&chain_entry, &identity.genesis.signing_key);

        base.roster_chain.push(chain_entry);
        base.current_verification_method = identity.embedded_vm_for(new_device);
        base
    }

    /// Sign and emit a JWT against the given snapshot. The signer is
    /// derived from the snapshot's `current_verification_method` —
    /// caller is responsible for matching the snapshot to the signer.
    fn mint_jwt(
        snapshot: &IdentitySnapshot,
        signer: &dyn DeviceSigner,
        rp_origin: &str,
        nonce: &str,
        iat: u64,
    ) -> String {
        let req = RpRequest {
            rp_origin: rp_origin.into(),
            nonce: nonce.into(),
            claims: ClaimRequest {
                required: vec!["did".into()],
                optional: vec![],
                custom: BTreeMap::new(),
            },
        };
        build_mid_jwt(&req, snapshot, signer, iat).expect("mint JWT")
    }

    fn fresh_config(now: u64, nonce: &str) -> VerifyConfig {
        VerifyConfig {
            expected_audience: "https://acme.com".into(),
            expected_nonce: nonce.into(),
            max_iat_skew_secs: 120,
            now_unix_secs: now,
        }
    }

    // ─── Happy path ────────────────────────────────────────────────────────

    #[test]
    fn happy_path_single_device_verifies() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));

        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let verified = verify_mid_response(&jwt, &config).expect("happy path verify");

        assert_eq!(verified.did, identity.did());
        assert_eq!(verified.current_version, 1);
        assert_eq!(verified.aud, "https://acme.com");
        assert_eq!(verified.iat, 1_716_700_000);
        assert_eq!(verified.exp, 1_716_700_000 + 3600);
        assert!(verified.claims.contains_key("did"));
    }

    #[test]
    fn happy_path_two_devices_chain_verifies() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let new_device = DeviceKey::new("new-phone", "dev-phone");
        let snapshot = two_device_identity(&identity, &new_device);
        let signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));

        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let verified = verify_mid_response(&jwt, &config).expect("two-device verify");

        assert_eq!(verified.did, identity.did());
        assert_eq!(verified.current_version, 2);
    }

    // ─── Tamper checks ─────────────────────────────────────────────────────

    #[test]
    fn tampered_jws_signature_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");

        // Flip a bit in the last segment (the signature).
        let mut parts: Vec<String> = jwt.split('.').map(|s| s.to_string()).collect();
        let last_idx = parts.len() - 1;
        let sig_bytes = URL_SAFE_NO_PAD.decode(&parts[last_idx]).unwrap();
        let mut tampered = sig_bytes.clone();
        tampered[0] ^= 0x80;
        parts[last_idx] = URL_SAFE_NO_PAD.encode(tampered);
        let tampered_jwt = parts.join(".");

        let err = verify_mid_response(&tampered_jwt, &config).unwrap_err();
        assert!(
            matches!(err, VerifyError::JwtSignatureInvalid | VerifyError::SignatureWrongLength { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn audience_mismatch_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let mut config = fresh_config(1_716_700_010, "nonce-abc");
        config.expected_audience = "https://attacker.com".into();

        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::AudienceMismatch { expected, actual }) => {
                assert_eq!(expected, "https://attacker.com");
                assert_eq!(actual, "https://acme.com");
            }
            other => panic!("expected AudienceMismatch, got {other:?}"),
        }
    }

    #[test]
    fn nonce_mismatch_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let config = fresh_config(1_716_700_010, "different-nonce");
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::NonceMismatch) => {}
            other => panic!("expected NonceMismatch, got {other:?}"),
        }
    }

    #[test]
    fn expired_jwt_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        // Default token lifetime is 3600s. Time-travel past exp.
        let config = fresh_config(1_716_700_000 + 3601, "nonce-abc");
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::Expired { exp, now }) => {
                assert_eq!(exp, 1_716_700_000 + 3600);
                assert_eq!(now, 1_716_700_000 + 3601);
            }
            other => panic!("expected Expired, got {other:?}"),
        }
    }

    #[test]
    fn forward_dated_jwt_beyond_skew_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        // Mint with iat far in the future.
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        // Verifier's wall clock is well before iat — beyond the 120s skew.
        let config = fresh_config(1_716_600_000, "nonce-abc");
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::NotYetValid { iat, now, max_skew_secs }) => {
                assert_eq!(iat, 1_716_700_000);
                assert_eq!(now, 1_716_600_000);
                assert_eq!(max_skew_secs, 120);
            }
            other => panic!("expected NotYetValid, got {other:?}"),
        }
    }

    #[test]
    fn a_remembered_roster_signature_admits_nothing_else() {
        let identity = IdentityFixture::new("device-remember", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-remember"));
        let good = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");
        // Twice: the second passes through the remembered genesis signature.
        verify_mid_response(&good, &config).unwrap();
        verify_mid_response(&good, &config).unwrap();

        // The same signature over a roster that differs by one field.
        let mut moved = snapshot.clone();
        moved.genesis_roster.signed_at += 1;
        let jwt = mint_jwt(&moved, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        assert!(matches!(
            verify_mid_response(&jwt, &config).unwrap_err(),
            VerifyError::GenesisSignatureInvalid
        ));

        // The same roster with one bit of the remembered signature flipped.
        let mut flipped = snapshot.clone();
        let mut sig =
            URL_SAFE_NO_PAD.decode(&flipped.genesis_roster.self_signed_by_genesis_key).unwrap();
        sig[0] ^= 0x01;
        flipped.genesis_roster.self_signed_by_genesis_key = URL_SAFE_NO_PAD.encode(sig);
        let jwt = mint_jwt(&flipped, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        assert!(matches!(
            verify_mid_response(&jwt, &config).unwrap_err(),
            VerifyError::GenesisSignatureInvalid
        ));
    }

    /// A remembered signature answers with the hash hashing gives: the roster
    /// hashes are the same on the first verify (checked and hashed in full)
    /// and on every one after (remembered), and they are the SHA-256 of the
    /// canonical bytes.
    #[test]
    fn remembered_roster_hashes_are_the_hashes_of_the_canonical_bytes() {
        let identity = IdentityFixture::new("genesis-remember-hash", "dev-laptop");
        let new_device = DeviceKey::new("new-phone-remember-hash", "dev-phone");
        let snapshot = two_device_identity(&identity, &new_device);
        let signer =
            InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone-remember-hash"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let expected: Vec<(u64, [u8; 32])> = vec![
            (
                1,
                Sha256::digest(mid_issuer::canonical::genesis_canonical_bytes(&snapshot.genesis_roster))
                    .into(),
            ),
            (
                2,
                Sha256::digest(mid_issuer::canonical::chain_entry_canonical_bytes(
                    &snapshot.roster_chain[0],
                ))
                .into(),
            ),
        ];
        for _ in 0..3 {
            let verified = verify_mid_response(&jwt, &config).unwrap();
            assert_eq!(verified.roster_hashes, expected);
            assert_eq!(verified.genesis_roster_hash, expected[0].1);
        }
    }

    /// The proof store's chain check, over the parts, answers what the
    /// sign-in checks answer over a token carrying the same parts.
    #[test]
    fn roster_chain_over_parts_matches_the_payload_checks() {
        let identity = IdentityFixture::new("genesis-parts", "dev-laptop");
        let new_device = DeviceKey::new("new-phone-parts", "dev-phone");
        let snapshot = two_device_identity(&identity, &new_device);
        let signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone-parts"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let verified = verify_mid_response(&jwt, &fresh_config(1_716_700_010, "nonce-abc")).unwrap();
        let did = identity.did();
        let parts = pq::verify_roster_chain(&did, &snapshot.genesis_roster, &snapshot.roster_chain).unwrap();
        assert_eq!(parts, verified.roster_hashes);

        // A chain entry naming another DID: the same refusal both ways.
        let mut chain = snapshot.roster_chain.clone();
        chain[0].did = "did:mata:someone-else".into();
        let payload_err = {
            let payload: MidJwtPayload = serde_json::from_slice(
                &checks::split_jws(&jwt).unwrap().payload_bytes,
            )
            .unwrap();
            let payload = MidJwtPayload { embedded_roster_chain: chain.clone(), ..payload };
            checks::roster_chain_hashes(&payload, &mut Vec::new()).unwrap_err()
        };
        let parts_err = pq::verify_roster_chain(&did, &snapshot.genesis_roster, &chain).unwrap_err();
        assert_eq!(format!("{payload_err:?}"), format!("{parts_err:?}"));
        assert!(matches!(parts_err, VerifyError::ChainEntryDidMismatch { entry_version: 2, .. }));
    }

    #[test]
    fn tampered_genesis_signature_rejected() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let mut snapshot = fresh_identity(&identity);
        // Flip a byte in the genesis signature.
        let mut sig_bytes =
            URL_SAFE_NO_PAD.decode(&snapshot.genesis_roster.self_signed_by_genesis_key).unwrap();
        sig_bytes[0] ^= 0x80;
        snapshot.genesis_roster.self_signed_by_genesis_key = URL_SAFE_NO_PAD.encode(sig_bytes);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let config = fresh_config(1_716_700_010, "nonce-abc");
        let err = verify_mid_response(&jwt, &config).unwrap_err();
        assert!(
            matches!(err, VerifyError::GenesisSignatureInvalid),
            "got {err:?}"
        );
    }

    #[test]
    fn broken_chain_signer_not_in_prior_rejected() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let new_device = DeviceKey::new("new-phone", "dev-phone");
        let mut snapshot = two_device_identity(&identity, &new_device);

        // Forge: claim the chain entry was signed by a non-existent
        // device. The signature won't even be checked — the lookup
        // fails first.
        snapshot.roster_chain[0].signer_kid = "ghost-device".into();
        snapshot.roster_chain[0].signed_by_signer_in_prior_roster =
            sign_chain_entry(&snapshot.roster_chain[0], &identity.genesis.signing_key);

        let signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let config = fresh_config(1_716_700_010, "nonce-abc");
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::ChainSignerNotInPriorRoster { signer_kid, .. }) => {
                assert_eq!(signer_kid, "ghost-device");
            }
            other => panic!("expected ChainSignerNotInPriorRoster, got {other:?}"),
        }
    }

    #[test]
    fn non_monotonic_chain_version_rejected() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let new_device = DeviceKey::new("new-phone", "dev-phone");
        let mut snapshot = two_device_identity(&identity, &new_device);

        // Roll back the chain entry's version to match the genesis.
        snapshot.roster_chain[0].version = 1;
        snapshot.roster_chain[0].signed_by_signer_in_prior_roster =
            sign_chain_entry(&snapshot.roster_chain[0], &identity.genesis.signing_key);

        let signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let config = fresh_config(1_716_700_010, "nonce-abc");
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::ChainVersionNotMonotonic { entry_version, prior_version }) => {
                assert_eq!(entry_version, 1);
                assert_eq!(prior_version, 1);
            }
            other => panic!("expected ChainVersionNotMonotonic, got {other:?}"),
        }
    }

    #[test]
    fn current_vm_not_in_head_rejected() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        // Build a JWT with a forged current_verification_method that
        // claims to be a device NOT in the head roster. We have to do
        // this manually — mid-issuer's build_mid_jwt would reject it
        // before signing. So we mint a normal JWT, then surgically
        // replace the embedded VM in the payload.

        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        // Decode + tamper the payload.
        let parts: Vec<&str> = jwt.split('.').collect();
        let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let mut payload: MidJwtPayload = serde_json::from_slice(&payload_bytes).unwrap();
        payload.embedded_verification_method.id = format!("{}#ghost", identity.did());
        let new_payload_bytes = serde_json::to_vec(&payload).unwrap();
        let new_payload_b64 = URL_SAFE_NO_PAD.encode(new_payload_bytes);
        let tampered_jwt = format!("{}.{}.{}", parts[0], new_payload_b64, parts[2]);

        let config = fresh_config(1_716_700_010, "nonce-abc");
        match verify_mid_response(&tampered_jwt, &config) {
            Err(VerifyError::CurrentVmNotInHeadRoster { vm_id }) => {
                assert!(vm_id.ends_with("#ghost"));
            }
            other => panic!("expected CurrentVmNotInHeadRoster, got {other:?}"),
        }
    }

    /// A stranger copies an owner's public roster (every token carries it), keeps a
    /// rostered device id, puts their own key beside it and signs with that key. The
    /// id is in the head roster, so only comparing the key catches it.
    #[test]
    fn a_rostered_id_with_a_strangers_key_is_rejected() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;

        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis"));
        let genuine = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);

        let parts: Vec<&str> = genuine.split('.').collect();
        let mut payload: MidJwtPayload =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let attacker = make_signing_key("attacker");
        payload.embedded_verification_method.public_key_multibase =
            keys::multibase_from_pubkey(attacker.verifying_key());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{}.{}", parts[0], payload_b64);
        let prehash: [u8; 32] = Sha256::digest(signing_input.as_bytes()).into();
        let sig: p256::ecdsa::Signature = attacker.sign_prehash(&prehash).unwrap();
        let forged = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let config = fresh_config(1_716_700_010, "nonce-abc");
        match verify_mid_response(&forged, &config) {
            Err(VerifyError::CurrentVmNotInHeadRoster { vm_id }) => {
                assert!(vm_id.ends_with("#dev-laptop"));
            }
            other => panic!("a stranger's key under a rostered id must be refused, got {other:?}"),
        }
    }

    /// Append a roster entry at `version` listing `devices`, signed by `signer`.
    fn push_roster(
        snapshot: &mut IdentitySnapshot,
        identity: &IdentityFixture,
        version: u64,
        devices: &[&DeviceKey],
        signer: &DeviceKey,
    ) {
        let mut entry = EmbeddedRosterChainEntry {
            version,
            did: identity.did(),
            verification_methods: devices.iter().map(|d| identity.vm_for(d)).collect(),
            signed_at: 1_710_000_000 + version,
            signed_by_signer_in_prior_roster: String::new(),
            signer_kid: signer.device_id.clone(),
        };
        entry.signed_by_signer_in_prior_roster = sign_chain_entry(&entry, &signer.signing_key);
        snapshot.roster_chain.push(entry);
    }

    /// The phone is added at v2 and removed at v3 by the laptop. The phone then
    /// signs its own v3′ from v2 that keeps itself. Both histories verify on their
    /// own; only the roster the RP saw at v3 tells them apart.
    #[test]
    fn a_history_branched_off_an_older_roster_is_refused() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let phone = DeviceKey::new("new-phone", "dev-phone");

        // The honest history, as the RP saw it last: v3 without the phone.
        let mut honest = two_device_identity(&identity, &phone);
        push_roster(&mut honest, &identity, 3, &[&identity.genesis], &identity.genesis);
        honest.current_verification_method = identity.embedded_vm_for(&identity.genesis);
        let laptop = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis"));
        let seen = verify_mid_response(
            &mint_jwt(&honest, &laptop, "https://acme.com", "n1", 1_716_700_000),
            &fresh_config(1_716_700_010, "n1"),
        )
        .unwrap();
        let mark = seen.head();
        assert_eq!(mark.0, 3);

        // The phone's branch: v3′ (and v4′) from v2, keeping itself.
        let mut forked = two_device_identity(&identity, &phone);
        push_roster(&mut forked, &identity, 3, &[&identity.genesis, &phone], &phone);
        let phone_signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));
        let v3_prime = verify_mid_response(
            &mint_jwt(&forked, &phone_signer, "https://acme.com", "n2", 1_716_700_000),
            &fresh_config(1_716_700_010, "n2"),
        )
        .expect("the branch verifies on its own");
        assert!(v3_prime.check_rollback(Some(mark.0)).is_ok(), "the version-only mark misses it");
        assert!(matches!(
            v3_prime.check_continuity(Some(mark)),
            Err(VerifyError::ForkDetected { version: 3 })
        ));

        push_roster(&mut forked, &identity, 4, &[&identity.genesis, &phone], &phone);
        let v4_prime = verify_mid_response(
            &mint_jwt(&forked, &phone_signer, "https://acme.com", "n3", 1_716_700_000),
            &fresh_config(1_716_700_010, "n3"),
        )
        .unwrap();
        assert!(matches!(
            v4_prime.check_continuity(Some(mark)),
            Err(VerifyError::ForkDetected { version: 3 })
        ));

        // The honest history continues: v4 on top of v3 passes, and so does v3 itself.
        push_roster(&mut honest, &identity, 4, &[&identity.genesis], &identity.genesis);
        let next = verify_mid_response(
            &mint_jwt(&honest, &laptop, "https://acme.com", "n4", 1_716_700_000),
            &fresh_config(1_716_700_010, "n4"),
        )
        .unwrap();
        next.check_continuity(Some(mark)).unwrap();
        seen.check_continuity(Some(mark)).unwrap();
        // An older head is still a rollback.
        assert!(matches!(
            verify_mid_response(
                &mint_jwt(&two_device_identity(&identity, &phone), &phone_signer, "https://acme.com", "n5", 1_716_700_000),
                &fresh_config(1_716_700_010, "n5"),
            )
            .unwrap()
            .check_continuity(Some(mark)),
            Err(VerifyError::RollbackDetected { current: 2, last_seen: 3 })
        ));
    }

    #[test]
    fn a_chain_entry_naming_another_did_is_refused() {
        let identity = IdentityFixture::new("genesis", "dev-laptop");
        let phone = DeviceKey::new("new-phone", "dev-phone");
        let mut snapshot = two_device_identity(&identity, &phone);
        snapshot.roster_chain[0].did = "did:mata:someone-else".into();
        snapshot.roster_chain[0].signed_by_signer_in_prior_roster =
            sign_chain_entry(&snapshot.roster_chain[0], &identity.genesis.signing_key);
        let signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        assert!(matches!(
            verify_mid_response(&jwt, &fresh_config(1_716_700_010, "nonce-abc")),
            Err(VerifyError::ChainEntryDidMismatch { entry_version: 2, .. })
        ));
    }

    /// A genesis roster that names another DID, or carries a version other
    /// than 1, is refused although the DID's own genesis key signed it. The
    /// proof store refused the first already; now the sign-in checks agree.
    #[test]
    fn a_genesis_roster_of_another_did_or_version_is_refused() {
        let identity = IdentityFixture::new("genesis-own-roster", "dev-laptop");
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis-own-roster"));
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let did = identity.did();
        let resigned = |change: &dyn Fn(&mut EmbeddedGenesisRoster)| {
            let mut snapshot = fresh_identity(&identity);
            change(&mut snapshot.genesis_roster);
            snapshot.genesis_roster.self_signed_by_genesis_key =
                sign_genesis(&snapshot.genesis_roster, &identity.genesis.signing_key);
            snapshot
        };

        let other_did = resigned(&|g: &mut EmbeddedGenesisRoster| g.did = "did:mata:someone-else".into());
        let jwt = mint_jwt(&other_did, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::GenesisDidMismatch { genesis_did }) => assert_eq!(genesis_did, "did:mata:someone-else"),
            other => panic!("expected GenesisDidMismatch, got {other:?}"),
        }
        // The proof store keeps the error it always gave.
        assert!(matches!(
            pq::verify_roster_chain(&did, &other_did.genesis_roster, &[]),
            Err(VerifyError::GenesisSignatureInvalid)
        ));

        let seventh = resigned(&|g: &mut EmbeddedGenesisRoster| g.version = 7);
        let jwt = mint_jwt(&seventh, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::GenesisVersionNotOne { got: 7 }) => {}
            other => panic!("expected GenesisVersionNotOne, got {other:?}"),
        }
        assert!(matches!(
            pq::verify_roster_chain(&did, &seventh.genesis_roster, &[]),
            Err(VerifyError::GenesisVersionNotOne { got: 7 })
        ));

        // Unchanged, the same roster re-signed verifies.
        let same = resigned(&|_: &mut EmbeddedGenesisRoster| {});
        verify_mid_response(&mint_jwt(&same, &signer, "https://acme.com", "nonce-abc", 1_716_700_000), &config)
            .expect("the DID's own genesis at version 1 verifies");
    }

    /// A history with more links than any real account is refused before any
    /// signature is checked: in the sign-in checks, on the echoed-nonce path
    /// (where no nonce has been proven yet), and in the proof store's chain
    /// and post-quantum checks. The links here carry no signature at all, so
    /// a refusal that is not a size refusal shows a signature was looked at.
    #[test]
    fn a_roster_history_past_the_link_cap_is_refused_before_any_signature() {
        let identity = IdentityFixture::new("genesis-link-cap", "dev-laptop");
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis-link-cap"));
        let config = fresh_config(1_716_700_010, "nonce-abc");
        // `links` chain entries, each listing the genesis device, none signed.
        let with_links = |links: usize| {
            let mut snapshot = fresh_identity(&identity);
            snapshot.roster_chain = (0..links as u64)
                .map(|i| EmbeddedRosterChainEntry {
                    version: 2 + i,
                    did: identity.did(),
                    verification_methods: vec![identity.vm_for(&identity.genesis)],
                    signed_at: 1_710_000_000 + i,
                    signed_by_signer_in_prior_roster: String::new(),
                    signer_kid: identity.genesis.device_id.clone(),
                })
                .collect::<Vec<_>>();
            snapshot
        };

        // At the cap the links are checked, and the first unsigned one fails.
        let at_cap = mint_jwt(&with_links(checks::MAX_CHAIN_LINKS), &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let err = verify_mid_response(&at_cap, &config).unwrap_err();
        assert!(matches!(err, VerifyError::SignatureWrongLength { actual: 0 }), "got {err:?}");

        // One past it: refused by size, before the first link's signature.
        let past = with_links(checks::MAX_CHAIN_LINKS + 1);
        let jwt = mint_jwt(&past, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        match verify_mid_response(&jwt, &config) {
            Err(VerifyError::RosterTooLarge { what, count, max }) => {
                assert_eq!(what, "chain links");
                assert_eq!((count, max), (checks::MAX_CHAIN_LINKS + 1, checks::MAX_CHAIN_LINKS));
            }
            other => panic!("expected RosterTooLarge, got {other:?}"),
        }
        let err = verify_mid_response_echoed_nonce(&jwt, "https://acme.com", 1_716_700_010, 120).unwrap_err();
        assert!(matches!(err, VerifyError::RosterTooLarge { .. }), "got {err:?}");
        let did = identity.did();
        let err = pq::verify_roster_chain(&did, &past.genesis_roster, &past.roster_chain).unwrap_err();
        assert!(matches!(err, VerifyError::RosterTooLarge { .. }), "got {err:?}");
        let err = pq::check_pq_roster(&did, &past.genesis_roster, &past.roster_chain, None, None, None).unwrap_err();
        assert!(matches!(err, VerifyError::RosterTooLarge { .. }), "got {err:?}");
    }

    /// A roster listing more methods than any real account is refused, in the
    /// genesis and in a chain link, although every signature in it is good.
    /// At the cap it verifies.
    #[test]
    fn a_roster_with_more_methods_than_the_cap_is_refused() {
        let identity = IdentityFixture::new("genesis-method-cap", "dev-laptop");
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis-method-cap"));
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let did = identity.did();
        // The genesis device first, then `n - 1` more methods; signed properly.
        let methods = |n: usize| {
            let mut vms = vec![identity.vm_for(&identity.genesis)];
            vms.extend((1..n).map(|i| VerificationMethod {
                id: format!("{did}#extra-{i}"),
                ..identity.vm_for(&identity.genesis)
            }));
            vms
        };
        let with_genesis_methods = |n: usize| {
            let mut snapshot = fresh_identity(&identity);
            snapshot.genesis_roster.verification_methods = methods(n);
            snapshot.genesis_roster.self_signed_by_genesis_key =
                sign_genesis(&snapshot.genesis_roster, &identity.genesis.signing_key);
            snapshot
        };

        let at_cap = mint_jwt(&with_genesis_methods(checks::MAX_ROSTER_METHODS), &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        verify_mid_response(&at_cap, &config).expect("a roster at the cap verifies");

        let past = mint_jwt(&with_genesis_methods(checks::MAX_ROSTER_METHODS + 1), &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        match verify_mid_response(&past, &config) {
            Err(VerifyError::RosterTooLarge { what, count, max }) => {
                assert_eq!(what, "verification methods in one roster");
                assert_eq!((count, max), (checks::MAX_ROSTER_METHODS + 1, checks::MAX_ROSTER_METHODS));
            }
            other => panic!("expected RosterTooLarge, got {other:?}"),
        }

        // The same list in a chain link, signed by the genesis device.
        let mut chained = fresh_identity(&identity);
        let mut entry = EmbeddedRosterChainEntry {
            version: 2,
            did: did.clone(),
            verification_methods: methods(checks::MAX_ROSTER_METHODS + 1),
            signed_at: 1_710_000_000,
            signed_by_signer_in_prior_roster: String::new(),
            signer_kid: identity.genesis.device_id.clone(),
        };
        entry.signed_by_signer_in_prior_roster = sign_chain_entry(&entry, &identity.genesis.signing_key);
        chained.roster_chain.push(entry);
        let jwt = mint_jwt(&chained, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let err = verify_mid_response(&jwt, &config).unwrap_err();
        assert!(matches!(err, VerifyError::RosterTooLarge { count, .. } if count == checks::MAX_ROSTER_METHODS + 1), "got {err:?}");
        let err = pq::verify_roster_chain(&did, &chained.genesis_roster, &chained.roster_chain).unwrap_err();
        assert!(matches!(err, VerifyError::RosterTooLarge { .. }), "got {err:?}");
    }

    // ─── Rollback detection (caller-side) ──────────────────────────────────

    #[test]
    fn rollback_passes_when_no_history() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let verified =
            verify_mid_response(&jwt, &fresh_config(1_716_700_010, "nonce-abc")).unwrap();

        assert!(verified.check_rollback(None).is_ok());
    }

    #[test]
    fn rollback_passes_when_current_equals_last_seen() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let verified =
            verify_mid_response(&jwt, &fresh_config(1_716_700_010, "nonce-abc")).unwrap();

        assert!(verified.check_rollback(Some(1)).is_ok());
    }

    #[test]
    fn rollback_rejected_when_current_below_last_seen() {
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let verified =
            verify_mid_response(&jwt, &fresh_config(1_716_700_010, "nonce-abc")).unwrap();

        match verified.check_rollback(Some(5)) {
            Err(VerifyError::RollbackDetected { current, last_seen }) => {
                assert_eq!(current, 1);
                assert_eq!(last_seen, 5);
            }
            other => panic!("expected RollbackDetected, got {other:?}"),
        }
    }

    // ─── Shape checks ──────────────────────────────────────────────────────

    #[test]
    fn malformed_jws_shape_rejected() {
        let config = fresh_config(1_716_700_010, "nonce-abc");
        let err = verify_mid_response("not.a.valid.jws.has.too.many.dots", &config).unwrap_err();
        assert!(matches!(err, VerifyError::InvalidJwsShape(_)));
    }

    #[test]
    fn genesis_roster_hash_is_deterministic() {
        // Two verifications of the same JWT MUST produce the same hash.
        let identity = IdentityFixture::new("device-A", "dev-laptop");
        let snapshot = fresh_identity(&identity);
        let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
        let jwt = mint_jwt(&snapshot, &signer, "https://acme.com", "nonce-abc", 1_716_700_000);
        let config = fresh_config(1_716_700_010, "nonce-abc");

        let v1 = verify_mid_response(&jwt, &config).unwrap();
        let v2 = verify_mid_response(&jwt, &config).unwrap();
        assert_eq!(v1.genesis_roster_hash, v2.genesis_roster_hash);
    }
}
