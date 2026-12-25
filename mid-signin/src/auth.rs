use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;

use crate::anchor::{AnchorStore, InMemoryAnchorStore};
use crate::error::RpError;
use crate::nonce::{InMemoryNonceStore, NonceStore};
use crate::session::{verify, RpSession, VerifyParams};

/// The full relying-party sign-in flow: cryptographic verification
/// (`mid-verify`) plus the stateful duties it leaves to the relying party —
/// single-use nonce enforcement and the genesis-anchor / rollback checks.
///
/// Backed by pluggable [`NonceStore`] and [`AnchorStore`] (`Arc`, so one
/// object — e.g. `RedbStore` — can serve as both). [`Authenticator::in_memory`]
/// wires up the process-local implementations.
pub struct Authenticator {
    nonces: Arc<dyn NonceStore>,
    anchors: Arc<dyn AnchorStore>,
}

impl Authenticator {
    /// Construct over explicit stores (e.g. persistent ones).
    pub fn new(nonces: Arc<dyn NonceStore>, anchors: Arc<dyn AnchorStore>) -> Self {
        Self { nonces, anchors }
    }

    /// A process-local authenticator backed by in-memory stores. Anchors and
    /// live nonces vanish on restart — fine for development; production
    /// wants `RedbStore` (feature `redb-store`) or custom trait impls over
    /// the app's database, so rollback and fork detection survive a restart.
    ///
    /// Both stores have ceilings: [`crate::DEFAULT_MAX_LIVE_NONCES`] live
    /// nonces and [`crate::DEFAULT_MAX_ANCHORED_DIDS`] anchored DIDs. Past the
    /// second, a DID it has never seen is refused
    /// ([`RpError::AnchorCapacity`]) until the process restarts; DIDs it
    /// already anchors keep signing in.
    pub fn in_memory() -> Self {
        Self {
            nonces: Arc::new(InMemoryNonceStore::new()),
            anchors: Arc::new(InMemoryAnchorStore::new()),
        }
    }

    /// The anchor store, for flows that read an anchor before verifying (the
    /// post-quantum proof completion, [`crate::complete_pq_proofs`]).
    pub fn anchors(&self) -> &dyn AnchorStore {
        self.anchors.as_ref()
    }

    /// Issue a fresh single-use nonce to embed in a sign-in request.
    pub fn issue_nonce(&self, now_unix_secs: u64) -> Result<String, RpError> {
        self.nonces.issue(now_unix_secs)
    }

    /// Run the full flow and return the authenticated [`RpSession`]:
    ///
    /// 1. Verify the token cryptographically (signature, audience, nonce
    ///    equality, expiry, roster chain). A failure here does **not**
    ///    consume the nonce, so a legitimate retry remains possible.
    /// 2. Consume the expected nonce; if it was not live, reject as replay.
    /// 3. Check the DID's genesis anchor and version monotonicity, recording
    ///    the new high-water version.
    pub fn authenticate(&self, jwt: &str, params: &VerifyParams) -> Result<RpSession, RpError> {
        let mut session = verify(jwt, params)?;
        if !self
            .nonces
            .consume(&params.expected_nonce, params.now_unix_secs)?
        {
            return Err(RpError::NonceRejected);
        }
        self.check_anchor(&mut session)?;
        Ok(session)
    }

    /// [`Authenticator::authenticate`] without the caller tracking which
    /// nonce belongs to which sign-in: the expected nonce is read from the
    /// token's own echoed `nonce` field, then required to be **live in the
    /// nonce store**.
    ///
    /// Sound because the peeked value is only a *lookup key*: `mid-verify`
    /// re-checks nonce equality under the signature, and the real defense —
    /// "we issued it, and it is single-use" — is enforced by the store. A
    /// forged or replayed nonce fails at consumption. This is the pattern
    /// the drop-in HTTP routes use (the SIWE model: no server-side session
    /// needed before sign-in).
    pub fn authenticate_with_embedded_nonce(
        &self,
        jwt: &str,
        expected_audience: &str,
        now_unix_secs: u64,
        max_iat_skew_secs: u64,
    ) -> Result<RpSession, RpError> {
        // One pass: verify everything but the nonce, and get the token's
        // nonce back to consume. (It was: decode and parse the payload to read
        // the nonce, then decode and parse it again to verify.)
        let (verified, nonce) = match mid_verify::verify_mid_response_echoed_nonce(
            jwt,
            expected_audience,
            now_unix_secs,
            max_iat_skew_secs,
        ) {
            Ok(v) => v,
            Err(e) => {
                // Errors as the two-pass flow reported them: a token whose
                // nonce cannot be read is malformed before it is unverifiable.
                peek_nonce(jwt)?;
                return Err(e.into());
            }
        };
        let mut session = RpSession::from_verified(verified);
        if !self.nonces.consume(&nonce, now_unix_secs)? {
            return Err(RpError::NonceRejected);
        }
        self.check_anchor(&mut session)?;
        Ok(session)
    }

    /// [`Authenticator::authenticate_with_embedded_nonce`] plus the roster v2
    /// post-quantum checks (ADR 0017), with `proofs` from the sign-in body.
    ///
    /// The DID's post-quantum anchor is read first (keyed by the token's
    /// unverified `iss`, a lookup key only, like the nonce), so the verifier
    /// knows whether proofs are mandatory. A proved binding is recorded by
    /// the anchor store; a DID recorded as bound that does not prove it again
    /// fails with [`RpError::PqDowngrade`] (or the verifier's own error).
    pub fn authenticate_with_embedded_nonce_pq(
        &self,
        jwt: &str,
        proofs: Option<&mid_verify::PqRosterProofs>,
        expected_audience: &str,
        now_unix_secs: u64,
        max_iat_skew_secs: u64,
    ) -> Result<RpSession, RpError> {
        let anchor = self.anchors.pq_anchor(&peek_issuer(jwt)?)?;
        let verify = |proofs| {
            mid_verify::verify_mid_response_echoed_nonce_pq(jwt, expected_audience, now_unix_secs, max_iat_skew_secs, proofs, anchor)
        };
        let first = verify(proofs);
        // During the rollout a DID this RP never recorded as bound may arrive
        // with proofs that do not check out yet (a publish still in flight).
        // That sign-in proceeds unproven, as before the binding, and records
        // nothing. Once a binding is recorded there is no fallback.
        let first = match first {
            Err(e) if proofs.is_some() && anchor.bound_at.is_none() && is_pq_proof_error(&e) => verify(None),
            other => other,
        };
        let (verified, nonce, status) = match first {
            Ok(v) => v,
            Err(mid_verify::VerifyError::PqDowngrade { bound_at }) => {
                return Err(RpError::PqDowngrade { did: peek_issuer(jwt)?, bound_at });
            }
            Err(e) => {
                peek_nonce(jwt)?;
                return Err(e.into());
            }
        };
        let mut session = RpSession::from_verified_pq(verified, status);
        if !self.nonces.consume(&nonce, now_unix_secs)? {
            return Err(RpError::NonceRejected);
        }
        self.check_anchor(&mut session)?;
        Ok(session)
    }

    /// The anchor store's check and update for a verified `session`. The
    /// store sees the same [`RpSession::presented_roster`], lent from the
    /// session rather than cloned from it, since the session owns its
    /// roster hashes and keeps them after the call.
    fn check_anchor(&self, session: &mut RpSession) -> Result<(), RpError> {
        session.with_presented_roster(|did, presented| self.anchors.check_and_update(did, presented))
    }
}

/// A failure of the post-quantum proofs themselves (not the token, not the
/// roster's shape, not a downgrade): what a sign-in may retry without proofs
/// for a DID this RP has not recorded as bound.
pub(crate) fn is_pq_proof_error(e: &mid_verify::VerifyError) -> bool {
    use mid_verify::VerifyError::*;
    matches!(
        e,
        PqProofDidMismatch
            | PqProofMissing { .. }
            | PqProofUnexpected { .. }
            | PqProofMalformed { .. }
            | PqSignerNotInRoster { .. }
            | PqCommitmentMismatch { .. }
            | PqSignatureInvalid { .. }
            | PqRootSignatureMissing { .. }
            | PqNewKeySignatureMissing { .. }
            | PqTokenProofMissing
    )
}

/// Read the `iss` (the DID) from a token **without verifying it**: a key to
/// look the DID's anchor up by, never an identity.
pub(crate) fn peek_issuer(jwt: &str) -> Result<String, RpError> {
    #[derive(Deserialize)]
    struct IssOnly {
        iss: String,
    }
    let payload_b64 = jwt.split('.').nth(1).ok_or(RpError::MalformedToken)?;
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| RpError::MalformedToken)?;
    let peeked: IssOnly = serde_json::from_slice(&payload_bytes).map_err(|_| RpError::MalformedToken)?;
    Ok(peeked.iss)
}

/// Read the echoed `nonce` from a JWS compact-form mID token **without
/// verifying it**. The value is untrusted until [`Authenticator::authenticate`]
/// has both verified the signature and consumed the nonce from the store —
/// never use it for anything but that lookup.
pub fn peek_nonce(jwt: &str) -> Result<String, RpError> {
    #[derive(Deserialize)]
    struct NonceOnly {
        nonce: String,
    }
    let mut segments = jwt.split('.');
    let (_header, payload_b64) = match (segments.next(), segments.next(), segments.next()) {
        (Some(h), Some(p), Some(_sig)) if segments.next().is_none() => (h, p),
        _ => return Err(RpError::MalformedToken),
    };
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| RpError::MalformedToken)?;
    let peeked: NonceOnly =
        serde_json::from_slice(&payload_bytes).map_err(|_| RpError::MalformedToken)?;
    Ok(peeked.nonce)
}
