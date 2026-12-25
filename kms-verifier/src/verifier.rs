//! The verification engine itself.

use std::collections::HashSet;
use std::sync::Arc;

use kms_types::{
    is_valid_did, NonceEnvelope, PqKeys, RosterUpdate, RosterUpdateV2, SignedAssertion,
    VerifyError, PQ_ROSTER_PAIR_CONTEXT, PQ_ROSTER_ROOT_CONTEXT, ROSTER_SIGNED_AT_TOLERANCE_SECS,
};
use mata_ecdsa::PreparedKey;
use p256::ecdsa::{Signature, VerifyingKey};

use crate::{Clock, DidResolver, NonceGenerator, NonceStore, SystemClock, SystemNonceGenerator};

/// The successful result of a verification.
///
/// Returned to the caller (e.g., the banking proxy's endpoint handler) so it
/// knows *who* it just authenticated and *what* operation they're allowed to
/// perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// The verified DID (subject of the assertion).
    pub did: String,
    /// The roster device that signed the assertion. Useful for audit logs
    /// ("device X on the laptop just spent your banking access at 14:02").
    pub device_id: String,
    /// The verified purpose (copied verbatim from the signed envelope).
    pub purpose: String,
    /// The roster version that was current at verify time. Callers that
    /// want strong guarantees against TOCTOU revocation races can pass this
    /// through to downstream calls.
    pub roster_version: u64,
}

/// Verification engine. One instance per `(audience, issuer)` pair.
///
/// A banking-proxy will have one `Verifier` whose audience is `"kms-banking"`
/// and whose issuer is `"kms-banking-proxy"`. A future OIDC adapter will have
/// its own `Verifier` with audience `"kms-oidc"` and issuer `"kms-oidc-adapter"`.
/// The two cannot accept each other's signed assertions even if they share a
/// nonce store, because the audience and issuer fields are part of the
/// signed canonical bytes.
pub struct Verifier {
    issuer: String,
    audience: String,
    allowed_purposes: HashSet<String>,
    nonce_store: Arc<dyn NonceStore>,
    resolver: Arc<dyn DidResolver>,
    clock: Arc<dyn Clock>,
    nonce_generator: Arc<dyn NonceGenerator>,
    nonce_ttl_secs: u64,
}

impl Verifier {
    /// Build a new verifier with [`SystemClock`] and [`SystemNonceGenerator`].
    /// Use [`Verifier::with_clock`] / [`Verifier::with_nonce_generator`] to
    /// inject test fakes.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        allowed_purposes: impl IntoIterator<Item = String>,
        nonce_store: Arc<dyn NonceStore>,
        resolver: Arc<dyn DidResolver>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            allowed_purposes: allowed_purposes.into_iter().collect(),
            nonce_store,
            resolver,
            clock: Arc::new(SystemClock),
            nonce_generator: Arc::new(SystemNonceGenerator),
            nonce_ttl_secs: 30,
        }
    }

    /// Override the clock (tests).
    /// The DID resolver this verifier reads rosters from.
    ///
    /// Exposed because verifying an assertion is not the only reason to need a DID
    /// document. Self-service enrollment has to check a signature made by a **third**
    /// party — the device being claimed, which is not the caller — and the roster that
    /// says which keys speak for that device is exactly what a resolver returns. Giving
    /// the caller its own resolver would mean two configured registry URLs that could
    /// disagree about who a DID is, which is the sort of drift nobody notices until a
    /// signature is rejected for reasons no log explains.
    pub fn resolver(&self) -> &Arc<dyn DidResolver> {
        &self.resolver
    }

    /// Override the clock nonces are issued and checked against (tests).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the nonce generator (tests).
    pub fn with_nonce_generator(mut self, gen: Arc<dyn NonceGenerator>) -> Self {
        self.nonce_generator = gen;
        self
    }

    /// Override the nonce TTL. Default is 30s. Verifier rejects values > 300s
    /// at validate time (spec hard cap).
    pub fn with_nonce_ttl_secs(mut self, secs: u64) -> Self {
        self.nonce_ttl_secs = secs;
        self
    }

    /// Issue a fresh nonce for `(did, purpose)` against this verifier's
    /// configured audience and issuer.
    ///
    /// Failure modes:
    /// - [`VerifyError::MalformedDid`] — `did` isn't `did:mata:<base58>`.
    /// - [`VerifyError::UnknownPurpose`] — `purpose` isn't in the allow-list.
    /// - [`VerifyError::StorageError`] — nonce store rejected the write.
    pub async fn issue_nonce(
        &self,
        did: &str,
        purpose: &str,
    ) -> Result<NonceEnvelope, VerifyError> {
        if !is_valid_did(did) {
            return Err(VerifyError::MalformedDid);
        }
        if !self.allowed_purposes.contains(purpose) {
            return Err(VerifyError::UnknownPurpose);
        }
        let now = self.clock.now_secs();
        let envelope = NonceEnvelope {
            envelope_version: NonceEnvelope::CURRENT_VERSION,
            envelope_type: NonceEnvelope::TYPE.to_string(),
            nonce: self.nonce_generator.random_32().to_vec(),
            did: did.to_string(),
            audience: self.audience.clone(),
            purpose: purpose.to_string(),
            issued_at: now,
            // Saturating: an oversized TTL is refused by `validate` below
            // (InvalidTimestamps, as `with_nonce_ttl_secs` promises) rather
            // than overflowing here.
            expires_at: now.saturating_add(self.nonce_ttl_secs),
            issuer: self.issuer.clone(),
        };
        // Shape sanity-check the envelope we just minted. If this fails,
        // it's a verifier bug (misconfigured TTL, etc.) — fail fast.
        envelope.validate()?;
        self.nonce_store.put(&envelope).await?;
        Ok(envelope)
    }

    /// Verify a signed assertion against `expected_purpose`.
    ///
    /// On success returns [`VerifiedIdentity`]. On any failure returns a
    /// typed [`VerifyError`]; per
    /// [envelope_spec.md §"Error taxonomy"](../../../docs/kms/envelope_spec.md)
    /// the caller should surface all failure variants as a single opaque
    /// `"invalid assertion"` response to the client and log the granular
    /// variant for ops.
    ///
    /// See [crate-level docs](crate) for the full check ordering rationale.
    pub async fn verify(
        &self,
        assertion: &SignedAssertion,
        expected_purpose: &str,
    ) -> Result<VerifiedIdentity, VerifyError> {
        // 1. Shape check.
        assertion.validate()?;

        let env = &assertion.nonce_envelope;

        // 2. Audience match (verifier's configured audience).
        if env.audience != self.audience {
            return Err(VerifyError::AudienceMismatch);
        }

        // 3. Purpose match (endpoint's expected purpose). Belt-and-braces: we
        // also confirm it's in the allow-list, defending against a verifier
        // configured to accept a purpose that the issuance side wouldn't mint.
        if env.purpose != expected_purpose {
            return Err(VerifyError::PurposeMismatch);
        }
        if !self.allowed_purposes.contains(&env.purpose) {
            return Err(VerifyError::UnknownPurpose);
        }

        // 4. Issuer match.
        if env.issuer != self.issuer {
            return Err(VerifyError::IssuerMismatch);
        }

        // 5. Resolve DID document (only its roster version and this
        //    device's key are read).
        let (roster_version, pubkey) = self
            .resolver
            .resolve_signer(&env.did, &assertion.device_id)
            .await?;

        // 6. Find device in roster.
        let pubkey = pubkey.ok_or(VerifyError::DeviceNotInRoster)?;

        // 7. Verify ECDSA P-256 signature against the canonical bytes of the
        //    embedded envelope.
        //
        //    Defense-in-depth: ECDSA signatures are malleable — for any valid
        //    (r, s), (r, -s mod n) is also valid. We enforce the canonical
        //    "low-s" form by rejecting any signature where `s` is in the
        //    upper half of the curve order. The `p256` crate's
        //    `SigningKey::sign()` already produces low-s by default, so
        //    legitimate clients are unaffected; an attacker who flipped `s`
        //    to its high counterpart gets `SignatureInvalid`. This kills the
        //    ECDSA malleability attack vector at the verifier.
        //
        //    `VerifyingKey::from_sec1_bytes` validates the point is on the
        //    curve and is not the identity — required for ECDSA safety.
        //    `roster_key` is that decode, remembered by the exact bytes.
        //    `verify_es256` checks the length, the scalars and low-s, then
        //    the signature itself.
        let verifying_key = roster_key(&pubkey)?;
        let canonical = env.canonical_bytes();
        verify_es256(&pubkey, &verifying_key, &canonical, &assertion.signature)?;

        // 8. Consume the nonce (atomic check-and-delete). This is the one
        //    state mutation. By placing it after the signature verification
        //    we avoid burning a nonce on a corrupted-network-packet failure.
        //
        // 9. Tamper check, in the same store call: the envelope the verifier
        //    issued must equal the envelope embedded in the signed
        //    assertion. Defends against the case where a client signs a
        //    forged envelope that happens to share the issued random bytes
        //    but tampered audience/purpose/timestamps. Without this check,
        //    the signature verifies against the embedded (tampered) bytes but
        //    the user authorized something else.
        //
        //    The comparison needs the stored envelope, so it cannot run
        //    before the store is asked; `consume_issued` takes the nonce only
        //    when the two match. Before, the nonce was taken first, so an
        //    envelope signed by any rostered device of any DID, carrying
        //    someone else's nonce bytes, burned that person's nonce and only
        //    then failed MalformedEnvelope. The errors are the same as before:
        //    MalformedNonce, NonceNotFound, NonceExpired, then
        //    MalformedEnvelope.
        let now = self.clock.now_secs();
        self.nonce_store.consume_issued(env, now).await?;

        Ok(VerifiedIdentity {
            did: env.did.clone(),
            device_id: assertion.device_id.clone(),
            purpose: env.purpose.clone(),
            roster_version,
        })
    }

    /// Verify a [`RosterUpdate`] envelope. Used by the proxy's
    /// `/v1/internal/roster-update` endpoint to authorize a roster
    /// mutation before it lands in `kms_did_documents`.
    ///
    /// Unlike [`Self::verify`], a `RosterUpdate` carries its own
    /// freshness window (`signed_at` ±
    /// [`ROSTER_SIGNED_AT_TOLERANCE_SECS`]) instead of a nonce — roster
    /// mutations are a slower-cadence operation than per-call banking
    /// assertions, and the nonce dance would force every joining device
    /// to round-trip the proxy before it could be added by a sibling.
    ///
    /// Checks (in order):
    /// 1. Shape validation via [`RosterUpdate::validate`].
    /// 2. Resolve the DID document — [`VerifyError::DidNotFound`] if
    ///    the DID hasn't been bootstrapped.
    /// 3. `update.prior_version == did_doc.roster_version`
    ///    ([`VerifyError::StaleRosterVersion`] otherwise).
    /// 4. `update.signer_device_id` is in the **prior** roster
    ///    ([`VerifyError::DeviceNotInRoster`] otherwise).
    /// 5. ECDSA P-256 signature over `update.canonical_bytes()`
    ///    verifies under the signer's prior-roster pubkey, low-s
    ///    canonical form enforced.
    /// 6. `|now - signed_at| <= ROSTER_SIGNED_AT_TOLERANCE_SECS`
    ///    ([`VerifyError::RosterTimestampOutOfRange`] otherwise).
    ///
    /// Returns the verified `(signer_device_id, new_roster_version)` on
    /// success — the proxy passes both to the store + audit log.
    pub async fn verify_roster_update(
        &self,
        update: &RosterUpdate,
    ) -> Result<VerifiedRosterUpdate, VerifyError> {
        // 1. Shape.
        update.validate()?;
        self.verify_roster_update_over(update, update.canonical_bytes()).await
    }

    /// Verify a v2 roster envelope (ADR 0017 §5): every check of
    /// [`Self::verify_roster_update`] over the v2 canonical bytes, then the
    /// post-quantum proof against `prior_pq`, the keys the registry holds for
    /// the DID now (`None` if it holds none: this envelope is the binding).
    ///
    /// The caller (the registry) is the anchor: it passes the stored keys, and
    /// refuses a v1 envelope for a DID that has some.
    pub async fn verify_roster_update_v2(
        &self,
        update: &RosterUpdateV2,
        prior_pq: Option<&PqKeys>,
    ) -> Result<VerifiedRosterUpdate, VerifyError> {
        update.validate()?;
        let canonical = update.canonical_bytes();
        let verified = self.verify_roster_update_over(&update.update, canonical).await?;
        verify_pq_roster_proof(update, &canonical, prior_pq)?;
        Ok(verified)
    }

    /// Checks 2 to 6 of [`Self::verify_roster_update`], with the ES256
    /// signature verified over `canonical` (v1 or v2 bytes).
    async fn verify_roster_update_over(
        &self,
        update: &RosterUpdate,
        canonical: [u8; 32],
    ) -> Result<VerifiedRosterUpdate, VerifyError> {
        // 2. Resolve current DID document.
        //    Only its roster version and the signer's key are read.
        let (roster_version, signer_pubkey) = self
            .resolver
            .resolve_signer(&update.did, &update.signer_device_id)
            .await?;

        // 3. Monotonic version match against the on-server roster.
        if update.prior_version != roster_version {
            return Err(VerifyError::StaleRosterVersion);
        }

        // 4. Signer must be in the PRIOR roster (the roster that's
        //    currently authoritative — what the resolver just returned).
        let signer_pubkey = signer_pubkey.ok_or(VerifyError::DeviceNotInRoster)?;

        // 5. ECDSA P-256 signature, low-s enforced (matches the
        //    SignedAssertion verifier's malleability defense).
        let verifying_key = roster_key(&signer_pubkey)?;
        verify_es256(&signer_pubkey, &verifying_key, &canonical, &update.signature)?;

        // 6. Freshness window. Done LAST so a slightly-stale signature
        //    can't burn server resources on the resolver round-trip —
        //    but we do the cheap shape + version checks before the
        //    resolver call too. Net: an attacker forging a fresh
        //    timestamp still pays the signature-verify cost.
        let now = self.clock.now_secs();
        let skew = now.abs_diff(update.signed_at);
        if skew > ROSTER_SIGNED_AT_TOLERANCE_SECS {
            return Err(VerifyError::RosterTimestampOutOfRange);
        }

        Ok(VerifiedRosterUpdate {
            did: update.did.clone(),
            signer_device_id: update.signer_device_id.clone(),
            new_roster_version: update.new_version,
        })
    }
}

/// Successful outcome of [`Verifier::verify_roster_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRosterUpdate {
    /// The DID whose roster is being mutated.
    pub did: String,
    /// The device that signed this update — must have been in the prior
    /// roster. Logged for audit.
    pub signer_device_id: String,
    /// The new `roster_version` the store should set on success.
    /// Equals `update.new_version`.
    pub new_roster_version: u64,
}

/// A roster key's SEC1 bytes as a verifying key (prepared for
/// `mata_ecdsa::verify_prehash_prepared`), or
/// [`VerifyError::SignatureInvalid`] when they are not a point on the curve:
/// `VerifyingKey::from_sec1_bytes`, remembered by the exact bytes.
fn roster_key(sec1: &[u8]) -> Result<Arc<PreparedKey>, VerifyError> {
    crate::keys::decode_sec1(sec1).ok_or(VerifyError::SignatureInvalid)
}

/// The ES256 check every roster signature goes through, in this order: the
/// signature is 64 bytes, its scalars are valid, `s` is low (ECDSA
/// signatures are malleable, so the high-s twin of a valid signature is
/// refused), and it verifies over `prehash` under `key`, which the caller
/// decoded from `sec1`. Every failure is [`VerifyError::SignatureInvalid`].
///
/// A signature that verified before for the exact same key bytes, hash and
/// signature bytes is not verified again (see [`crate::verified`]); it is
/// looked up only after the shape checks above passed, and recorded only
/// after the full verification succeeded.
fn verify_es256(
    sec1: &[u8],
    key: &PreparedKey,
    prehash: &[u8; 32],
    sig: &[u8],
) -> Result<(), VerifyError> {
    let sig_bytes: [u8; 64] = sig.try_into().map_err(|_| VerifyError::SignatureInvalid)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| VerifyError::SignatureInvalid)?;
    // `normalize_s` returns Some(new) if the input is high-s, in which case
    // we reject; None if already low.
    if signature.normalize_s().is_some() {
        return Err(VerifyError::SignatureInvalid);
    }
    let seen = crate::verified::entry(sec1, prehash, &sig_bytes);
    if seen.as_ref().is_some_and(crate::verified::verified_before) {
        return Ok(());
    }
    mata_ecdsa::verify_prehash_prepared(key, prehash, &signature)
        .map_err(|_| VerifyError::SignatureInvalid)?;
    if let Some(e) = seen {
        crate::verified::remember(e);
    }
    Ok(())
}

// ── Genesis: the self-certifying bootstrap (did_document_v2.md §"Post-transition bootstrap") ──

/// The DID a P-256 public key names: `did:mata:` + base58 of the 33-byte
/// **compressed** SEC1 point. Accepts a 65-byte uncompressed or 33-byte compressed
/// key; anything else is not a key. This is the one place the string ↔ key
/// binding is computed, so a registry, a wallet and a verifier cannot disagree.
pub fn did_from_pubkey_sec1(pubkey: &[u8]) -> Result<String, VerifyError> {
    Ok(did_of_key(roster_key(pubkey)?.verifying_key()))
}

/// Room for the base58 of a 33-byte compressed point: bs58's own bound for
/// 33 bytes (the most it can need is 46 digits).
const DID_SUFFIX_ROOM: usize = 50;

/// The DID a decoded key names, built in one allocation.
fn did_of_key(vk: &VerifyingKey) -> String {
    let compressed = vk.to_encoded_point(true);
    let mut did = String::with_capacity("did:mata:".len() + DID_SUFFIX_ROOM);
    did.push_str("did:mata:");
    // Infallible for 33 bytes; bs58's `into_string` unwraps the same call.
    bs58::encode(compressed.as_bytes())
        .onto(&mut did)
        .expect("a compressed key fits its base58 bound");
    did
}

/// `did_of_key(vk) == did`, without building the DID string: the base58 is
/// written to the stack and compared with the text after `did:mata:`.
fn key_names_did(vk: &VerifyingKey, did: &str) -> bool {
    let compressed = vk.to_encoded_point(true);
    let mut suffix = [0u8; DID_SUFFIX_ROOM];
    match bs58::encode(compressed.as_bytes()).onto(&mut suffix[..]) {
        Ok(n) => did
            .strip_prefix("did:mata:")
            .is_some_and(|rest| rest.as_bytes() == &suffix[..n]),
        // Cannot happen for 33 bytes; answer the long way rather than guess.
        Err(_) => did_of_key(vk) == did,
    }
}

/// The inverse: the genesis public key a key-derived DID *is*, as 65-byte SEC1 uncompressed.
///
/// Kept beside [`did_from_pubkey_sec1`] because the two are one binding read in two
/// directions, and the string-to-key rule must live in exactly one place. A legacy
/// `did:mata:<uuid>` carries no key and is [`VerifyError::MalformedDid`]: a caller shaped
/// like that cannot be proven to hold any key from the DID alone, and a verifier must say
/// so rather than guess.
pub fn pubkey_sec1_from_did(did: &str) -> Result<Vec<u8>, VerifyError> {
    let suffix = did.strip_prefix("did:mata:").ok_or(VerifyError::MalformedDid)?;
    // DIDs arrive in network messages, and base58 decoding costs the square
    // of the text's length. 33 bytes are at most 46 base58 digits (leading
    // '1's included), so a longer suffix can never name a key: it is refused
    // before any decoding.
    if suffix.len() > DID_SUFFIX_ROOM {
        return Err(VerifyError::MalformedDid);
    }
    // Decoded onto a fixed 33-byte buffer: text that decodes to more bytes
    // stops with an error as soon as the buffer is full, and text that
    // decodes to fewer is refused by the count, as the length check on a
    // Vec refused both.
    // Only the compressed SEC1 tags (0x02, 0x03): a DID is always that form
    // (`did_from_pubkey_sec1`), and the compact point (0x05, x only) that
    // `from_sec1_bytes` also accepts would be a second DID for the same key.
    let mut bytes = [0u8; 33];
    match bs58::decode(suffix).onto(&mut bytes[..]) {
        Ok(33) if matches!(bytes[0], 0x02 | 0x03) => {}
        _ => return Err(VerifyError::MalformedDid),
    }
    let vk = crate::keys::decode_sec1(&bytes[..]).ok_or(VerifyError::MalformedDid)?;
    Ok(vk.verifying_key().to_encoded_point(false).as_bytes().to_vec())
}

/// Verify a **genesis** roster envelope — a [`RosterUpdate`] with `prior_version == 0`
/// and `new_version == 1` — with no prior document to consult. There is none: this
/// is how a DID comes into existence without a Supabase JWT or any other bearer.
///
/// The trust comes from the DID itself. The signer must be an entry of the new
/// roster, and that entry's public key must *derive the DID being claimed*
/// ([`did_from_pubkey_sec1`]); the signature is then verified under that key with
/// the same canonical bytes, low-s rule and freshness window as every other roster
/// update. Nobody can bootstrap a DID they do not hold the key for.
///
/// Pure: `now_unix` is a parameter, exactly like [`Verifier::verify_roster_update`].
pub fn verify_genesis(
    update: &RosterUpdate,
    now_unix: u64,
) -> Result<VerifiedRosterUpdate, VerifyError> {
    // 1. Shape — the same envelope, at version 0 → 1.
    update.validate()?;
    verify_genesis_over(update, update.canonical_bytes(), now_unix)
}

/// [`verify_genesis`] for a v2 envelope: a DID born with post-quantum keys.
/// The genesis key signs the v2 canonical bytes, and the proof is a binding
/// (the new pair and root both sign).
pub fn verify_genesis_v2(
    update: &RosterUpdateV2,
    now_unix: u64,
) -> Result<VerifiedRosterUpdate, VerifyError> {
    update.validate()?;
    let canonical = update.canonical_bytes();
    let verified = verify_genesis_over(&update.update, canonical, now_unix)?;
    verify_pq_roster_proof(update, &canonical, None)?;
    Ok(verified)
}

/// The post-quantum proof rules of ADR 0017 §5, over a v2 envelope's
/// canonical bytes, against the keys the registry holds now.
///
/// - `prior: None` (the binding): the new pair signs (possession) and the new
///   root signs.
/// - `prior: Some(keys)`: the held pair signs; if the envelope changes the
///   keys, the held root signs too.
/// - A rotation (`prior: Some(keys)` and the envelope changes them) also
///   proves the new keys are held, as the binding does: the new pair signs
///   (`new_pair_signature`) if the pair changes, the new root
///   (`new_root_signature`) if the root changes. There is no unbind, so
///   without this a rotation to a mistyped or foreign key, authorised by
///   the held keys alone, would lock the DID's roster for good: only the
///   new pair can sign the next update.
///
/// A signature offered where none is required is still checked (the new-key
/// signatures against the envelope's keys). Every failure is
/// [`VerifyError::SignatureInvalid`], as for the ES256 half.
pub fn verify_pq_roster_proof(
    update: &RosterUpdateV2,
    canonical: &[u8; 32],
    prior: Option<&PqKeys>,
) -> Result<(), VerifyError> {
    let proof = &update.pq_proof;
    let new = &update.pq;
    let (pair_key, root_key, root_required) = match prior {
        None => (&new.pair_key, &new.root_key, true),
        Some(held) => (&held.pair_key, &held.root_key, held != new),
    };
    // Every failure here is the same SignatureInvalid, so the order of the
    // checks cannot change the answer: a required root signature that is
    // absent decides it before the pair is verified (an ML-DSA-87 and a P-384
    // verify, and for a key not seen before its decode and matrix expansion).
    if root_required && proof.root_signature.is_none() {
        return Err(VerifyError::SignatureInvalid);
    }
    if !mid_verify::pq::pair::verify(pair_key, PQ_ROSTER_PAIR_CONTEXT, canonical, &proof.pair_signature) {
        return Err(VerifyError::SignatureInvalid);
    }
    let root_ok = |key: &[u8], sig: &[u8]| mid_verify::pq::root_sig::verify(key, PQ_ROSTER_ROOT_CONTEXT, canonical, sig);
    let pair_ok = |key: &[u8], sig: &[u8]| mid_verify::pq::pair::verify(key, PQ_ROSTER_PAIR_CONTEXT, canonical, sig);
    check_optional(root_key, proof.root_signature.as_deref(), root_required, &root_ok)?;
    // At the binding the two signatures above are already the new keys'.
    let (new_pair_required, new_root_required) = match prior {
        None => (false, false),
        Some(held) => (held.pair_key != new.pair_key, held.root_key != new.root_key),
    };
    check_optional(&new.pair_key, proof.new_pair_signature.as_deref(), new_pair_required, &pair_ok)?;
    check_optional(&new.root_key, proof.new_root_signature.as_deref(), new_root_required, &root_ok)
}

/// One optional signature of a post-quantum proof: checked under `key` when
/// offered, and a failure when it is required and missing.
fn check_optional(
    key: &[u8],
    sig: Option<&[u8]>,
    required: bool,
    verify: impl Fn(&[u8], &[u8]) -> bool,
) -> Result<(), VerifyError> {
    match sig {
        Some(sig) if verify(key, sig) => Ok(()),
        Some(_) => Err(VerifyError::SignatureInvalid),
        None if required => Err(VerifyError::SignatureInvalid),
        None => Ok(()),
    }
}

/// Checks 1b to 5 of [`verify_genesis`], with the signature over `canonical`.
fn verify_genesis_over(
    update: &RosterUpdate,
    canonical: [u8; 32],
    now_unix: u64,
) -> Result<VerifiedRosterUpdate, VerifyError> {
    if update.prior_version != 0 || update.new_version != 1 {
        return Err(VerifyError::NonMonotonicVersion);
    }
    if update.new_roster.is_empty() {
        return Err(VerifyError::DeviceNotInRoster);
    }

    // 2. The signer is in the roster it is creating…
    let signer = update
        .new_roster
        .iter()
        .find(|e| e.device_id == update.signer_device_id)
        .ok_or(VerifyError::DeviceNotInRoster)?;

    // 3. …and its key IS the DID. A key-derived DID is the whole authorization.
    //    The key is decoded once, for this and for the signature.
    let verifying_key = roster_key(&signer.pubkey)?;
    if !key_names_did(verifying_key.verifying_key(), &update.did) {
        return Err(VerifyError::SignatureInvalid);
    }

    // 4. Signature: low-s only, prehash over the canonical bytes.
    verify_es256(&signer.pubkey, &verifying_key, &canonical, &update.signature)?;

    // 5. Freshness — the same 300 s window a roster update gets.
    if now_unix.abs_diff(update.signed_at) > ROSTER_SIGNED_AT_TOLERANCE_SECS {
        return Err(VerifyError::RosterTimestampOutOfRange);
    }

    Ok(VerifiedRosterUpdate {
        did: update.did.clone(),
        signer_device_id: update.signer_device_id.clone(),
        new_roster_version: update.new_version,
    })
}

#[cfg(test)]
mod genesis_tests {
    use super::*;
    use kms_types::RosterEntry;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;

    const NOW: u64 = 1_788_470_400;

    fn device() -> (SigningKey, Vec<u8>) {
        let key = SigningKey::random(&mut OsRng);
        let pubkey = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        assert_eq!(pubkey.len(), 65);
        (key, pubkey)
    }

    fn genesis_for(key: &SigningKey, pubkey: &[u8], did: &str, signer_id: &str) -> RosterUpdate {
        let mut u = RosterUpdate {
            envelope_version: RosterUpdate::CURRENT_VERSION,
            envelope_type: RosterUpdate::TYPE.to_string(),
            did: did.to_string(),
            prior_version: 0,
            new_version: 1,
            new_roster: vec![RosterEntry {
                device_id: "dev-1".into(),
                pubkey: pubkey.to_vec(),
                added_at: NOW,
                label: "laptop".into(),
            }],
            signed_at: NOW,
            signer_device_id: signer_id.to_string(),
            signature: Vec::new(),
        };
        let sig: Signature = key.sign_prehash(&u.canonical_bytes()).unwrap();
        // hazmat signing does not normalize; the wallet path does, so match it here.
        let sig = sig.normalize_s().unwrap_or(sig);
        u.signature = sig.to_bytes().to_vec();
        u
    }

    #[test]
    fn a_key_derived_did_is_a_valid_base58_did() {
        let (_, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        assert!(kms_types::is_valid_did(&did), "{did}");
        // compressed input names the same DID
        let vk = VerifyingKey::from_sec1_bytes(&pubkey).unwrap();
        let compressed = vk.to_encoded_point(true);
        assert_eq!(did_from_pubkey_sec1(compressed.as_bytes()).unwrap(), did);
        assert!(did_from_pubkey_sec1(&[4u8; 10]).is_err(), "not a key");
    }

    #[test]
    fn a_compact_sec1_did_is_not_a_second_name_for_the_same_key() {
        let (_, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        assert_eq!(pubkey_sec1_from_did(&did).unwrap(), pubkey);
        let vk = VerifyingKey::from_sec1_bytes(&pubkey).unwrap();
        let mut compact: [u8; 33] = vk.to_encoded_point(true).as_bytes().try_into().unwrap();
        compact[0] = 0x05;
        assert!(VerifyingKey::from_sec1_bytes(&compact).is_ok(), "p256 takes the compact form, so the tag check is what refuses it");
        let alias = format!("did:mata:{}", bs58::encode(compact).into_string());
        assert_eq!(pubkey_sec1_from_did(&alias), Err(VerifyError::MalformedDid));
    }

    #[test]
    fn a_self_signed_genesis_by_the_key_that_names_the_did_verifies() {
        let (key, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let u = genesis_for(&key, &pubkey, &did, "dev-1");
        let v = verify_genesis(&u, NOW + 10).unwrap();
        assert_eq!(v.did, did);
        assert_eq!(v.new_roster_version, 1);
        assert_eq!(v.signer_device_id, "dev-1");
    }

    #[test]
    fn a_did_the_key_does_not_name_is_refused() {
        let (key, pubkey) = device();
        let (_, other_pubkey) = device();
        let someone_else = did_from_pubkey_sec1(&other_pubkey).unwrap();
        // the signature is genuine, but this key does not own that DID
        let u = genesis_for(&key, &pubkey, &someone_else, "dev-1");
        assert!(matches!(
            verify_genesis(&u, NOW),
            Err(VerifyError::SignatureInvalid)
        ));
    }

    #[test]
    fn a_signer_outside_the_new_roster_is_refused() {
        let (key, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let u = genesis_for(&key, &pubkey, &did, "not-in-roster");
        assert!(matches!(
            verify_genesis(&u, NOW),
            Err(VerifyError::DeviceNotInRoster)
        ));
    }

    #[test]
    fn only_zero_to_one_is_a_genesis() {
        let (key, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let mut u = genesis_for(&key, &pubkey, &did, "dev-1");
        u.prior_version = 1;
        u.new_version = 2;
        let sig: Signature = key.sign_prehash(&u.canonical_bytes()).unwrap();
        // hazmat signing does not normalize; the wallet path does, so match it here.
        let sig = sig.normalize_s().unwrap_or(sig);
        u.signature = sig.to_bytes().to_vec();
        assert!(matches!(
            verify_genesis(&u, NOW),
            Err(VerifyError::NonMonotonicVersion)
        ));
    }

    #[test]
    fn a_tampered_or_stale_genesis_is_refused() {
        let (key, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let mut tampered = genesis_for(&key, &pubkey, &did, "dev-1");
        tampered.new_roster[0].label = "renamed after signing".into();
        assert!(matches!(
            verify_genesis(&tampered, NOW),
            Err(VerifyError::SignatureInvalid)
        ));

        let stale = genesis_for(&key, &pubkey, &did, "dev-1");
        assert!(matches!(
            verify_genesis(&stale, NOW + ROSTER_SIGNED_AT_TOLERANCE_SECS + 1),
            Err(VerifyError::RosterTimestampOutOfRange)
        ));
    }

    #[test]
    fn a_high_s_signature_is_refused_even_though_it_would_verify() {
        let (key, pubkey) = device();
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let mut u = genesis_for(&key, &pubkey, &did, "dev-1");
        // flip s to its high counterpart (n - s): mathematically valid, canonically not
        let sig = Signature::from_slice(&u.signature).unwrap();
        let high_s = -*sig.s();
        let high = Signature::from_scalars(sig.r().to_bytes(), high_s.to_bytes()).unwrap();
        u.signature = high.to_bytes().to_vec();
        assert!(matches!(
            verify_genesis(&u, NOW),
            Err(VerifyError::SignatureInvalid)
        ));
    }

    /// **One binding, two directions.** A DID made from a key must give that key back,
    /// and a DID that carries no key must say so instead of inventing one.
    #[test]
    fn a_key_derived_did_round_trips_to_its_key() {
        use p256::ecdsa::SigningKey;
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let sec1 = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let did = did_from_pubkey_sec1(&sec1).unwrap();
        assert_eq!(pubkey_sec1_from_did(&did).unwrap(), sec1);
        assert!(
            matches!(
                pubkey_sec1_from_did("did:mata:63c58bf2-ddfe-426c-9476-2f1625bc3f12"),
                Err(VerifyError::MalformedDid)
            ),
            "a legacy uuid DID carries no key"
        );
    }

    /// `pubkey_sec1_from_did` as it was: decode the whole suffix to a Vec,
    /// then check the length. The oracle for the bounded decode.
    fn old_pubkey_from_did(did: &str) -> Result<Vec<u8>, VerifyError> {
        let suffix = did.strip_prefix("did:mata:").ok_or(VerifyError::MalformedDid)?;
        let bytes = bs58::decode(suffix).into_vec().map_err(|_| VerifyError::MalformedDid)?;
        if bytes.len() != 33 {
            return Err(VerifyError::MalformedDid);
        }
        let vk = VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| VerifyError::MalformedDid)?;
        Ok(vk.to_encoded_point(false).as_bytes().to_vec())
    }

    /// A DID from the network with a huge suffix is refused at once. Before,
    /// the whole suffix was base58-decoded first (time that grows with the
    /// square of its length: 100,000 characters took seconds), and only
    /// then refused for not being 33 bytes.
    #[test]
    fn an_overlong_did_is_refused_without_decoding_it() {
        for c in ["z", "1", "2"] {
            let did = format!("did:mata:{}", c.repeat(100_000));
            let started = std::time::Instant::now();
            assert!(matches!(pubkey_sec1_from_did(&did), Err(VerifyError::MalformedDid)));
            assert!(
                started.elapsed() < std::time::Duration::from_secs(1),
                "{c}: took {:?}",
                started.elapsed()
            );
        }
    }

    /// The bounded decode answers exactly as the Vec decode did: real DIDs,
    /// every length around the 46-digit bound, leading '1's (zero bytes),
    /// digits that overflow 33 bytes, characters outside base58, a uuid DID.
    #[test]
    fn the_bounded_decode_matches_the_vec_decode() {
        let mut dids: Vec<String> = Vec::new();
        for seed in 1u8..=40 {
            let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
            let full = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
            let did = did_from_pubkey_sec1(&full).unwrap();
            let suffix = did.strip_prefix("did:mata:").unwrap().to_string();
            dids.push(format!("did:mata:1{suffix}"));
            dids.push(format!("did:mata:{suffix}1"));
            dids.push(format!("did:mata:{}", &suffix[1..]));
            dids.push(did);
        }
        for len in 0usize..=60 {
            for c in ['1', '2', 'z', 'Z', '0', 'l', '-'] {
                dids.push(format!("did:mata:{}", c.to_string().repeat(len)));
            }
        }
        for bytes in [vec![0u8; 33], vec![0xffu8; 33], vec![0xffu8; 34], vec![2u8; 32], {
            let mut v = vec![0u8; 33];
            v[0] = 2;
            v[32] = 1;
            v
        }] {
            dids.push(format!("did:mata:{}", bs58::encode(&bytes).into_string()));
        }
        dids.push("did:mata:63c58bf2-ddfe-426c-9476-2f1625bc3f12".into());
        dids.push("did:mata:".into());
        dids.push("not-a-did".into());
        for did in &dids {
            assert_eq!(pubkey_sec1_from_did(did), old_pubkey_from_did(did), "{did}");
        }
        // The real DIDs really decode (the comparison above is not all errors).
        assert!(dids.iter().filter(|d| pubkey_sec1_from_did(d).is_ok()).count() >= 40);
    }

    /// The DID as it was built: `format!` around `into_string`.
    fn old_did(pubkey: &[u8]) -> Result<String, VerifyError> {
        let vk = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| VerifyError::SignatureInvalid)?;
        let compressed = vk.to_encoded_point(true);
        Ok(format!("did:mata:{}", bs58::encode(compressed.as_bytes()).into_string()))
    }

    /// One decode and a stack comparison give the same DID and the same
    /// verdict as building the string and comparing it.
    #[test]
    fn the_did_check_without_a_string_matches_the_string_compare() {
        for seed in 1u8..=40 {
            let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
            let vk = *sk.verifying_key();
            let full = vk.to_encoded_point(false).as_bytes().to_vec();
            let short = vk.to_encoded_point(true).as_bytes().to_vec();
            let did = old_did(&full).unwrap();
            assert_eq!(did_from_pubkey_sec1(&full).unwrap(), did);
            assert_eq!(did_from_pubkey_sec1(&short).unwrap(), did);
            let other = old_did(
                SigningKey::from_slice(&[seed + 100; 32])
                    .unwrap()
                    .verifying_key()
                    .to_encoded_point(true)
                    .as_bytes(),
            )
            .unwrap();
            let suffix = did.strip_prefix("did:mata:").unwrap().to_string();
            let candidates = [
                did.clone(),
                other,
                suffix.clone(),
                format!("did:mata:{}", &suffix[..suffix.len() - 1]),
                format!("{did}1"),
                format!("DID:MATA:{suffix}"),
                format!(" {did}"),
                "did:mata:".to_string(),
                String::new(),
            ];
            for candidate in &candidates {
                assert_eq!(
                    key_names_did(&vk, candidate),
                    old_did(&full).unwrap() == *candidate,
                    "{candidate}"
                );
            }
        }
        assert!(did_from_pubkey_sec1(&[4u8; 65]).is_err());
    }
}

#[cfg(test)]
mod es256_tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;

    fn key(seed: u8) -> (SigningKey, Vec<u8>) {
        let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
        let sec1 = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        (sk, sec1)
    }

    fn low_s(sk: &SigningKey, prehash: &[u8; 32]) -> Vec<u8> {
        let sig: Signature = sk.sign_prehash(prehash).unwrap();
        sig.normalize_s().unwrap_or(sig).to_bytes().to_vec()
    }

    /// The checks without the remembered set: what `verify_es256` was before.
    fn plain(sec1: &[u8], prehash: &[u8; 32], sig: &[u8]) -> Result<(), VerifyError> {
        let vk = VerifyingKey::from_sec1_bytes(sec1).map_err(|_| VerifyError::SignatureInvalid)?;
        let sig_bytes: [u8; 64] = sig.try_into().map_err(|_| VerifyError::SignatureInvalid)?;
        let signature =
            Signature::from_slice(&sig_bytes).map_err(|_| VerifyError::SignatureInvalid)?;
        if signature.normalize_s().is_some() {
            return Err(VerifyError::SignatureInvalid);
        }
        mata_ecdsa::verify_prehash(&vk, prehash, &signature)
            .map_err(|_| VerifyError::SignatureInvalid)
    }

    fn remembered(sec1: &[u8], prehash: &[u8; 32], sig: &[u8]) -> Result<(), VerifyError> {
        let vk = roster_key(sec1)?;
        verify_es256(sec1, &vk, prehash, sig)
    }

    /// Remembering a signature never changes a verdict: on a first sight, on
    /// a repeat, and for every near miss of a remembered signature (another
    /// hash, another key, the same key compressed, a flipped bit, the high-s
    /// twin, a truncated signature).
    #[test]
    fn remembered_verdicts_equal_full_verification() {
        for seed in 1u8..=8 {
            let (sk, sec1) = key(seed);
            let (_, other) = key(seed + 100);
            let compressed = VerifyingKey::from_sec1_bytes(&sec1)
                .unwrap()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec();
            let prehash = [seed.wrapping_mul(31); 32];
            let mut other_hash = prehash;
            other_hash[31] ^= 1;
            let sig = low_s(&sk, &prehash);
            let mut flipped = sig.clone();
            flipped[40] ^= 1;
            let parsed = Signature::from_slice(&sig).unwrap();
            let high = Signature::from_scalars(parsed.r().to_bytes(), (-*parsed.s()).to_bytes())
                .unwrap()
                .to_bytes()
                .to_vec();
            let cases: Vec<(&[u8], [u8; 32], Vec<u8>)> = vec![
                (sec1.as_slice(), prehash, sig.clone()),
                (sec1.as_slice(), other_hash, sig.clone()),
                (other.as_slice(), prehash, sig.clone()),
                (compressed.as_slice(), prehash, sig.clone()),
                (sec1.as_slice(), prehash, flipped),
                (sec1.as_slice(), prehash, high),
                (sec1.as_slice(), prehash, sig[..63].to_vec()),
                (sec1.as_slice(), prehash, vec![0u8; 64]),
            ];
            for round in 0..3 {
                for (i, (k, h, s)) in cases.iter().enumerate() {
                    assert_eq!(
                        remembered(k, h, s),
                        plain(k, h, s),
                        "seed {seed}, round {round}, case {i}"
                    );
                }
            }
            assert!(remembered(&sec1, &prehash, &sig).is_ok());
        }
    }

    /// A replayed roster envelope is still refused for everything outside
    /// the signature: a remembered signature does not lift the freshness
    /// window.
    #[test]
    fn a_remembered_genesis_signature_still_meets_the_freshness_window() {
        let (sk, pubkey) = key(77);
        let did = did_from_pubkey_sec1(&pubkey).unwrap();
        let mut u = RosterUpdate {
            envelope_version: RosterUpdate::CURRENT_VERSION,
            envelope_type: RosterUpdate::TYPE.to_string(),
            did,
            prior_version: 0,
            new_version: 1,
            new_roster: vec![kms_types::RosterEntry {
                device_id: "dev-1".into(),
                pubkey: pubkey.clone(),
                added_at: 1_788_470_400,
                label: "laptop".into(),
            }],
            signed_at: 1_788_470_400,
            signer_device_id: "dev-1".into(),
            signature: Vec::new(),
        };
        u.signature = low_s(&sk, &u.canonical_bytes());
        assert!(verify_genesis(&u, 1_788_470_400).is_ok());
        assert!(verify_genesis(&u, 1_788_470_400).is_ok());
        assert!(matches!(
            verify_genesis(&u, 1_788_470_400 + ROSTER_SIGNED_AT_TOLERANCE_SECS + 1),
            Err(VerifyError::RosterTimestampOutOfRange)
        ));
    }
}
