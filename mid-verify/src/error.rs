//! Typed error variants for the mID verifier.
//!
//! Every variant maps to a specific failure mode so the RP backend can
//! react distinctly (log it, return 401 with a specific code, alert a
//! security team). Generic catch-alls like `Other` are deliberately
//! avoided — production code reading `match err { ... }` should never
//! hit a fallback.

use thiserror::Error;

/// The single error type returned by [`crate::verify_mid_response`].
///
/// `#[non_exhaustive]` since 0.3.0 (ADR 0017 added the `Pq*` variants): match
/// with a wildcard arm, so later variants are not a breaking change.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifyError {
    // ─── JWS shape / encoding ──────────────────────────────────────────────
    /// The JWT string did not have exactly 3 dot-separated segments.
    #[error("invalid JWS compact form: expected 3 segments, got {0}")]
    InvalidJwsShape(usize),

    /// One of the base64url segments failed to decode.
    #[error("base64url decoding failed for {segment} segment: {source}")]
    Base64Decode {
        /// Which segment failed: "header", "payload", or "signature".
        segment: &'static str,
        /// The underlying base64 error.
        source: base64::DecodeError,
    },

    /// The JWS header was not valid JSON or did not declare `alg: ES256`.
    #[error("invalid or unsupported JWS header (alg must be ES256, typ must be JWT)")]
    InvalidJwsHeader,

    /// The JWT payload JSON was not parseable into a [`mid_issuer::MidJwtPayload`].
    #[error("JWT payload JSON malformed: {0}")]
    PayloadJson(#[from] serde_json::Error),

    // ─── Metadata checks ───────────────────────────────────────────────────
    /// The `aud` claim did not match the verifier's expected audience.
    #[error("audience mismatch: expected `{expected}`, got `{actual}`")]
    AudienceMismatch {
        /// What the RP configured.
        expected: String,
        /// What the JWT carried.
        actual: String,
    },

    /// The `nonce` claim did not match the nonce the RP issued for this
    /// session — possible replay attempt or stale tab.
    #[error("nonce mismatch — possible replay or stale request")]
    NonceMismatch,

    /// The JWT's `exp` is in the past relative to the verifier's clock.
    #[error("token expired: exp={exp}, now={now}")]
    Expired {
        /// JWT's expiry claim.
        exp: u64,
        /// Verifier's wall clock.
        now: u64,
    },

    /// The JWT's `iat` is too far in the future for the verifier's clock
    /// skew tolerance — possible attacker producing forward-dated tokens
    /// or genuine clock skew.
    #[error("token issued too far in the future: iat={iat}, now={now}, max skew {max_skew_secs}s")]
    NotYetValid {
        /// JWT's issued-at claim.
        iat: u64,
        /// Verifier's wall clock.
        now: u64,
        /// Verifier's configured skew tolerance.
        max_skew_secs: u64,
    },

    // ─── Key decoding ──────────────────────────────────────────────────────
    /// The DID's base58 suffix did not decode to a valid P-256 public key.
    /// Either the DID is malformed or it's from a non-mID identity system.
    #[error("DID `{did}` does not encode a valid P-256 public key")]
    MalformedDid {
        /// The DID that failed to decode.
        did: String,
    },

    /// A verification method's `publicKeyMultibase` did not decode to a
    /// valid P-256 public key.
    #[error("verification method `{vm_id}` has an invalid public_key_multibase")]
    MalformedVmPubkey {
        /// The VM ID whose pubkey failed to decode.
        vm_id: String,
    },

    /// A base64url-encoded signature was not 64 bytes (the expected
    /// `r || s` form for ES256).
    #[error("signature has wrong length: expected 64 bytes, got {actual}")]
    SignatureWrongLength {
        /// The length actually decoded.
        actual: usize,
    },

    /// The signature was 64 bytes but `r`/`s` are not valid P-256 scalars
    /// (zero, >= curve order). Often means the wallet returned a placeholder
    /// all-zero signature (vault locked / sign failed).
    #[error("signature bytes are not a valid P-256 r||s (zero or out-of-range scalar)")]
    SignatureInvalidScalars,

    // ─── Size ──────────────────────────────────────────────────────────────
    /// The roster history is larger than any real account's: more chain
    /// links than [`crate::checks::MAX_CHAIN_LINKS`], or one roster with more
    /// verification methods than [`crate::checks::MAX_ROSTER_METHODS`].
    /// Refused before any signature is checked, since every link costs a
    /// full signature verification.
    #[error("roster history too large: {count} {what}, at most {max} allowed")]
    RosterTooLarge {
        /// What was counted: `"chain links"` or `"verification methods in one roster"`.
        what: &'static str,
        /// How many the token carried.
        count: usize,
        /// The most allowed.
        max: usize,
    },

    // ─── Cryptographic checks ──────────────────────────────────────────────
    /// The genesis roster's self-signature did not verify against the key
    /// recoverable from the DID. Either the genesis roster was tampered
    /// with or the signature is from a different key — the user does not
    /// hold the genesis key.
    #[error("genesis roster self-signature is invalid (does not verify against key encoded in DID)")]
    GenesisSignatureInvalid,

    /// The genesis roster names a different DID than the token's issuer. A
    /// genesis roster is the start of its own DID's history, and every MATA
    /// app makes it for that DID.
    #[error("the genesis roster names {genesis_did}, not the issuer")]
    GenesisDidMismatch {
        /// The DID the genesis roster names.
        genesis_did: String,
    },

    /// The genesis roster's version is not 1. Every genesis roster is
    /// version 1; the first chain link is version 2.
    #[error("genesis roster has version {got}, expected 1")]
    GenesisVersionNotOne {
        /// The version it carried.
        got: u64,
    },

    /// A roster chain entry was signed by a verification method that is
    /// not present in the prior entry's roster — the chain is broken.
    #[error(
        "chain entry version {entry_version} signed by `{signer_kid}`, which is not in the prior roster"
    )]
    ChainSignerNotInPriorRoster {
        /// The version of the chain entry whose signer is unknown.
        entry_version: u64,
        /// The signer_kid that doesn't appear in the prior roster.
        signer_kid: String,
    },

    /// A roster chain entry's signature did not verify against the
    /// claimed signer's public key. Either the entry was tampered with
    /// or the signature is from a different key.
    #[error("chain entry version {entry_version} has an invalid signature")]
    ChainSignatureInvalid {
        /// The chain entry version that failed signature verification.
        entry_version: u64,
    },

    /// Chain versions did not strictly increase. Indicates a stolen
    /// device trying to bundle an older roster envelope as the head, or
    /// a malformed chain.
    #[error(
        "chain version not strictly monotonic: entry version {entry_version} <= prior version {prior_version}"
    )]
    ChainVersionNotMonotonic {
        /// The non-monotonic entry's version.
        entry_version: u64,
        /// The prior entry's version (must be < entry_version).
        prior_version: u64,
    },

    /// The verification method that signed the JWT is not present in the
    /// head roster — the signing device has been revoked.
    #[error(
        "current verification method `{vm_id}` is not in the head roster — device has been revoked"
    )]
    CurrentVmNotInHeadRoster {
        /// The VM ID that's not in the head roster.
        vm_id: String,
    },

    /// The JWS outer signature did not verify against the embedded
    /// verification method's public key.
    #[error("JWS outer signature did not verify against the embedded verification method")]
    JwtSignatureInvalid,

    // ─── Optional rollback detection ───────────────────────────────────────
    /// The current roster version is less than the highest the RP has
    /// seen for this DID — possible stolen-device replay of an old
    /// (pre-revocation) roster envelope.
    ///
    /// This variant is NEVER produced by [`crate::verify_mid_response`]
    /// directly; the RP uses [`crate::VerifiedMid::check_rollback`] after
    /// looking up `last_seen_version` from its own per-DID store.
    #[error("rollback detected: current version {current} < last seen {last_seen}")]
    RollbackDetected {
        /// The current head roster version from the verified JWT.
        current: u64,
        /// The highest version this RP has seen for this DID.
        last_seen: u64,
    },

    /// The token's roster history does not contain the exact roster the RP saw
    /// last at `version`: another history was branched off an older roster.
    /// Returned by [`crate::VerifiedMid::check_continuity`]. A device removed at
    /// some version, but listed in an earlier one, can sign its own later
    /// versions from that earlier roster; only the content of the version the RP
    /// already saw tells the two histories apart.
    #[error("roster fork detected: this token's history differs from the one seen at version {version}")]
    ForkDetected {
        /// The version the RP recorded, whose roster this token does not carry.
        version: u64,
    },

    // ─── Roster v2: post-quantum proofs (ADR 0017) ───────────────────────────
    /// A bound roster breaks the shape rules (ADR 0017 rule 2): no pair, too
    /// many pairs, not exactly one root, or a method of another DID.
    #[error("roster v{version} is not a valid post-quantum roster: {reason}")]
    PqShape {
        /// The roster version at fault.
        version: u64,
        /// What is wrong with it.
        reason: &'static str,
    },

    /// The proofs name a different DID than the token's issuer.
    #[error("post-quantum proofs are for a different DID than the token")]
    PqProofDidMismatch,

    /// A roster version that needs a post-quantum proof has none.
    #[error("roster v{version} carries no post-quantum proof")]
    PqProofMissing {
        /// The version without a proof.
        version: u64,
    },

    /// A proof was offered for a version that needs none (before the binding,
    /// at or below the RP's verified mark, absent, or out of order).
    #[error("a post-quantum proof for roster v{version} was not asked for")]
    PqProofUnexpected {
        /// The version of the unexpected proof.
        version: u64,
    },

    /// A proof field is not valid base64url of the right length.
    #[error("the post-quantum proof for roster v{version} has a malformed {what}")]
    PqProofMalformed {
        /// The roster version.
        version: u64,
        /// Which field.
        what: &'static str,
    },

    /// The proof names a signer that is not a post-quantum method of the
    /// roster the rules require (this roster at the binding, the prior one after).
    #[error("roster v{version}: post-quantum signer `{kid}` is not in the roster it must come from")]
    PqSignerNotInRoster {
        /// The roster version.
        version: u64,
        /// The kid the proof named.
        kid: String,
    },

    /// The key in the proof does not open the method's commitment.
    #[error("roster v{version}: the key offered for `{kid}` does not match its commitment")]
    PqCommitmentMismatch {
        /// The roster version.
        version: u64,
        /// The method's kid.
        kid: String,
    },

    /// A post-quantum signature did not verify.
    #[error("roster v{version}: the post-quantum {which} signature is invalid")]
    PqSignatureInvalid {
        /// The roster version.
        version: u64,
        /// `"pair"`, `"root"`, `"token"`, or `"new pair"` / `"new root"` for
        /// the signature of a key the version brings in.
        which: &'static str,
    },

    /// A roster version brings in a post-quantum key (a pair or root whose
    /// commitment the prior roster does not hold; at the binding, a pair
    /// besides the one that signed) and the proof carries no signature by
    /// that key over the version (ADR 0017 rule 4). Without it the prior
    /// keys alone could move the roster to a key nobody holds.
    #[error("roster v{version} brings in post-quantum key `{kid}` without that key's signature")]
    PqNewKeySignatureMissing {
        /// The roster version.
        version: u64,
        /// The new method's kid.
        kid: String,
    },

    /// A bound roster's sign-in carried no post-quantum signature over the
    /// token itself (ADR 0017 rule 8).
    #[error("the post-quantum proofs do not sign this token")]
    PqTokenProofMissing,

    /// A version that changes the post-quantum methods, or the binding
    /// version, carries no root signature.
    #[error("roster v{version} changes the post-quantum keys without a root signature")]
    PqRootSignatureMissing {
        /// The roster version.
        version: u64,
    },

    /// A relying party that has seen this DID bound was shown a sign-in
    /// without valid proofs (ADR 0017 §4, the ratchet).
    #[error("this identity is post-quantum bound since roster v{bound_at}; the sign-in did not prove it")]
    PqDowngrade {
        /// The version at which the RP first saw the binding.
        bound_at: u64,
    },

    /// A roster chain entry names a different DID than the token's issuer.
    #[error("roster chain entry v{entry_version} names {entry_did}, not the issuer")]
    ChainEntryDidMismatch {
        /// The entry's version.
        entry_version: u64,
        /// The DID the entry names.
        entry_did: String,
    },
}
