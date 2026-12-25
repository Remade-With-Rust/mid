//! Roster v2: the post-quantum checks of ADR 0017.
//!
//! A bound roster carries commitment methods (`mid_issuer::pq`); the keys and
//! signatures travel beside the token as [`PqRosterProofs`]. This module
//! checks those proofs against a roster chain **that the ES256 checks have
//! already accepted** ([`crate::verify_mid_response_pq`] runs both in order),
//! enforcing the rules of ADR 0017 §3:
//!
//! 1. no pair method anywhere: `Unbound`, and any proof offered is an error;
//! 2. from the binding version `b` on, every roster holds 1 to
//!    [`MAX_PAIR_METHODS`] pair methods and exactly one root method;
//! 3. version `b` is signed by a pair method in itself (proof of possession)
//!    and by its root;
//! 4. every later version is signed by a pair method in the **prior** roster,
//!    plus the prior root when the post-quantum methods change; and every
//!    post-quantum key a version brings in (a commitment the prior roster
//!    does not hold; at the binding, any pair besides the one that signed)
//!    signs that version too, as the binding's keys sign the binding, so no
//!    version can move the roster to a key nobody holds;
//! 5. each key opens its method's commitment and each signature verifies,
//!    both halves of the pair (low-s P-384, canonical ML-DSA-87 encoding);
//! 6. proofs cover exactly the versions asked for, ascending, for this DID;
//! 7. a relying party that already verified through version `a` asks only for
//!    versions above `a`;
//! 8. a bound roster's sign-in also carries a pair signature over the token's
//!    own signing input, by a pair method in the head roster, so the sign-in
//!    is post-quantum and not only the roster it names.
//!
//! Verification is byte-compatible with `mata_pqc::sig` and `mata_pqc::slh`
//! (pinned by a cross-test in the MATA workspace). It is reimplemented here,
//! verify-only, because this crate is published and `mata-pqc` is not.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use mid_issuer::pq::{
    commitment_matches, is_pq_method, PqRootProof, PqRosterProof, PqRosterProofs, MAX_PAIR_METHODS,
    PAIR_CONTEXT, PAIR_KEY_LEN, PAIR_SIG_LEN, ROOT_CONTEXT, ROOT_KEY_LEN, ROOT_SIG_LEN,
    TOKEN_CONTEXT, VM_TYPE_PQ_PAIR, VM_TYPE_PQ_ROOT,
};
use mid_issuer::{canonical, EmbeddedGenesisRoster, EmbeddedRosterChainEntry, VerificationMethod};

use crate::error::VerifyError;
use crate::PqAnchor;

/// What the post-quantum check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqRosterStatus {
    /// No roster in the chain holds a post-quantum pair method.
    Unbound,
    /// The chain is bound from `binding_version`, but no proofs were offered,
    /// so nothing post-quantum was checked. A relying party that has already
    /// seen this DID bound must refuse this (ADR 0017 §4).
    BoundUnproven {
        /// The first roster version holding a pair method.
        binding_version: u64,
    },
    /// The chain is bound from `binding_version`, every version above the
    /// caller's `verified_through` (and from `binding_version` on) carried a
    /// valid proof, and so did the token (rule 8).
    Bound {
        /// The first roster version holding a pair method.
        binding_version: u64,
        /// The head roster's version.
        head_version: u64,
    },
}

/// One roster of the chain: its version, methods, and where the bytes its
/// proofs sign come from.
struct Roster<'a> {
    version: u64,
    methods: &'a [VerificationMethod],
    source: Source<'a>,
}

/// The roster a [`Roster`] was read from.
enum Source<'a> {
    Genesis(&'a EmbeddedGenesisRoster),
    Entry(&'a EmbeddedRosterChainEntry),
}

impl Roster<'_> {
    /// The bytes this roster's proofs sign: its ADR 0005 canonical bytes.
    /// Built only for a version that needs a proof, so a sign-in with no new
    /// versions, a downgrade or an early refusal serialises no roster.
    fn message(&self) -> Vec<u8> {
        match self.source {
            Source::Genesis(genesis) => canonical::genesis_canonical_bytes(genesis),
            Source::Entry(entry) => canonical::chain_entry_canonical_bytes(entry),
        }
    }
}

fn rosters<'a>(
    genesis: &'a EmbeddedGenesisRoster,
    chain: &'a [EmbeddedRosterChainEntry],
) -> Vec<Roster<'a>> {
    let mut out = Vec::with_capacity(1 + chain.len());
    out.push(Roster {
        version: genesis.version,
        methods: &genesis.verification_methods,
        source: Source::Genesis(genesis),
    });
    for entry in chain {
        out.push(Roster {
            version: entry.version,
            methods: &entry.verification_methods,
            source: Source::Entry(entry),
        });
    }
    out
}

/// How many of `methods` are of `vm_type`.
fn count_of_type(methods: &[VerificationMethod], vm_type: &str) -> usize {
    methods.iter().filter(|vm| vm.vm_type == vm_type).count()
}

/// The post-quantum methods of a roster, as a sorted set of
/// `(id, type, key string)`, to tell whether they changed between versions.
fn pq_set(methods: &[VerificationMethod]) -> Vec<(&str, &str, &str)> {
    let mut set: Vec<(&str, &str, &str)> = methods
        .iter()
        .filter(|vm| vm.vm_type == VM_TYPE_PQ_PAIR || vm.vm_type == VM_TYPE_PQ_ROOT)
        .map(|vm| (vm.id.as_str(), vm.vm_type.as_str(), vm.public_key_multibase.as_str()))
        .collect();
    set.sort_unstable();
    set
}

/// The ADR 0017 checks over an ES256-verified roster chain.
///
/// **Call only with a genesis and chain the ES256 checks already accepted**
/// (as [`crate::verify_mid_response_pq`] does). This function checks the
/// post-quantum layer, not the chain's ES256 signatures.
///
/// - `proofs: None` reports the binding without checking it
///   ([`PqRosterStatus::BoundUnproven`] or [`PqRosterStatus::Unbound`]).
/// - `verified_through: Some(a)`: the caller (an RP's anchor) has already
///   verified the chain's proofs through version `a`, so proofs are required
///   only for versions above `a`.
/// - `signing_input` is the token's `<header_b64>.<payload_b64>`; a bound
///   roster's proofs must sign it (rule 8). `None` checks the roster
///   versions only: for a proof store (the registry's published proofs,
///   ADR 0017 wallet section), never for a sign-in.
pub fn check_pq_roster(
    did: &str,
    genesis: &EmbeddedGenesisRoster,
    chain: &[EmbeddedRosterChainEntry],
    proofs: Option<&PqRosterProofs>,
    verified_through: Option<u64>,
    signing_input: Option<&str>,
) -> Result<PqRosterStatus, VerifyError> {
    // A history larger than any real account's is refused before any work,
    // as the ES256 checks refuse it (a proof store calls this directly).
    crate::checks::check_roster_size(genesis, chain)?;
    let rosters = rosters(genesis, chain);
    let head_version = rosters.last().map(|r| r.version).unwrap_or(genesis.version);

    // The binding version: the first roster with a pair method.
    let Some(b_index) = rosters
        .iter()
        .position(|r| r.methods.iter().any(|vm| vm.vm_type == VM_TYPE_PQ_PAIR))
    else {
        // Rule 1. A root method alone is not a binding, and is malformed.
        if let Some(r) = rosters.iter().find(|r| r.methods.iter().any(|vm| vm.vm_type == VM_TYPE_PQ_ROOT)) {
            return Err(VerifyError::PqShape { version: r.version, reason: "a root method without a pair method" });
        }
        if let Some(first) = proofs.and_then(|p| p.proofs.first()) {
            return Err(VerifyError::PqProofUnexpected { version: first.version });
        }
        return Ok(PqRosterStatus::Unbound);
    };
    let binding_version = rosters[b_index].version;
    if let Some(r) = rosters[..b_index].iter().find(|r| r.methods.iter().any(|vm| vm.vm_type == VM_TYPE_PQ_ROOT)) {
        return Err(VerifyError::PqShape { version: r.version, reason: "a root method before the binding" });
    }

    // Rule 2, structural, over every roster from the binding on (cheap: no crypto).
    for r in &rosters[b_index..] {
        let pairs = count_of_type(r.methods, VM_TYPE_PQ_PAIR);
        let roots = count_of_type(r.methods, VM_TYPE_PQ_ROOT);
        if pairs == 0 {
            return Err(VerifyError::PqShape { version: r.version, reason: "the post-quantum pair was removed" });
        }
        if pairs > MAX_PAIR_METHODS {
            return Err(VerifyError::PqShape { version: r.version, reason: "too many pair methods" });
        }
        if roots != 1 {
            return Err(VerifyError::PqShape { version: r.version, reason: "a bound roster needs exactly one root method" });
        }
        for vm in r.methods.iter().filter(|vm| vm.vm_type == VM_TYPE_PQ_PAIR || vm.vm_type == VM_TYPE_PQ_ROOT) {
            let owned = vm.id.strip_prefix(did).is_some_and(|rest| rest.starts_with('#'));
            if vm.controller != did || !owned {
                return Err(VerifyError::PqShape { version: r.version, reason: "a post-quantum method of another DID" });
            }
        }
    }

    // Rule 6/7: the versions that need a proof. A wallet cannot know an RP's
    // mark before sign-in (the RP does not know the DID yet), so a full set
    // from the binding on is always accepted, and checked in full; a set
    // starting above the mark is the incremental form.
    let full_set = proofs
        .and_then(|p| p.proofs.first())
        .is_some_and(|p| p.version == binding_version);
    let floor = if full_set { 0 } else { verified_through.unwrap_or(0) };
    let needed: Vec<usize> = (b_index..rosters.len()).filter(|&i| rosters[i].version > floor).collect();

    let Some(proofs) = proofs else {
        // Even with no new roster versions, the token itself must be proved
        // (rule 8), so a bound sign-in always carries a proofs document.
        return Ok(PqRosterStatus::BoundUnproven { binding_version });
    };
    if proofs.did != did {
        return Err(VerifyError::PqProofDidMismatch);
    }
    // Coverage first, before any signature is checked: walk both lists in
    // step and name the first version that is missing or not asked for.
    for k in 0..needed.len().max(proofs.proofs.len()) {
        match (needed.get(k).map(|&i| rosters[i].version), proofs.proofs.get(k).map(|p| p.version)) {
            (Some(want), Some(got)) if want == got => {}
            (Some(want), Some(got)) if got > want => return Err(VerifyError::PqProofMissing { version: want }),
            (Some(want), None) => return Err(VerifyError::PqProofMissing { version: want }),
            (_, Some(got)) => return Err(VerifyError::PqProofUnexpected { version: got }),
            (None, None) => unreachable!("k is below the longer length"),
        }
    }

    // Rule 8 is checked first among the signatures: it is the one every
    // sign-in carries, and the cheapest refusal for a token it does not sign.
    if let Some(signing_input) = signing_input {
        check_token_proof(did, rosters.last().expect("the genesis roster is always present"), proofs, signing_input)?;
    }

    // Only a sign-in sees the same roster proofs again (every first sign-in
    // at each relying party carries them), so only a sign-in remembers them.
    // A proof store checks each published proof once: there the digest would
    // be pure cost (about 30 KB hashed per SLH-DSA proof), so it is skipped.
    let remember = signing_input.is_some();
    for (&i, proof) in needed.iter().zip(proofs.proofs.iter()) {
        let r = &rosters[i];
        let message = r.message();
        if i == b_index {
            // Rule 3: possession by a pair in this roster, plus its root.
            check_pair(did, r, &message, r.methods, proof, remember)?;
            check_root(did, r, &message, r.methods, proof, true, remember)?;
            // The two keys that just signed are proved held; any other pair
            // the binding brings in must sign too.
            let proved: Vec<&VerificationMethod> = signer(did, &proof.pair_kid, VM_TYPE_PQ_PAIR, r.methods)
                .into_iter()
                .chain(proof.root.as_ref().and_then(|root| signer(did, &root.root_kid, VM_TYPE_PQ_ROOT, r.methods)))
                .collect();
            check_new_keys(did, r, &message, &proved, proof, remember)?;
        } else {
            // Rule 4: a pair from the prior roster; the prior root if the
            // post-quantum methods changed.
            let prior = &rosters[i - 1];
            check_pair(did, r, &message, prior.methods, proof, remember)?;
            let changed = pq_set(prior.methods) != pq_set(r.methods);
            check_root(did, r, &message, prior.methods, proof, changed, remember)?;
            // And every key this version brings in signs it (decided
            // 2026-12-24): the prior keys alone could otherwise move the
            // roster to a mistyped or foreign key, which then holds the
            // ratchet, and the person could never change the roster again.
            let proved: Vec<&VerificationMethod> = prior.methods.iter().filter(|vm| is_pq_method(vm)).collect();
            check_new_keys(did, r, &message, &proved, proof, remember)?;
        }
    }

    Ok(PqRosterStatus::Bound { binding_version, head_version })
}

/// [`check_pq_roster`] against what a relying party recorded (ADR 0017 §4):
/// the post-quantum layer of every token type that carries an mID roster
/// (sign-in tokens here, `mata-sign` statements), checked the same way.
///
/// - The RP's mark is honoured only for a DID it recorded as bound, and never
///   below the binding: a stale or hand-edited anchor cannot skip the binding
///   proof itself.
/// - Once bound, only [`PqRosterStatus::Bound`] at the same binding version is
///   accepted; anything else is [`VerifyError::PqDowngrade`] (the ratchet).
///
/// Same precondition as [`check_pq_roster`]: the ES256 checks have already
/// accepted this genesis and chain.
pub fn check_pq_against_anchor(
    did: &str,
    genesis: &EmbeddedGenesisRoster,
    chain: &[EmbeddedRosterChainEntry],
    proofs: Option<&PqRosterProofs>,
    anchor: PqAnchor,
    signing_input: &str,
) -> Result<PqRosterStatus, VerifyError> {
    let verified_through = match (anchor.bound_at, anchor.verified_through) {
        (Some(bound_at), Some(through)) if through >= bound_at => Some(through),
        _ => None,
    };
    let status = check_pq_roster(did, genesis, chain, proofs, verified_through, Some(signing_input))?;
    match (anchor.bound_at, status) {
        (None, _) => Ok(status),
        // The binding is part of the history the RP anchored: the same
        // history binds at the same version. A different one is another
        // history, which is what a forger without the post-quantum key shows.
        (Some(bound_at), PqRosterStatus::Bound { binding_version, .. }) if binding_version == bound_at => Ok(status),
        (Some(bound_at), _) => Err(VerifyError::PqDowngrade { bound_at }),
    }
}

/// The ES256 half of a roster chain with no token around it: the genesis
/// self-signature under the DID's key and every link under a device of the
/// link before it, exactly as the sign-in checks run them. Returns
/// `(version, hash)` for every roster, genesis first.
///
/// For a store of published proofs (the registry), which must check that a
/// chain is the DID's own before checking proofs over it.
pub fn verify_roster_chain(
    did: &str,
    genesis: &EmbeddedGenesisRoster,
    chain: &[EmbeddedRosterChainEntry],
) -> Result<Vec<(u64, [u8; 32])>, VerifyError> {
    // The size first: it only counts, and every link costs a signature check.
    crate::checks::check_roster_size(genesis, chain)?;
    // Kept with its own error, as before; the sign-in checks below now
    // refuse a genesis of another DID (or another version) too.
    if genesis.did != did {
        return Err(VerifyError::GenesisSignatureInvalid);
    }
    // The same checks the sign-in path runs on a token's payload, over the
    // parts as they are, without copying them into one.
    let mut hashes = vec![(genesis.version, crate::checks::genesis_verified_hash_parts(did, genesis)?)];
    crate::checks::roster_chain_hashes_parts(did, genesis, chain, &mut hashes)?;
    Ok(hashes)
}

/// Rule 8: a pair method in the head roster signed this token's signing input.
fn check_token_proof(
    did: &str,
    head: &Roster<'_>,
    proofs: &PqRosterProofs,
    signing_input: &str,
) -> Result<(), VerifyError> {
    let token = proofs.token.as_ref().ok_or(VerifyError::PqTokenProofMissing)?;
    let vm = signer(did, &token.pair_kid, VM_TYPE_PQ_PAIR, head.methods).ok_or(VerifyError::PqSignerNotInRoster {
        version: head.version,
        kid: token.pair_kid.clone(),
    })?;
    let key = decode_fixed::<PAIR_KEY_LEN>(&token.pair_key, head.version, "token pair key")?;
    if !pair::commitment_matches(&key, &vm.public_key_multibase) {
        return Err(VerifyError::PqCommitmentMismatch { version: head.version, kid: token.pair_kid.clone() });
    }
    let sig = decode_fixed::<PAIR_SIG_LEN>(&token.signature, head.version, "token signature")?;
    if !pair::verify(&key, TOKEN_CONTEXT, signing_input.as_bytes(), &sig) {
        return Err(VerifyError::PqSignatureInvalid { version: head.version, which: "token" });
    }
    Ok(())
}

/// Length of the unpadded base64url form of `n` bytes.
///
/// Unpadded base64url gives each decodable length exactly one decoded length
/// (4k characters are 3k bytes, 4k+2 are 3k+1, 4k+3 are 3k+2, and 4k+1 never
/// decodes), so a string of any other length either fails to decode or
/// decodes to a length other than `n`. The decoders below check this length
/// first: every such string gets the same error as decoding it would give.
const fn encoded_len(n: usize) -> usize {
    (4 * n + 2) / 3
}

/// `b64` decoded to exactly `len` bytes, or [`VerifyError::PqProofMalformed`].
/// For the 29,792-byte SLH-DSA signature, too large for the stack.
fn decode(b64: &str, version: u64, what: &'static str, len: usize) -> Result<Vec<u8>, VerifyError> {
    if b64.len() != encoded_len(len) {
        return Err(VerifyError::PqProofMalformed { version, what });
    }
    let mut out = vec![0u8; len];
    match URL_SAFE_NO_PAD.decode_slice(b64, &mut out) {
        Ok(n) if n == len => Ok(out),
        _ => Err(VerifyError::PqProofMalformed { version, what }),
    }
}

/// [`decode`] into a stack array, for the fixed-size keys and signatures.
fn decode_fixed<const N: usize>(b64: &str, version: u64, what: &'static str) -> Result<[u8; N], VerifyError> {
    if b64.len() != encoded_len(N) {
        return Err(VerifyError::PqProofMalformed { version, what });
    }
    let mut out = [0u8; N];
    match URL_SAFE_NO_PAD.decode_slice(b64, &mut out) {
        Ok(n) if n == N => Ok(out),
        _ => Err(VerifyError::PqProofMalformed { version, what }),
    }
}

/// The method `<did>#<kid>` of `vm_type` among `signers`.
fn signer<'a>(
    did: &str,
    kid: &str,
    vm_type: &str,
    signers: &'a [VerificationMethod],
) -> Option<&'a VerificationMethod> {
    // Exact `<did>#<kid>`, as the ES256 chain check matches signers.
    signers.iter().find(|vm| vm.vm_type == vm_type && is_did_kid(&vm.id, did, kid))
}

/// Whether `id == format!("{did}#{kid}")`, without building the string: the
/// right length, `did` at the start, `#` right after it, `kid` at the end.
/// With the length fixed, those three cover every byte of `id` exactly once.
fn is_did_kid(id: &str, did: &str, kid: &str) -> bool {
    id.len() == did.len() + 1 + kid.len()
        && id.starts_with(did)
        && id.as_bytes()[did.len()] == b'#'
        && id.ends_with(kid)
}

/// What one kind of post-quantum roster signature is called in errors.
struct Names {
    key: &'static str,
    signature: &'static str,
    which: &'static str,
}

const PAIR_NAMES: Names = Names { key: "pair key", signature: "pair signature", which: "pair" };
const ROOT_NAMES: Names = Names { key: "root key", signature: "root signature", which: "root" };
const NEW_PAIR_NAMES: Names = Names { key: "new pair key", signature: "new pair signature", which: "new pair" };
const NEW_ROOT_NAMES: Names = Names { key: "new root key", signature: "new root signature", which: "new root" };

fn check_pair(
    did: &str,
    r: &Roster<'_>,
    message: &[u8],
    signers: &[VerificationMethod],
    proof: &PqRosterProof,
    remember: bool,
) -> Result<(), VerifyError> {
    check_pair_signature(
        did,
        r,
        message,
        signers,
        &proof.pair_kid,
        &proof.pair_key,
        &proof.pair_signature,
        &PAIR_NAMES,
        remember,
    )
    .map(|_| ())
}

/// One pair signature over `r`: `kid` names a pair method among `signers`,
/// the key opens its commitment, and the signature verifies under
/// [`PAIR_CONTEXT`] over `message`. Gives the method it verified against.
/// `remember` as in `remembered::verify`: only a sign-in remembers.
#[allow(clippy::too_many_arguments)]
fn check_pair_signature<'a>(
    did: &str,
    r: &Roster<'_>,
    message: &[u8],
    signers: &'a [VerificationMethod],
    kid: &str,
    key_b64: &str,
    sig_b64: &str,
    names: &Names,
    remember: bool,
) -> Result<&'a VerificationMethod, VerifyError> {
    let vm = signer(did, kid, VM_TYPE_PQ_PAIR, signers).ok_or_else(|| VerifyError::PqSignerNotInRoster {
        version: r.version,
        kid: kid.to_string(),
    })?;
    let key = decode_fixed::<PAIR_KEY_LEN>(key_b64, r.version, names.key)?;
    if !pair::commitment_matches(&key, &vm.public_key_multibase) {
        return Err(VerifyError::PqCommitmentMismatch { version: r.version, kid: kid.to_string() });
    }
    let sig = decode_fixed::<PAIR_SIG_LEN>(sig_b64, r.version, names.signature)?;
    if !remembered::verify(remember, b"pair", &key, PAIR_CONTEXT, message, &sig, pair::verify) {
        return Err(VerifyError::PqSignatureInvalid { version: r.version, which: names.which });
    }
    Ok(vm)
}

/// One root signature over `r`, as [`check_pair_signature`] for the root,
/// under [`ROOT_CONTEXT`].
fn check_root_signature<'a>(
    did: &str,
    r: &Roster<'_>,
    message: &[u8],
    signers: &'a [VerificationMethod],
    root: &PqRootProof,
    names: &Names,
    remember: bool,
) -> Result<&'a VerificationMethod, VerifyError> {
    let vm = signer(did, &root.root_kid, VM_TYPE_PQ_ROOT, signers).ok_or_else(|| VerifyError::PqSignerNotInRoster {
        version: r.version,
        kid: root.root_kid.clone(),
    })?;
    let key = decode_fixed::<ROOT_KEY_LEN>(&root.root_key, r.version, names.key)?;
    if !commitment_matches(VM_TYPE_PQ_ROOT, &key, &vm.public_key_multibase) {
        return Err(VerifyError::PqCommitmentMismatch { version: r.version, kid: root.root_kid.clone() });
    }
    let sig = decode(&root.root_signature, r.version, names.signature, ROOT_SIG_LEN)?;
    if !remembered::verify(remember, b"root", &key, ROOT_CONTEXT, message, &sig, root_sig::verify) {
        return Err(VerifyError::PqSignatureInvalid { version: r.version, which: names.which });
    }
    Ok(vm)
}

/// Rule 4, second half (decided by Tim 2026-12-24): every post-quantum key
/// `r` brings in signs `r`, as the binding's keys sign the binding.
///
/// - `proved`: the methods whose keys are already proved held: the prior
///   roster's post-quantum methods, or at the binding the pair and root that
///   just signed. A method of `r` is **new** when no proved method of its
///   type has its commitment (a renamed method with the same key is not new).
/// - A new pair needs an entry of `new_pairs` naming it, a new root the
///   `new_root`. Both are signed under the ordinary roster contexts over the
///   version's canonical bytes: the statement is the same ("this key approves
///   this roster version"), and the message names the version.
/// - Every signature offered is checked against `r`'s own methods, required
///   or not: a bad signature is a bad proof.
///
/// Missing signatures are found before any is verified, so a short proof
/// costs no signature check. `remember` as for the version's other proofs.
fn check_new_keys(
    did: &str,
    r: &Roster<'_>,
    message: &[u8],
    proved: &[&VerificationMethod],
    proof: &PqRosterProof,
    remember: bool,
) -> Result<(), VerifyError> {
    // A roster holds at most MAX_PAIR_METHODS pairs, so no version brings in
    // more; bounded before any signature is checked.
    if proof.new_pairs.len() > MAX_PAIR_METHODS {
        return Err(VerifyError::PqProofMalformed { version: r.version, what: "new pair list" });
    }
    let is_proved = |vm: &VerificationMethod| {
        proved.iter().any(|p| p.vm_type == vm.vm_type && p.public_key_multibase == vm.public_key_multibase)
    };
    let new: Vec<&VerificationMethod> = r.methods.iter().filter(|&vm| is_pq_method(vm) && !is_proved(vm)).collect();
    let missing = |vm: &VerificationMethod| VerifyError::PqNewKeySignatureMissing {
        version: r.version,
        kid: vm.id.strip_prefix(did).and_then(|rest| rest.strip_prefix('#')).unwrap_or(vm.id.as_str()).to_string(),
    };
    for &vm in &new {
        let named = if vm.vm_type == VM_TYPE_PQ_PAIR {
            proof.new_pairs.iter().any(|p| is_did_kid(&vm.id, did, &p.pair_kid))
        } else {
            proof.new_root.as_ref().is_some_and(|root| is_did_kid(&vm.id, did, &root.root_kid))
        };
        if !named {
            return Err(missing(vm));
        }
    }
    let mut signed: Vec<&VerificationMethod> = Vec::with_capacity(proof.new_pairs.len() + 1);
    for p in &proof.new_pairs {
        signed.push(check_pair_signature(
            did,
            r,
            message,
            r.methods,
            &p.pair_kid,
            &p.pair_key,
            &p.pair_signature,
            &NEW_PAIR_NAMES,
            remember,
        )?);
    }
    if let Some(root) = &proof.new_root {
        signed.push(check_root_signature(did, r, message, r.methods, root, &NEW_ROOT_NAMES, remember)?);
    }
    // A signature counts for the method it verified against. Only a roster
    // listing one id twice can name a method and verify against another.
    for &vm in &new {
        if !signed.contains(&vm) {
            return Err(missing(vm));
        }
    }
    Ok(())
}

fn check_root(
    did: &str,
    r: &Roster<'_>,
    message: &[u8],
    signers: &[VerificationMethod],
    proof: &PqRosterProof,
    required: bool,
    remember: bool,
) -> Result<(), VerifyError> {
    let Some(root) = &proof.root else {
        return if required {
            Err(VerifyError::PqRootSignatureMissing { version: r.version })
        } else {
            Ok(())
        };
    };
    // A root signature offered where none is required is still checked: a
    // proof carrying a bad signature is a bad proof.
    check_root_signature(did, r, message, signers, root, &ROOT_NAMES, remember).map(|_| ())
}

/// Roster proofs that have already verified, remembered.
///
/// A roster's proofs travel with every first sign-in at each relying party,
/// and the registry checks the same published proofs again, so the same pair
/// and SLH-DSA signatures over the same roster bytes were verified in full
/// each time (an SLH-DSA-SHA2-256s verify alone is millions of instructions).
///
/// **Why remembering is sound.** Both verifications are pure functions of the
/// key, the context, the message and the signature. An entry is SHA-256 over
/// a domain tag, the scheme, and each of those four inputs length-prefixed,
/// written only AFTER the verification returned true. So an entry admits
/// precisely inputs that already passed, and any change to one byte of any
/// input misses and is verified in full. Which key must sign (the commitment,
/// the roster that names it) is still decided by the checks around this on
/// every call. Only roster proofs are kept: the token proof (rule 8) signs a
/// new token every time and is never looked up, like the JWS signature in
/// `checks`.
///
/// Only the sign-in path asks (`remember`): a proof store (`signing_input:
/// None`) checks each published proof once, so there the set is neither read
/// nor written and no digest is taken; the verify function runs as before.
///
/// Bounded: at 4,096 entries the set is cleared and refills, so an adversary
/// minting identities can cost memory up to the cap and time no worse than
/// before this existed.
mod remembered {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    use sha2::{Digest, Sha256};

    const CAP: usize = 4096;
    const DOMAIN: &[u8] = b"mid-verify/pq-remembered-proof/v1";

    type Entry = [u8; 32];

    fn set() -> &'static Mutex<HashSet<Entry>> {
        static SET: OnceLock<Mutex<HashSet<Entry>>> = OnceLock::new();
        SET.get_or_init(Default::default)
    }

    fn entry(scheme: &[u8], key: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Entry {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        for part in [scheme, key, ctx, msg, sig] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part);
        }
        h.finalize().into()
    }

    /// `check(key, ctx, msg, sig)`, answered from the set when exactly these
    /// inputs verified under `scheme` before, and remembered when they verify now.
    /// With `remember` false it is `check(key, ctx, msg, sig)` alone.
    pub(super) fn verify(
        remember: bool,
        scheme: &[u8],
        key: &[u8],
        ctx: &[u8],
        msg: &[u8],
        sig: &[u8],
        check: fn(&[u8], &[u8], &[u8], &[u8]) -> bool,
    ) -> bool {
        if !remember {
            return check(key, ctx, msg, sig);
        }
        let e = entry(scheme, key, ctx, msg, sig);
        if set().lock().map(|s| s.contains(&e)).unwrap_or(false) {
            return true;
        }
        if !check(key, ctx, msg, sig) {
            return false;
        }
        if let Ok(mut s) = set().lock() {
            if s.len() >= CAP {
                s.clear();
            }
            s.insert(e);
        }
        true
    }
}

/// ML-DSA-87 + ECDSA P-384 pair verification, byte-compatible with
/// `mata_pqc::sig::PairVerifyingKey::verify`.
pub mod pair {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    use mata_ecdsa::PreparedKey384;
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
    use sha2::{Digest, Sha384};

    const MLDSA87_VK_LEN: usize = 2592;
    const MLDSA87_SIG_LEN: usize = 4627;
    const ECDSA_DOMAIN: &[u8] = b"MATA-PQC-v1/ecdsa-p384";

    /// A pair key that decoded and passed every key check: the ML-DSA-87 key
    /// (with its expanded matrix) and the P-384 point, prepared (its odd
    /// multiples, and those of 2^96, 2^192 and 2^288 times it, made once) so
    /// each verify under it runs a 96-step doubling chain in place of 384;
    /// and the key's commitment text, made the first time it is asked for
    /// (see [`commitment_matches`]).
    type Decoded = Arc<(ml_dsa::VerifyingKey<MlDsa87>, PreparedKey384, OnceLock<String>)>;

    /// The decoded keys, by their exact bytes.
    fn keys() -> &'static Mutex<HashMap<Vec<u8>, Decoded>> {
        static KEYS: OnceLock<Mutex<HashMap<Vec<u8>, Decoded>>> = OnceLock::new();
        KEYS.get_or_init(Default::default)
    }

    /// Whether `multibase` is the pair commitment of `key`: what
    /// `mid_issuer::pq::commitment_matches(VM_TYPE_PQ_PAIR, key, multibase)`
    /// answers, for every input.
    ///
    /// That is SHA-384 over the 2,689-byte key (22 blocks), run on every pair
    /// and token proof though a verifier sees the same few keys again and
    /// again. For a key already in the decoded-key cache (same exact bytes),
    /// its commitment text, `commitment_multibase(VM_TYPE_PQ_PAIR, key)`, is
    /// made once and kept beside it, and `multibase` is compared with it.
    /// `commitment_matches` is equality with that text (pinned by a test in
    /// `mid-issuer`), and the text is a function of the key bytes alone, so
    /// the answer is the same. Any other key is checked as before.
    pub(super) fn commitment_matches(key: &[u8], multibase: &str) -> bool {
        let cached = keys().lock().ok().and_then(|m| m.get(key).cloned());
        match cached {
            Some(d) => *d.2.get_or_init(|| mid_issuer::pq::commitment_multibase(super::VM_TYPE_PQ_PAIR, key)) == *multibase,
            None => super::commitment_matches(super::VM_TYPE_PQ_PAIR, key, multibase),
        }
    }

    /// Most decoded keys kept. One is about 79 KB (the expanded ML-DSA-87
    /// matrix is most of it; the prepared P-384 key is about 3.4 KB of it),
    /// so the cap holds about 5 MB.
    const KEY_CAP: usize = 64;

    /// Whether `sig` is a valid pair signature by `key` over `msg` under `ctx`.
    /// Both halves must verify; a high-s P-384 half or a non-canonical
    /// ML-DSA-87 key encoding is refused.
    pub fn verify(key: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if ctx.len() > 255
            || key.len() != super::PAIR_KEY_LEN
            || sig.len() != super::PAIR_SIG_LEN
        {
            return false;
        }
        let Some(decoded) = decoded_key(key) else {
            return false;
        };
        let (mldsa, ecdsa, _) = &*decoded;
        let (pq_sig, ec_sig) = sig.split_at(MLDSA87_SIG_LEN);
        let pq_ok = EncodedSignature::<MlDsa87>::try_from(pq_sig)
            .ok()
            .and_then(|e| ml_dsa::Signature::<MlDsa87>::decode(&e))
            .is_some_and(|s| mldsa.verify_with_context(msg, ctx, &s));
        // Both halves are required, so a failed ML-DSA-87 half decides the
        // answer and the P-384 half is not run. Every input here is public
        // (key, message, signature), so the time saved tells nothing secret.
        if !pq_ok {
            return false;
        }
        ecdsa_half(ecdsa, ctx, msg, ec_sig)
    }

    /// The P-384 half: `ec_sig` parses, is low-s, and verifies over
    /// `DOMAIN || len(ctx) || ctx || msg` (`ctx` at most 255 bytes).
    ///
    /// The same verdict as `ecdsa.multipart_verify(&[DOMAIN, &[len], ctx,
    /// msg], &sig)`: that takes the SHA-384 digest of the four parts fed in
    /// order (the same bytes as the joined message, without copying it) and
    /// calls `verify_prehash` on it. Here the same digest goes to
    /// `mata_ecdsa::verify_p384_prehash_prepared`, which is `p384`'s
    /// `verify_prehash` verdict for verdict, with the generator's multiple
    /// read from a fixed table and the key's from its prepared multiples.
    fn ecdsa_half(ecdsa: &PreparedKey384, ctx: &[u8], msg: &[u8], ec_sig: &[u8]) -> bool {
        let Some(ec_sig) = p384::ecdsa::Signature::from_slice(ec_sig)
            .ok()
            .filter(|s| s.normalize_s() == *s)
        else {
            return false;
        };
        let mut h = Sha384::new();
        h.update(ECDSA_DOMAIN);
        h.update([ctx.len() as u8]);
        h.update(ctx);
        h.update(msg);
        let digest: [u8; 48] = h.finalize().into();
        mata_ecdsa::verify_p384_prehash_prepared(ecdsa, &digest, &ec_sig).is_ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use p384::ecdsa::signature::{MultipartVerifier as _, Signer as _};
        use p384::ecdsa::{Signature, SigningKey};
        use p384::elliptic_curve::PrimeField as _;

        /// The P-384 half as it was written before: `p384`'s own
        /// `multipart_verify` over the four parts.
        fn old_half(ecdsa: &p384::ecdsa::VerifyingKey, ctx: &[u8], msg: &[u8], ec_sig: &[u8]) -> bool {
            let ctx_len = [ctx.len() as u8];
            let parts: [&[u8]; 4] = [ECDSA_DOMAIN, &ctx_len, ctx, msg];
            Signature::from_slice(ec_sig)
                .ok()
                .filter(|s| s.normalize_s() == *s)
                .is_some_and(|s| ecdsa.multipart_verify(&parts, &s).is_ok())
        }

        /// Same verdict as before on valid low-s and high-s signatures,
        /// other contexts and messages, other keys, flipped bits and
        /// arbitrary bytes, across context lengths 0..=255.
        #[test]
        fn the_p384_half_agrees_with_multipart_verify() {
            let mut seed = 0x9E37_79B9_7F4A_7C15u64;
            let mut next = move || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let (mut accepted, mut rejected) = (0u32, 0u32);
            let other = *SigningKey::from_slice(&[7u8; 48]).unwrap().verifying_key();
            for i in 0..60usize {
                let sk = loop {
                    let mut b = [0u8; 48];
                    for c in b.chunks_mut(8) {
                        c.copy_from_slice(&next().to_le_bytes());
                    }
                    if let Ok(k) = SigningKey::from_slice(&b) {
                        break k;
                    }
                };
                let vk = *sk.verifying_key();
                let ctx: Vec<u8> = (0..[0usize, 1, 17, 255][i % 4]).map(|j| (j * 31 + i) as u8).collect();
                let msg: Vec<u8> = (0..(i * 37) % 300).map(|j| (j ^ i) as u8).collect();
                let mut joined = ECDSA_DOMAIN.to_vec();
                joined.push(ctx.len() as u8);
                joined.extend_from_slice(&ctx);
                joined.extend_from_slice(&msg);
                let sig: Signature = sk.sign(&joined);
                let (r, s) = sig.split_scalars();
                let twin = Signature::from_scalars((*r).to_repr(), (-*s).to_repr()).unwrap();
                let mut flipped = sig.to_bytes();
                flipped[i * 5 % 96] ^= 1 << (i % 8);
                let mut raw = [0u8; 96];
                for c in raw.chunks_mut(8) {
                    c.copy_from_slice(&next().to_le_bytes());
                }
                let mut msg2 = msg.clone();
                msg2.push(1);
                let cases: [(&p384::ecdsa::VerifyingKey, &[u8], &[u8], Vec<u8>); 7] = [
                    (&vk, ctx.as_slice(), msg.as_slice(), sig.to_bytes().to_vec()),
                    (&vk, ctx.as_slice(), msg.as_slice(), twin.to_bytes().to_vec()),
                    (&vk, ctx.as_slice(), msg2.as_slice(), sig.to_bytes().to_vec()),
                    (&vk, &b"other"[..], msg.as_slice(), sig.to_bytes().to_vec()),
                    (&other, ctx.as_slice(), msg.as_slice(), sig.to_bytes().to_vec()),
                    (&vk, ctx.as_slice(), msg.as_slice(), flipped.to_vec()),
                    (&vk, ctx.as_slice(), msg.as_slice(), raw.to_vec()),
                ];
                for (key, c, m, bytes) in &cases {
                    let want = old_half(key, c, m, bytes);
                    let prepared = PreparedKey384::new(key);
                    assert_eq!(ecdsa_half(&prepared, c, m, bytes), want, "case {i}");
                    // The unprepared table verify agrees too.
                    let plain = Signature::from_slice(bytes)
                        .ok()
                        .filter(|s| s.normalize_s() == *s)
                        .is_some_and(|s| {
                            let mut h = Sha384::new();
                            h.update(ECDSA_DOMAIN);
                            h.update([c.len() as u8]);
                            h.update(c);
                            h.update(m);
                            let digest: [u8; 48] = h.finalize().into();
                            mata_ecdsa::verify_p384_prehash(key, &digest, &s).is_ok()
                        });
                    assert_eq!(plain, want, "case {i}, unprepared");
                    if want {
                        accepted += 1;
                    } else {
                        rejected += 1;
                    }
                }
            }
            // Every valid signature, or its twin, is low-s: one of each pair verifies.
            assert!(accepted >= 60, "accepted {accepted}");
            assert!(rejected >= 300, "rejected {rejected}");
        }
    }

    /// [`decode_key`], remembered by the exact key bytes.
    ///
    /// Decoding an ML-DSA-87 key expands its public matrix (56 sampled
    /// polynomials) and hashes the key, which costs more than the signature
    /// check itself, and a verifier sees the same few pair keys on every
    /// sign-in. Decoding is a pure function of the bytes, and only keys that
    /// passed every check are kept, so a hit returns exactly what decoding
    /// would. Bounded: cleared at the cap and refilled.
    fn decoded_key(key: &[u8]) -> Option<Decoded> {
        let keys = keys();
        if let Some(d) = keys.lock().ok().and_then(|m| m.get(key).cloned()) {
            return Some(d);
        }
        let (mldsa, ecdsa) = decode_key(key)?;
        let d: Decoded = Arc::new((mldsa, ecdsa, OnceLock::new()));
        if let Ok(mut m) = keys.lock() {
            if m.len() >= KEY_CAP {
                m.clear();
            }
            m.insert(key.to_vec(), Arc::clone(&d));
        }
        Some(d)
    }

    /// The two halves of a `PAIR_KEY_LEN`-byte pair key, or `None` when the
    /// ML-DSA-87 half is not canonically encoded or the P-384 half is not an
    /// uncompressed point on the curve.
    fn decode_key(key: &[u8]) -> Option<(ml_dsa::VerifyingKey<MlDsa87>, PreparedKey384)> {
        let (pq_key, ec_key) = key.split_at(MLDSA87_VK_LEN);
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(pq_key).ok()?;
        let mldsa = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
        if mldsa.encode().as_slice() != pq_key || ec_key[0] != 0x04 {
            return None;
        }
        // `PreparedKey384::from_sec1_bytes` accepts exactly the keys
        // `VerifyingKey::from_sec1_bytes` does.
        let ecdsa = PreparedKey384::from_sec1_bytes(ec_key).ok()?;
        Some((mldsa, ecdsa))
    }
}

/// SLH-DSA-SHA2-256s verification, byte-compatible with
/// `mata_pqc::slh::RootVerifyingKey::verify`.
pub mod root_sig {
    use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

    /// Whether `sig` is a valid SLH-DSA-SHA2-256s signature by `key` over
    /// `msg` under `ctx` (FIPS 205 pure mode).
    pub fn verify(key: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(vk) = VerifyingKey::<Sha2_256s>::try_from(key) else {
            return false;
        };
        let Ok(sig) = Signature::<Sha2_256s>::try_from(sig) else {
            return false;
        };
        vk.try_verify_with_context(msg, ctx, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn vm(did: &str, kid: &str, vm_type: &str) -> VerificationMethod {
        VerificationMethod {
            id: format!("{did}#{kid}"),
            vm_type: vm_type.into(),
            controller: did.into(),
            public_key_multibase: format!("z{kid}"),
        }
    }

    fn chain_fixture() -> (EmbeddedGenesisRoster, Vec<EmbeddedRosterChainEntry>) {
        let did = "did:mata:test";
        let genesis = EmbeddedGenesisRoster {
            version: 1,
            did: did.into(),
            verification_methods: vec![vm(did, "device-0", "EcdsaSecp256r1VerificationKey2019")],
            signed_at: 10,
            self_signed_by_genesis_key: "sig-1".into(),
        };
        let chain = (2..5u64)
            .map(|v| EmbeddedRosterChainEntry {
                version: v,
                did: did.into(),
                verification_methods: vec![
                    vm(did, "device-0", "EcdsaSecp256r1VerificationKey2019"),
                    vm(did, &format!("pq-{v}"), VM_TYPE_PQ_PAIR),
                    vm(did, "pq-root", VM_TYPE_PQ_ROOT),
                ],
                signed_at: 10 + v,
                signed_by_signer_in_prior_roster: format!("sig-{v}"),
                signer_kid: "device-0".into(),
            })
            .collect();
        (genesis, chain)
    }

    /// A roster's message, built on demand, is the canonical bytes the eager
    /// form built for every roster.
    #[test]
    fn a_roster_message_is_its_canonical_bytes() {
        let (genesis, chain) = chain_fixture();
        let rosters = rosters(&genesis, &chain);
        assert_eq!(rosters.len(), 1 + chain.len());
        assert_eq!(rosters[0].message(), canonical::genesis_canonical_bytes(&genesis));
        for (r, entry) in rosters[1..].iter().zip(&chain) {
            assert_eq!(r.version, entry.version);
            assert_eq!(r.message(), canonical::chain_entry_canonical_bytes(entry));
        }
    }

    /// `is_did_kid` is equality with the formatted id, for ids, DIDs and kids
    /// that overlap, hold `#` themselves, are empty, or are not ASCII.
    #[test]
    fn is_did_kid_is_equality_with_the_formatted_id() {
        let parts = ["", "#", "##", "a", "a#", "#a", "did:mata:x", "did:mata:x#", "pq-0", "pq-0#pq-0", "é", "#é", "dev#0"];
        let mut ids: Vec<String> = Vec::new();
        for a in parts {
            for b in parts {
                ids.push(format!("{a}{b}"));
                ids.push(format!("{a}#{b}"));
                ids.push(format!("{a}##{b}"));
            }
        }
        for id in &ids {
            for did in parts {
                for kid in parts {
                    assert_eq!(is_did_kid(id, did, kid), *id == format!("{did}#{kid}"), "{id:?} {did:?} {kid:?}");
                }
            }
        }
    }

    /// The decoder as it was first written: decode, then check the length.
    fn decode_as_first_written(b64: &str, version: u64, what: &'static str, len: usize) -> Result<Vec<u8>, VerifyError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| VerifyError::PqProofMalformed { version, what })?;
        if bytes.len() != len {
            return Err(VerifyError::PqProofMalformed { version, what });
        }
        Ok(bytes)
    }

    /// Good encodings of 0 to 69 bytes, and every near miss: one character
    /// more or less, padding, the other alphabet, a bad byte, trailing bits.
    fn decode_samples() -> Vec<String> {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE};
        let mut out = vec![String::new()];
        for n in 0..70usize {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + n * 11 + 250) as u8).collect();
            let s = URL_SAFE_NO_PAD.encode(&bytes);
            out.push(s.clone());
            out.push(format!("{s}A"));
            out.push(format!("{s}AA"));
            out.push(format!("{s}="));
            out.push(format!("{s}=="));
            out.push(URL_SAFE.encode(&bytes));
            out.push(STANDARD_NO_PAD.encode(&bytes));
            if let Some(last) = s.len().checked_sub(1) {
                out.push(s[..last].to_string());
                out.push(format!("{}.", &s[..last]));
                out.push(format!("{}=", &s[..last]));
                out.push(format!(" {}", &s[1..]));
                // The last character with every low bit set: trailing bits
                // where the length leaves any.
                out.push(format!("{}_", &s[..last]));
            }
        }
        out
    }

    fn decoders_agree<const N: usize>() {
        for s in decode_samples() {
            let old = format!("{:?}", decode_as_first_written(&s, 7, "thing", N));
            let fixed = format!("{:?}", decode_fixed::<N>(&s, 7, "thing").map(|a| a.to_vec()));
            let vec = format!("{:?}", decode(&s, 7, "thing", N));
            assert_eq!(fixed, old, "{s:?} into {N}");
            assert_eq!(vec, old, "{s:?} into {N}");
        }
    }

    /// Length-first decoding gives the same bytes or the same error as
    /// decoding first, for every sample and every target length.
    #[test]
    fn length_first_decoding_matches_decoding_first() {
        decoders_agree::<0>();
        decoders_agree::<1>();
        decoders_agree::<2>();
        decoders_agree::<3>();
        decoders_agree::<4>();
        decoders_agree::<5>();
        decoders_agree::<47>();
        decoders_agree::<48>();
        decoders_agree::<49>();
        decoders_agree::<64>();
        decoders_agree::<69>();
        assert_eq!(encoded_len(PAIR_KEY_LEN), 3586);
        assert_eq!(encoded_len(PAIR_SIG_LEN), 6298);
        assert_eq!(encoded_len(ROOT_KEY_LEN), 86);
        assert_eq!(encoded_len(ROOT_SIG_LEN), 39_723);
        for n in [PAIR_KEY_LEN, PAIR_SIG_LEN, ROOT_KEY_LEN, ROOT_SIG_LEN] {
            assert_eq!(URL_SAFE_NO_PAD.encode(vec![0xA5u8; n]).len(), encoded_len(n));
        }
    }
}
