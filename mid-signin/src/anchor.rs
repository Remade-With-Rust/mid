use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::RpError;
pub use mid_verify::PqAnchor;

/// A per-DID anchor store enforcing three cross-sign-in invariants the
/// (stateless) verifier cannot:
///
/// 1. **Genesis immutability** — a known DID must always present the same
///    genesis-roster hash; a different one signals identity spoofing.
/// 2. **Version monotonicity** — the head-roster version must never
///    decrease; a lower version signals a stolen-device rollback to a
///    pre-revocation roster.
/// 3. **Continuity** — the presented history must contain the exact roster
///    seen last, at its version. A device removed at v3 but listed at v2 can
///    sign its own v3′ from v2; versions alone do not tell v3′ from v3.
///
/// The relying party persists `(did → genesis_hash, last_seen_version,
/// last_seen_head)` and checks here on every sign-in. First sight of a DID
/// records its anchor — the same trust-on-first-use model as SSH host keys.
/// [`check_against_anchor`] is the check every implementation makes.
pub trait AnchorStore: Send + Sync {
    /// Check a freshly-verified identity against its anchor and record the
    /// new head. On first sight, records the anchor and returns `Ok`.
    ///
    /// A store that records post-quantum bindings (ADR 0017) also runs
    /// [`check_pq_against_anchor`] here and records [`next_pq_anchor`], so the
    /// ratchet holds even for a sign-in path that offered no proofs.
    fn check_and_update(&self, did: &str, presented: &PresentedRoster) -> Result<(), RpError>;

    /// What this store recorded about `did`'s post-quantum binding (ADR 0017
    /// §4), read **before** verification so the verifier knows whether proofs
    /// are mandatory and from which version.
    ///
    /// The default records nothing: a store that keeps the default never
    /// enforces the ratchet. Every production store must override this and
    /// record the binding in [`AnchorStore::check_and_update`]; the PQC
    /// transition counts an RP as ready only when its store does.
    fn pq_anchor(&self, did: &str) -> Result<PqAnchor, RpError> {
        let _ = did;
        Ok(PqAnchor::default())
    }
}

/// A post-quantum binding the verifier proved for this sign-in (ADR 0017):
/// [`mid_verify::PqRosterStatus::Bound`], kept on the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqBound {
    /// The first roster version holding a post-quantum pair method.
    pub binding_version: u64,
    /// The head version whose proofs were verified (or were already verified
    /// by this RP, through its mark).
    pub head_version: u64,
}

/// What a sign-in presents to the anchor store ([`crate::RpSession::presented_roster`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedRoster {
    /// Hash of the DID's genesis roster.
    pub genesis_roster_hash: [u8; 32],
    /// The head roster's version.
    pub current_version: u64,
    /// `(version, hash)` of every roster in the token's history, genesis first.
    pub roster_hashes: Vec<(u64, [u8; 32])>,
    /// The post-quantum binding this sign-in proved, if it proved one.
    /// `None` for a sign-in that offered no proofs, an unbound roster, or a
    /// path that does not check them.
    pub pq: Option<PqBound>,
}

/// The ratchet (ADR 0017 §4): once this RP recorded `did` as bound, every
/// sign-in must prove the same binding. Pure; every [`AnchorStore`] that
/// records bindings calls it from `check_and_update`.
pub fn check_pq_against_anchor(did: &str, anchored: PqAnchor, presented: &PresentedRoster) -> Result<(), RpError> {
    match (anchored.bound_at, presented.pq) {
        (None, _) => Ok(()),
        (Some(bound_at), Some(pq)) if pq.binding_version == bound_at => Ok(()),
        (Some(bound_at), _) => Err(RpError::PqDowngrade { did: did.to_owned(), bound_at }),
    }
}

/// The post-quantum anchor to record after a sign-in passed every check: the
/// binding and the head its proofs reach, or what was recorded before when
/// this sign-in proved nothing new.
pub fn next_pq_anchor(anchored: PqAnchor, presented: &PresentedRoster) -> PqAnchor {
    match presented.pq {
        Some(pq) => PqAnchor { bound_at: Some(pq.binding_version), verified_through: Some(pq.head_version) },
        None => anchored,
    }
}

impl PresentedRoster {
    /// The hash of the head roster, which the store records.
    pub fn head_hash(&self) -> [u8; 32] {
        self.roster_hashes
            .last()
            .map(|(_, hash)| *hash)
            .unwrap_or(self.genesis_roster_hash)
    }
}

/// The checks every [`AnchorStore`] makes against what it recorded for `did`.
///
/// `last_seen_head` is `None` for a record written before heads were kept: such
/// a record is checked for genesis and version only, and gains its head when
/// the store writes the update.
pub fn check_against_anchor(
    did: &str,
    anchored_genesis: &[u8; 32],
    last_seen_version: u64,
    last_seen_head: Option<[u8; 32]>,
    presented: &PresentedRoster,
) -> Result<(), RpError> {
    if anchored_genesis != &presented.genesis_roster_hash {
        return Err(RpError::GenesisMismatch { did: did.to_owned() });
    }
    if presented.current_version < last_seen_version {
        return Err(RpError::Rollback {
            did: did.to_owned(),
            presented: presented.current_version,
            last_seen: last_seen_version,
        });
    }
    if let Some(head) = last_seen_head {
        let carried = presented
            .roster_hashes
            .iter()
            .find(|(version, _)| *version == last_seen_version)
            .map(|(_, hash)| *hash);
        if carried != Some(head) {
            return Err(RpError::Fork { did: did.to_owned(), version: last_seen_version });
        }
    }
    Ok(())
}

struct Anchor {
    genesis_roster_hash: [u8; 32],
    last_seen_version: u64,
    last_seen_head: Option<[u8; 32]>,
    pq: PqAnchor,
}

/// Default ceiling on the DIDs an [`InMemoryAnchorStore`] anchors: far above
/// the people one relying party sees (MATA's own services see a handful of
/// accounts, each with a handful of devices), and about 20 MB of anchors
/// when full.
pub const DEFAULT_MAX_ANCHORED_DIDS: usize = 100_000;

/// Process-local [`AnchorStore`]. Anchors vanish on restart — every DID
/// becomes first-sight again, which weakens (not breaks) rollback detection.
/// Production deployments should use `RedbStore` (feature `redb-store`) or
/// implement the trait over their own users table.
///
/// It anchors at most `max_dids` DIDs (default [`DEFAULT_MAX_ANCHORED_DIDS`]).
/// DIDs cost nothing to make, so without a ceiling a script signing in as a
/// fresh DID each time would grow this map until the process runs out of
/// memory. Once full, a DID it has not seen is refused with
/// [`RpError::AnchorCapacity`], and every DID it already anchors keeps signing
/// in with all its checks. It never forgets an anchor to make room: a
/// forgotten DID is first-sight again, so a flood of new DIDs could wipe a
/// real person's anchor and let a rolled-back or forked roster through.
pub struct InMemoryAnchorStore {
    anchors: Mutex<HashMap<String, Anchor>>,
    max_dids: usize,
}

impl Default for InMemoryAnchorStore {
    fn default() -> Self {
        Self::with_max_dids(DEFAULT_MAX_ANCHORED_DIDS)
    }
}

impl InMemoryAnchorStore {
    /// An empty in-memory anchor store that anchors up to
    /// [`DEFAULT_MAX_ANCHORED_DIDS`] DIDs.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty in-memory anchor store that anchors up to `max_dids` DIDs.
    pub fn with_max_dids(max_dids: usize) -> Self {
        Self {
            anchors: Mutex::new(HashMap::new()),
            max_dids,
        }
    }
}

impl AnchorStore for InMemoryAnchorStore {
    fn check_and_update(&self, did: &str, presented: &PresentedRoster) -> Result<(), RpError> {
        let mut anchors = self.anchors.lock().expect("anchor mutex poisoned");
        // A known DID (every sign-in after the first) is checked and then
        // overwritten in place: one lookup, and no fresh key String that
        // `insert` would only drop again because the old key stays.
        if let Some(anchor) = anchors.get_mut(did) {
            check_against_anchor(
                did,
                &anchor.genesis_roster_hash,
                anchor.last_seen_version,
                anchor.last_seen_head,
                presented,
            )?;
            check_pq_against_anchor(did, anchor.pq, presented)?;
            *anchor = Anchor {
                genesis_roster_hash: presented.genesis_roster_hash,
                last_seen_version: presented.current_version,
                last_seen_head: Some(presented.head_hash()),
                pq: next_pq_anchor(anchor.pq, presented),
            };
            return Ok(());
        }
        // A DID never seen before: anchor it only while there is room.
        // Known DIDs above were checked first, so a full store never stops
        // them, and nothing already anchored is dropped to make room.
        if anchors.len() >= self.max_dids {
            return Err(RpError::AnchorCapacity {
                max_dids: self.max_dids,
            });
        }
        anchors.insert(
            did.to_owned(),
            Anchor {
                genesis_roster_hash: presented.genesis_roster_hash,
                last_seen_version: presented.current_version,
                last_seen_head: Some(presented.head_hash()),
                pq: next_pq_anchor(PqAnchor::default(), presented),
            },
        );
        Ok(())
    }

    fn pq_anchor(&self, did: &str) -> Result<PqAnchor, RpError> {
        let anchors = self.anchors.lock().expect("anchor mutex poisoned");
        Ok(anchors.get(did).map(|a| a.pq).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `check_and_update` as it was before the in-place update: `get`, then
    /// `insert(did.to_owned(), ..)` on every success. Kept as the oracle.
    fn check_and_update_reference(
        anchors: &mut HashMap<String, Anchor>,
        did: &str,
        presented: &PresentedRoster,
    ) -> Result<(), RpError> {
        let mut pq = PqAnchor::default();
        if let Some(anchor) = anchors.get(did) {
            check_against_anchor(
                did,
                &anchor.genesis_roster_hash,
                anchor.last_seen_version,
                anchor.last_seen_head,
                presented,
            )?;
            check_pq_against_anchor(did, anchor.pq, presented)?;
            pq = anchor.pq;
        }
        anchors.insert(
            did.to_owned(),
            Anchor {
                genesis_roster_hash: presented.genesis_roster_hash,
                last_seen_version: presented.current_version,
                last_seen_head: Some(presented.head_hash()),
                pq: next_pq_anchor(pq, presented),
            },
        );
        Ok(())
    }

    fn hash(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    /// A history genesis..=`version`, each roster hashed as `branch + version`
    /// so two branches agree up to where they part.
    fn presented(genesis: u8, version: u64, branch: u8, pq: Option<PqBound>) -> PresentedRoster {
        let roster_hashes = (1..=version)
            .map(|v| {
                let tag = if v == 1 { genesis } else { branch.wrapping_add(v as u8) };
                (v, hash(tag))
            })
            .collect();
        PresentedRoster {
            genesis_roster_hash: hash(genesis),
            current_version: version,
            roster_hashes,
            pq,
        }
    }

    fn snapshot(anchors: &HashMap<String, Anchor>) -> Vec<(String, [u8; 32], u64, Option<[u8; 32]>, PqAnchor)> {
        let mut out: Vec<_> = anchors
            .iter()
            .map(|(did, a)| (did.clone(), a.genesis_roster_hash, a.last_seen_version, a.last_seen_head, a.pq))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn in_place_update_matches_get_then_insert() {
        let bound = |binding_version, head_version| Some(PqBound { binding_version, head_version });
        // Sign-ins covering first sight, repeats, advances, rollback, fork,
        // a genesis swap, a post-quantum bind, a downgrade and a rebind.
        let steps: Vec<(&str, PresentedRoster)> = vec![
            ("did:mata:a", presented(1, 1, 10, None)),
            ("did:mata:a", presented(1, 1, 10, None)),
            ("did:mata:b", presented(2, 3, 20, None)),
            ("did:mata:a", presented(1, 3, 10, None)),
            ("did:mata:a", presented(1, 2, 10, None)),
            ("did:mata:a", presented(1, 4, 30, None)),
            ("did:mata:a", presented(9, 4, 10, None)),
            ("did:mata:a", presented(1, 4, 10, bound(4, 4))),
            ("did:mata:a", presented(1, 5, 10, None)),
            ("did:mata:a", presented(1, 5, 10, bound(3, 5))),
            ("did:mata:a", presented(1, 6, 10, bound(4, 6))),
            ("did:mata:b", presented(2, 3, 20, bound(2, 3))),
            ("did:mata:c", presented(3, 2, 40, bound(2, 2))),
            ("did:mata:c", presented(3, 2, 40, None)),
            ("did:mata:b", presented(2, 4, 20, bound(2, 4))),
        ];

        let store = InMemoryAnchorStore::new();
        let mut reference: HashMap<String, Anchor> = HashMap::new();
        for (i, (did, p)) in steps.iter().enumerate() {
            let got = store.check_and_update(did, p);
            let want = check_and_update_reference(&mut reference, did, p);
            assert_eq!(format!("{got:?}"), format!("{want:?}"), "step {i}");
            assert_eq!(
                snapshot(&store.anchors.lock().unwrap()),
                snapshot(&reference),
                "anchors after step {i}"
            );
            assert_eq!(store.pq_anchor(did).unwrap(), reference.get(*did).map(|a| a.pq).unwrap_or_default());
        }
    }
}
