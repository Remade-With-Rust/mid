//! In-memory implementations of [`NonceStore`] and [`DidResolver`].
//!
//! Primary use: unit/integration tests. Also usable as a production cut for
//! a single-instance deploy of `kms-banking-proxy` if persistence isn't a
//! requirement yet — both impls are `Send + Sync` and behave correctly under
//! concurrent access.

use async_trait::async_trait;
use kms_types::{DidDocumentV2, NonceEnvelope, VerifyError};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use tokio::sync::Mutex;

use crate::{DidResolver, NonceStore};

/// In-memory [`NonceStore`].
///
/// Internally a `Mutex<HashMap>`. The mutex is held only for the duration of
/// the single-shot `put` / `consume` operations; there are no async awaits
/// while holding the lock.
///
/// It prunes itself: a nonce that was issued and never used is dropped once it
/// has expired, as the store grows (see [`SWEEP_FLOOR`]). Issuing is
/// unauthenticated on every service that uses this, and before this only one
/// of the ten swept on a timer, so the others held every abandoned nonce for
/// the life of the process.
#[derive(Default)]
pub struct InMemoryNonceStore {
    inner: Mutex<Held>,
}

/// The nonces, and the size at which `put` next sweeps out expired ones.
#[derive(Default)]
struct Held {
    map: HashMap<[u8; 32], NonceEnvelope>,
    sweep_at: usize,
}

/// `put` sweeps when the store has doubled since the last sweep, and never
/// below this many entries: amortized O(1) per nonce, and memory bounded by
/// about twice the nonces still live.
const SWEEP_FLOOR: usize = 1024;

impl InMemoryNonceStore {
    /// Construct an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Count of currently-held (unconsumed, unexpired) nonces. Useful for
    /// tests that assert "this verify consumed exactly one nonce."
    pub async fn len(&self) -> usize {
        self.inner.lock().await.map.len()
    }

    /// Drop every nonce that expired before `now_secs` (issued, never used).
    /// A long-running service calls this on a timer; without it, abandoned
    /// nonces accumulate forever. Returns how many were dropped.
    pub async fn prune_expired(&self, now_secs: u64) -> usize {
        let mut guard = self.inner.lock().await;
        let before = guard.map.len();
        guard.map.retain(|_, e| e.expires_at >= now_secs);
        before - guard.map.len()
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl NonceStore for InMemoryNonceStore {
    async fn put(&self, envelope: &NonceEnvelope) -> Result<(), VerifyError> {
        let key: [u8; 32] = envelope
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| VerifyError::MalformedNonce)?;
        let mut guard = self.inner.lock().await;
        let held = &mut *guard;
        // One hash lookup: the slot found is the slot filled.
        match held.map.entry(key) {
            // 32 random bytes colliding is vanishingly unlikely outside of
            // bugged RNGs. Surface as a storage error rather than silently
            // overwriting.
            Entry::Occupied(_) => {
                return Err(VerifyError::StorageError(
                    "nonce collision".to_string(),
                ));
            }
            Entry::Vacant(slot) => {
                slot.insert(envelope.clone());
            }
        }
        if held.map.len() >= held.sweep_at {
            // `issued_at` is the issuing verifier's clock: everything that
            // expired before this nonce was minted can never be consumed.
            let now = envelope.issued_at;
            held.map.retain(|_, e| e.expires_at >= now);
            held.sweep_at = (held.map.len() * 2).max(SWEEP_FLOOR);
        }
        Ok(())
    }

    async fn consume(
        &self,
        nonce_bytes: &[u8; 32],
        now_secs: u64,
    ) -> Result<NonceEnvelope, VerifyError> {
        let mut guard = self.inner.lock().await;
        // Atomic: take it out of the map. If we then discover expiry, we
        // don't put it back — the nonce was single-use either way.
        let envelope = guard
            .map
            .remove(nonce_bytes)
            .ok_or(VerifyError::NonceNotFound)?;
        if envelope.expires_at < now_secs {
            return Err(VerifyError::NonceExpired);
        }
        Ok(envelope)
    }

    /// One lock and one lookup: the nonce is taken only if the presented
    /// envelope is the one it was issued as. The errors come in the order
    /// `consume` then the comparison gave them.
    async fn consume_issued(
        &self,
        presented: &NonceEnvelope,
        now_secs: u64,
    ) -> Result<(), VerifyError> {
        let key: [u8; 32] = presented
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| VerifyError::MalformedNonce)?;
        let mut guard = self.inner.lock().await;
        let Entry::Occupied(slot) = guard.map.entry(key) else {
            return Err(VerifyError::NonceNotFound);
        };
        // Expired: taken and refused, as `consume` does. It could never be
        // used again anyway.
        if slot.get().expires_at < now_secs {
            slot.remove();
            return Err(VerifyError::NonceExpired);
        }
        // Not the envelope this nonce was issued as: refused, and the nonce
        // stays for the person it was issued to.
        if slot.get() != presented {
            return Err(VerifyError::MalformedEnvelope);
        }
        slot.remove();
        Ok(())
    }
}

/// In-memory [`DidResolver`].
///
/// Backed by a `Mutex<HashMap>` so tests can mutate the roster mid-flight
/// (simulate a revocation, simulate a roster update).
#[derive(Default)]
pub struct InMemoryDidResolver {
    inner: Mutex<HashMap<String, DidDocumentV2>>,
}

impl InMemoryDidResolver {
    /// Construct an empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish (or replace) the DID document for a given DID. Tests use this
    /// to set up rosters before exercising the verifier.
    pub async fn upsert(&self, doc: DidDocumentV2) {
        let mut guard = self.inner.lock().await;
        guard.insert(doc.did.clone(), doc);
    }

    /// Remove a DID — simulates a DID that was never published.
    pub async fn remove(&self, did: &str) {
        let mut guard = self.inner.lock().await;
        guard.remove(did);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl DidResolver for InMemoryDidResolver {
    async fn resolve(&self, did: &str) -> Result<DidDocumentV2, VerifyError> {
        let guard = self.inner.lock().await;
        guard
            .get(did)
            .cloned()
            .ok_or(VerifyError::DidNotFound)
    }

    /// One lookup and one key copy, instead of cloning the whole document
    /// (its DID, every entry's device id, key and label) to read two fields.
    async fn resolve_signer(
        &self,
        did: &str,
        device_id: &str,
    ) -> Result<(u64, Option<Vec<u8>>), VerifyError> {
        let guard = self.inner.lock().await;
        let doc = guard.get(did).ok_or(VerifyError::DidNotFound)?;
        Ok((doc.roster_version, doc.find_entry(device_id).map(|e| e.pubkey.clone())))
    }
}

#[cfg(test)]
mod resolve_signer_tests {
    use super::*;
    use kms_types::RosterEntry;

    /// A resolver that has only `resolve`, so it answers `resolve_signer`
    /// with the trait's default: the oracle for the in-memory override.
    struct OnlyResolve(InMemoryDidResolver);

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl DidResolver for OnlyResolve {
        async fn resolve(&self, did: &str) -> Result<DidDocumentV2, VerifyError> {
            self.0.resolve(did).await
        }
    }

    fn doc(did: &str, version: u64, devices: &[(&str, u8)]) -> DidDocumentV2 {
        DidDocumentV2 {
            did: did.to_string(),
            roster_version: version,
            roster: devices
                .iter()
                .map(|(id, fill)| RosterEntry {
                    device_id: id.to_string(),
                    pubkey: vec![*fill; 65],
                    added_at: 1,
                    label: format!("label {id}"),
                })
                .collect(),
            updated_at: 2,
        }
    }

    #[tokio::test]
    async fn the_override_answers_exactly_as_the_default() {
        let fast = InMemoryDidResolver::new();
        let slow = OnlyResolve(InMemoryDidResolver::new());
        // Two entries share a device id: the first one wins in both.
        let docs = [
            doc("did:mata:a", 3, &[("dev-1", 1), ("dev-2", 2)]),
            doc("did:mata:b", 9, &[("dev-1", 5), ("dev-1", 6), ("dev-3", 7)]),
            doc("did:mata:c", 0, &[]),
        ];
        for d in docs {
            fast.upsert(d.clone()).await;
            slow.0.upsert(d).await;
        }
        for did in ["did:mata:a", "did:mata:b", "did:mata:c", "did:mata:missing", ""] {
            for device in ["dev-1", "dev-2", "dev-3", "dev-x", ""] {
                assert_eq!(
                    fast.resolve_signer(did, device).await,
                    slow.resolve_signer(did, device).await,
                    "{did} / {device}"
                );
            }
        }
        assert_eq!(
            fast.resolve_signer("did:mata:b", "dev-1").await,
            Ok((9, Some(vec![5u8; 65])))
        );
        assert_eq!(
            fast.resolve_signer("did:mata:missing", "dev-1").await,
            Err(VerifyError::DidNotFound)
        );
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    fn env(n: u64, issued_at: u64) -> NonceEnvelope {
        let mut nonce = vec![0u8; 32];
        nonce[..8].copy_from_slice(&n.to_le_bytes());
        NonceEnvelope {
            envelope_version: NonceEnvelope::CURRENT_VERSION,
            envelope_type: NonceEnvelope::TYPE.to_string(),
            nonce,
            did: "did:mata:x".into(),
            audience: "aud".into(),
            purpose: "p".into(),
            issued_at,
            expires_at: issued_at + 30,
            issuer: "iss".into(),
        }
    }

    #[tokio::test]
    async fn abandoned_nonces_do_not_accumulate_and_live_ones_still_work() {
        let store = InMemoryNonceStore::new();
        // 50,000 nonces over 1,000 s, none consumed: 50 a second, 30 s TTL.
        for n in 0..50_000u64 {
            store.put(&env(n, 1_000 + n / 50)).await.unwrap();
        }
        let held = store.len().await;
        assert!(held < 2 * SWEEP_FLOOR.max(2 * 31 * 50), "held {held}");
        // The newest is still there and consumable; one long expired is gone.
        let newest = env(49_999, 1_000 + 49_999 / 50);
        let key: [u8; 32] = newest.nonce.as_slice().try_into().unwrap();
        assert!(store.consume(&key, newest.issued_at).await.is_ok());
        let old = env(0, 1_000);
        let key: [u8; 32] = old.nonce.as_slice().try_into().unwrap();
        assert!(store.consume(&key, 2_000).await.is_err());
    }

    #[tokio::test]
    async fn a_sweep_never_drops_an_unexpired_nonce() {
        let store = InMemoryNonceStore::new();
        // All issued at the same instant: nothing has expired, nothing goes.
        for n in 0..5_000u64 {
            store.put(&env(n, 7)).await.unwrap();
        }
        assert_eq!(store.len().await, 5_000);
    }

    /// A store with only `put` and `consume`, so `consume_issued` is the
    /// trait's default (consume, then compare): the oracle for the errors of
    /// the in-memory override.
    struct OnlyConsume(InMemoryNonceStore);

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl NonceStore for OnlyConsume {
        async fn put(&self, envelope: &NonceEnvelope) -> Result<(), VerifyError> {
            self.0.put(envelope).await
        }
        async fn consume(&self, nonce_bytes: &[u8; 32], now_secs: u64) -> Result<NonceEnvelope, VerifyError> {
            self.0.consume(nonce_bytes, now_secs).await
        }
    }

    /// The override gives the default's error for every case (match, not
    /// found, expired, altered, expired and altered, a short nonce), and
    /// differs only in what it leaves behind: an altered envelope leaves the
    /// nonce in place, where the default took it.
    #[tokio::test]
    async fn consume_issued_answers_as_the_default_and_keeps_a_nonce_it_refused() {
        let issued = env(1, 100);
        let mut altered = issued.clone();
        altered.did = "did:mata:y".into();
        let mut short = issued.clone();
        short.nonce.truncate(31);
        let missing = env(2, 100);
        let cases: [(&NonceEnvelope, u64, Result<(), VerifyError>, bool); 6] = [
            (&issued, 110, Ok(()), false),
            (&missing, 110, Err(VerifyError::NonceNotFound), true),
            (&issued, 131, Err(VerifyError::NonceExpired), false),
            (&altered, 110, Err(VerifyError::MalformedEnvelope), true),
            (&altered, 131, Err(VerifyError::NonceExpired), false),
            (&short, 110, Err(VerifyError::MalformedNonce), true),
        ];
        for (i, (presented, now, want, kept)) in cases.into_iter().enumerate() {
            let fast = InMemoryNonceStore::new();
            let slow = OnlyConsume(InMemoryNonceStore::new());
            fast.put(&issued).await.unwrap();
            slow.put(&issued).await.unwrap();
            let got = fast.consume_issued(presented, now).await;
            assert_eq!(got, slow.consume_issued(presented, now).await, "case {i}");
            assert_eq!(got, want, "case {i}");
            assert_eq!(fast.len().await, usize::from(kept), "case {i}: nonce kept");
        }
    }

    /// `put` as it was: `contains_key`, then `insert`, then the sweep.
    fn old_put(held: &mut Held, envelope: &NonceEnvelope) -> Result<(), VerifyError> {
        let key: [u8; 32] = envelope
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| VerifyError::MalformedNonce)?;
        if held.map.contains_key(&key) {
            return Err(VerifyError::StorageError(
                "nonce collision".to_string(),
            ));
        }
        held.map.insert(key, envelope.clone());
        if held.map.len() >= held.sweep_at {
            let now = envelope.issued_at;
            held.map.retain(|_, e| e.expires_at >= now);
            held.sweep_at = (held.map.len() * 2).max(SWEEP_FLOOR);
        }
        Ok(())
    }

    /// The one-lookup `put` gives the same answers, keeps the same nonces
    /// (a collision never overwrites the first envelope) and sweeps at the
    /// same moments as the old one, over repeats, bad lengths and sweeps.
    #[tokio::test]
    async fn the_single_lookup_put_matches_the_old_put() {
        let store = InMemoryNonceStore::new();
        let mut old = Held::default();
        for step in 0..6_000u64 {
            let mut e = env(step % 2_500, 100 + step / 40);
            if step % 7 == 0 {
                e.audience = format!("aud {step}");
            }
            if step % 997 == 0 {
                e.nonce.truncate(31);
            } else if step % 991 == 0 {
                e.nonce.push(0);
            }
            assert_eq!(store.put(&e).await, old_put(&mut old, &e), "step {step}");
            let held = store.inner.lock().await;
            assert_eq!(held.map, old.map, "step {step}");
            assert_eq!(held.sweep_at, old.sweep_at, "step {step}");
        }
    }
}
