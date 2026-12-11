//! In-memory implementations of [`NonceStore`] and [`DidResolver`].
//!
//! Primary use: unit/integration tests. Also usable as a production cut for
//! a single-instance deploy of `kms-banking-proxy` if persistence isn't a
//! requirement yet — both impls are `Send + Sync` and behave correctly under
//! concurrent access.

use async_trait::async_trait;
use kms_types::{DidDocumentV2, NonceEnvelope, VerifyError};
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
        if guard.map.contains_key(&key) {
            // 32 random bytes colliding is vanishingly unlikely outside of
            // bugged RNGs. Surface as a storage error rather than silently
            // overwriting.
            return Err(VerifyError::StorageError(
                "nonce collision".to_string(),
            ));
        }
        guard.map.insert(key, envelope.clone());
        if guard.map.len() >= guard.sweep_at {
            // `issued_at` is the issuing verifier's clock: everything that
            // expired before this nonce was minted can never be consumed.
            let now = envelope.issued_at;
            guard.map.retain(|_, e| e.expires_at >= now);
            guard.sweep_at = (guard.map.len() * 2).max(SWEEP_FLOOR);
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
}
