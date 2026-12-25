use std::sync::Arc;

use kms_client::InMemoryDeviceSigner;

use crate::test_fixtures::{
    fresh_identity, make_signing_key, mint_jwt, two_device_identity, DeviceKey, IdentityFixture,
};
use crate::{
    peek_nonce, AnchorStore, Authenticator, InMemoryAnchorStore, InMemoryNonceStore, NonceStore,
    RpError, VerifyParams,
};

const RP: &str = "https://acme.com";
const NOW: u64 = 1_716_700_010;
const IAT: u64 = 1_716_700_000;

fn single_device_setup() -> (IdentityFixture, InMemoryDeviceSigner) {
    let identity = IdentityFixture::new("device-A", "dev-laptop");
    let signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("device-A"));
    (identity, signer)
}

// ─── Authenticator: full flow ───────────────────────────────────────────────

#[test]
fn authenticate_happy_path() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);

    let session = auth
        .authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
        .expect("happy path");
    assert_eq!(session.did, identity.did());
    assert_eq!(session.current_version, 1);
    assert_eq!(session.claim_str("did"), Some(identity.did().as_str()));
    assert!(!session.is_expired(NOW));
}

#[test]
fn replayed_token_rejected() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);
    let params = VerifyParams::new(RP, &nonce, NOW);

    auth.authenticate(&jwt, &params).expect("first use");
    let replay = auth.authenticate(&jwt, &params).unwrap_err();
    assert!(matches!(replay, RpError::NonceRejected));
}

#[test]
fn unissued_nonce_rejected() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    // Cryptographically valid token whose nonce we never issued.
    let jwt = mint_jwt(&snapshot, &signer, RP, "attacker-chosen-nonce", IAT);
    let err = auth
        .authenticate(&jwt, &VerifyParams::new(RP, "attacker-chosen-nonce", NOW))
        .unwrap_err();
    assert!(matches!(err, RpError::NonceRejected));
}

#[test]
fn failed_verification_does_not_burn_the_nonce() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    let nonce = auth.issue_nonce(NOW).unwrap();
    // Token minted for a DIFFERENT audience — verification fails before
    // nonce consumption.
    let wrong_aud = mint_jwt(&snapshot, &signer, "https://evil.example", &nonce, IAT);
    let err = auth
        .authenticate(&wrong_aud, &VerifyParams::new(RP, &nonce, NOW))
        .unwrap_err();
    assert!(matches!(err, RpError::Verify(_)));

    // The legitimate retry with the same nonce still succeeds.
    let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);
    auth.authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
        .expect("nonce survived the failed attempt");
}

#[test]
fn rollback_across_sign_ins_detected() {
    // Same DID: a two-device (version 2) sign-in, then a genesis-only
    // (version 1) sign-in — the stolen-device rollback shape.
    let identity = IdentityFixture::new("genesis", "dev-laptop");
    let phone = DeviceKey::new("new-phone", "dev-phone");
    let auth = Authenticator::in_memory();

    let v2 = two_device_identity(&identity, &phone);
    let phone_signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));
    let nonce1 = auth.issue_nonce(NOW).unwrap();
    let jwt_v2 = mint_jwt(&v2, &phone_signer, RP, &nonce1, IAT);
    auth.authenticate(&jwt_v2, &VerifyParams::new(RP, &nonce1, NOW))
        .expect("version 2 accepted");

    let v1 = fresh_identity(&identity);
    let laptop_signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis"));
    let nonce2 = auth.issue_nonce(NOW).unwrap();
    let jwt_v1 = mint_jwt(&v1, &laptop_signer, RP, &nonce2, IAT);
    let err = auth
        .authenticate(&jwt_v1, &VerifyParams::new(RP, &nonce2, NOW))
        .unwrap_err();
    match err {
        RpError::Rollback {
            presented,
            last_seen,
            ..
        } => {
            assert_eq!(presented, 1);
            assert_eq!(last_seen, 2);
        }
        other => panic!("expected Rollback, got {other:?}"),
    }
}

#[test]
fn version_reuse_is_not_rollback() {
    // Presenting the SAME version again (normal repeat sign-in) is fine.
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    for _ in 0..2 {
        let nonce = auth.issue_nonce(NOW).unwrap();
        let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);
        auth.authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
            .expect("repeat sign-in at same version");
    }
}

// ─── Embedded-nonce path (the HTTP-route flow) ──────────────────────────────

#[test]
fn embedded_nonce_happy_path() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);

    let session = auth
        .authenticate_with_embedded_nonce(&jwt, RP, NOW, 120)
        .expect("embedded-nonce flow");
    assert_eq!(session.did, identity.did());
}

#[test]
fn embedded_nonce_forged_value_rejected() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();

    // Nonce never issued by this RP: peek succeeds, consumption fails.
    let jwt = mint_jwt(&snapshot, &signer, RP, "forged-nonce", IAT);
    let err = auth
        .authenticate_with_embedded_nonce(&jwt, RP, NOW, 120)
        .unwrap_err();
    assert!(matches!(err, RpError::NonceRejected));
}

#[test]
fn peek_nonce_reads_the_echoed_value() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let jwt = mint_jwt(&snapshot, &signer, RP, "nonce-xyz", IAT);
    assert_eq!(peek_nonce(&jwt).unwrap(), "nonce-xyz");
}

#[test]
fn peek_nonce_rejects_garbage() {
    assert!(matches!(
        peek_nonce("not-a-jwt").unwrap_err(),
        RpError::MalformedToken
    ));
    assert!(matches!(
        peek_nonce("a.b").unwrap_err(),
        RpError::MalformedToken
    ));
    assert!(matches!(
        peek_nonce("a.!!!notb64!!!.c").unwrap_err(),
        RpError::MalformedToken
    ));
}

// ─── Nonce store: TTL + capacity ────────────────────────────────────────────

#[test]
fn expired_nonce_rejected() {
    let store = InMemoryNonceStore::with_limits(60, 10);
    let nonce = store.issue(1_000).unwrap();
    // 61 seconds later: past TTL.
    assert!(!store.consume(&nonce, 1_061).unwrap());
}

#[test]
fn nonce_capacity_enforced_and_sweep_recovers() {
    let store = InMemoryNonceStore::with_limits(60, 2);
    store.issue(1_000).unwrap();
    store.issue(1_000).unwrap();
    // Full, nothing expired → capacity error.
    let err = store.issue(1_010).unwrap_err();
    assert!(matches!(err, RpError::NonceCapacity { max_live: 2 }));
    // Past TTL the sweep evicts both and issuance recovers.
    store.issue(1_100).expect("sweep frees capacity");
}

/// How long `calls` refused `issue` calls take on a store that is full of
/// live nonces.
fn time_refusals(store: &dyn NonceStore, now: u64, calls: u32) -> std::time::Duration {
    let start = std::time::Instant::now();
    for _ in 0..calls {
        assert!(matches!(store.issue(now), Err(RpError::NonceCapacity { .. })));
    }
    start.elapsed()
}

/// Whether a refusal on the `big` full store costs about what it costs on
/// the `small` one (within 10x), as it must when a refusal looks only at
/// expired nonces. A refusal that walks every live nonce costs thousands of
/// times more on `big`. Best of several rounds on each, so one moment of a
/// busy machine does not decide it.
fn refusals_do_not_grow_with_the_live_set(small: &dyn NonceStore, big: &dyn NonceStore, now: u64, calls: u32) -> bool {
    let small_best = (0..5).map(|_| time_refusals(small, now, calls)).min().unwrap();
    (0..3).any(|_| time_refusals(big, now, calls) < small_best * 10)
}

/// A nonce flood that fills the store must not make every later refusal
/// walk the whole live set (100,000 nonces by default) while holding the
/// lock `consume` needs. Before the fix each refused `issue` ran a `retain`
/// over every live nonce, so on the 50,000-nonce store a refusal cost
/// thousands of times what it costs on the 16-nonce one and this failed.
#[test]
fn a_flooded_nonce_store_refuses_without_walking_every_live_nonce() {
    fn full(n: usize) -> InMemoryNonceStore {
        let store = InMemoryNonceStore::with_limits(600, n);
        for _ in 0..n {
            store.issue(1_000).unwrap();
        }
        store
    }
    let small = full(16);
    let big = full(50_000);
    assert!(
        refusals_do_not_grow_with_the_live_set(&small, &big, 1_010, 2_000),
        "a refused issue on a full store costs time in proportion to its live nonces"
    );
    // Real users keep their nonces through the flood, and expiry still
    // frees the store: same TTL, same capacity.
    let nonce = InMemoryNonceStore::with_limits(600, 1);
    let mine = nonce.issue(1_000).unwrap();
    assert!(nonce.issue(1_010).is_err());
    assert!(nonce.consume(&mine, 1_010).unwrap());
    let later = nonce.issue(1_011).unwrap();
    assert!(nonce.issue(1_610).is_err(), "1_011 + 600 is still live at 1_610");
    nonce.issue(1_611).expect("expired at 1_611, swept, issued");
    assert!(!nonce.consume(&later, 1_611).unwrap());
}

// ─── Anchor store invariants (unit level) ───────────────────────────────────

/// A presented roster: genesis `[genesis; 32]` at v1, then one entry per
/// `(version, byte)` with hash `[byte; 32]`.
fn roster(genesis: u8, chain: &[(u64, u8)]) -> crate::PresentedRoster {
    let mut roster_hashes = vec![(1, [genesis; 32])];
    roster_hashes.extend(chain.iter().map(|(v, b)| (*v, [*b; 32])));
    crate::PresentedRoster {
        genesis_roster_hash: [genesis; 32],
        current_version: roster_hashes.last().unwrap().0,
        roster_hashes,
        pq: None,
    }
}

#[test]
fn genesis_mismatch_detected() {
    let anchors = InMemoryAnchorStore::new();
    anchors.check_and_update("did:mata:x", &roster(1, &[])).unwrap();
    let err = anchors
        .check_and_update("did:mata:x", &roster(2, &[(2, 9)]))
        .unwrap_err();
    assert!(matches!(err, RpError::GenesisMismatch { .. }));
}

#[test]
fn anchor_first_sight_records() {
    let anchors = InMemoryAnchorStore::new();
    anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3)])).unwrap();
    // Higher version fine; lower rejected.
    anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3), (4, 4)])).unwrap();
    let err = anchors
        .check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3)]))
        .unwrap_err();
    assert!(matches!(err, RpError::Rollback { .. }));
}

/// Seen v3; a history that carries a different v3 (branched off v2) is a fork,
/// at v3 and at any later version; the seen history continues.
#[test]
fn a_branched_history_is_a_fork() {
    let anchors = InMemoryAnchorStore::new();
    anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3)])).unwrap();
    for forked in [roster(1, &[(2, 2), (3, 33)]), roster(1, &[(2, 2), (3, 33), (4, 44)])] {
        let err = anchors.check_and_update("did:mata:x", &forked).unwrap_err();
        assert!(matches!(err, RpError::Fork { version: 3, .. }), "{err:?}");
    }
    anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3), (4, 4)])).unwrap();
    // The mark moved to v4: a history that skips it is a fork too.
    let err = anchors
        .check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3), (5, 5)]))
        .unwrap_err();
    assert!(matches!(err, RpError::Fork { version: 4, .. }), "{err:?}");
}

/// DIDs are free to make, so the in-memory store must not anchor new ones
/// for ever. Before the fix it had no ceiling: the third DID here was
/// anchored like the first two, and a script signing in as a fresh DID each
/// time grew the map until the process ran out of memory. A full store
/// refuses new DIDs and forgets nothing: the DIDs it holds keep signing in
/// and keep their rollback, genesis and fork checks.
#[test]
fn a_full_anchor_store_refuses_new_dids_and_keeps_every_anchor() {
    let anchors = InMemoryAnchorStore::with_max_dids(2);
    anchors.check_and_update("did:mata:a", &roster(1, &[(2, 2)])).unwrap();
    anchors.check_and_update("did:mata:b", &roster(2, &[])).unwrap();
    for _ in 0..2 {
        let err = anchors.check_and_update("did:mata:c", &roster(3, &[])).unwrap_err();
        assert!(matches!(err, RpError::AnchorCapacity { max_dids: 2 }), "{err:?}");
        assert_eq!(err.code(), "anchor_capacity");
    }
    assert_eq!(anchors.pq_anchor("did:mata:c").unwrap(), crate::PqAnchor::default());

    anchors.check_and_update("did:mata:a", &roster(1, &[(2, 2), (3, 3)])).unwrap();
    anchors.check_and_update("did:mata:b", &roster(2, &[])).unwrap();
    let err = anchors.check_and_update("did:mata:a", &roster(1, &[(2, 2)])).unwrap_err();
    assert!(matches!(err, RpError::Rollback { presented: 2, last_seen: 3, .. }), "{err:?}");
    let err = anchors.check_and_update("did:mata:a", &roster(1, &[(2, 2), (3, 33)])).unwrap_err();
    assert!(matches!(err, RpError::Fork { version: 3, .. }), "{err:?}");
    let err = anchors.check_and_update("did:mata:b", &roster(9, &[])).unwrap_err();
    assert!(matches!(err, RpError::GenesisMismatch { .. }), "{err:?}");

    // The default ceiling is far above any real relying party.
    let anchors = InMemoryAnchorStore::new();
    for i in 0..1_000 {
        anchors.check_and_update(&format!("did:mata:{i}"), &roster(1, &[])).unwrap();
    }
}

// ─── The post-quantum ratchet (ADR 0017 §4), unit level ─────────────────────

fn bound(mut r: crate::PresentedRoster, binding_version: u64) -> crate::PresentedRoster {
    r.pq = Some(crate::PqBound { binding_version, head_version: r.current_version });
    r
}

/// Every store that records bindings must behave the same; run both.
fn stores() -> Vec<(&'static str, Box<dyn AnchorStore>)> {
    #[allow(unused_mut)]
    let mut v: Vec<(&'static str, Box<dyn AnchorStore>)> = vec![("memory", Box::new(InMemoryAnchorStore::new()))];
    #[cfg(feature = "redb-store")]
    {
        let dir = std::env::temp_dir().join(format!("mid-signin-pq-{}-{}", std::process::id(), rand_suffix()));
        v.push(("redb", Box::new(crate::RedbStore::open(dir).unwrap())));
    }
    v
}

#[cfg(feature = "redb-store")]
fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

#[test]
fn an_unbound_did_signs_in_as_before_and_is_recorded_unbound() {
    for (name, anchors) in stores() {
        anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2)])).unwrap();
        anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3)])).unwrap();
        assert_eq!(anchors.pq_anchor("did:mata:x").unwrap(), crate::PqAnchor::default(), "{name}");
    }
}

#[test]
fn a_proved_binding_is_recorded_and_then_required() {
    for (name, anchors) in stores() {
        anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2)])).unwrap();
        anchors.check_and_update("did:mata:x", &bound(roster(1, &[(2, 2), (3, 3)]), 3)).unwrap();
        assert_eq!(
            anchors.pq_anchor("did:mata:x").unwrap(),
            crate::PqAnchor { bound_at: Some(3), verified_through: Some(3) },
            "{name}"
        );
        // A later sign-in without proofs: refused, even on a path that never
        // asked the verifier (the store holds the ratchet itself).
        let err = anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3), (4, 4)])).unwrap_err();
        assert!(matches!(err, RpError::PqDowngrade { bound_at: 3, .. }), "{name}: {err:?}");
        // Proving it again moves the mark.
        anchors.check_and_update("did:mata:x", &bound(roster(1, &[(2, 2), (3, 3), (4, 4)]), 3)).unwrap();
        assert_eq!(
            anchors.pq_anchor("did:mata:x").unwrap(),
            crate::PqAnchor { bound_at: Some(3), verified_through: Some(4) },
            "{name}"
        );
        // A binding at another version is another history.
        let err = anchors
            .check_and_update("did:mata:x", &bound(roster(1, &[(2, 2), (3, 3), (4, 4), (5, 5)]), 5))
            .unwrap_err();
        assert!(matches!(err, RpError::PqDowngrade { bound_at: 3, .. }), "{name}: {err:?}");
    }
}

/// A refused sign-in must not move the anchor.
#[test]
fn a_refused_sign_in_records_nothing() {
    for (name, anchors) in stores() {
        anchors.check_and_update("did:mata:x", &bound(roster(1, &[(2, 2)]), 2)).unwrap();
        let before = anchors.pq_anchor("did:mata:x").unwrap();
        let _ = anchors.check_and_update("did:mata:x", &roster(1, &[(2, 2), (3, 3)])).unwrap_err();
        assert_eq!(anchors.pq_anchor("did:mata:x").unwrap(), before, "{name}");
        // And v3 is still unseen: a proved v3 is accepted afterwards.
        anchors.check_and_update("did:mata:x", &bound(roster(1, &[(2, 2), (3, 3)]), 2)).unwrap();
    }
}

// ─── The anchor store sees the session's presented roster ─────────────────

/// An anchor store that records every roster it was lent, then defers to
/// the in-memory store.
struct RecordingAnchors {
    seen: std::sync::Mutex<Vec<(String, crate::PresentedRoster)>>,
    inner: InMemoryAnchorStore,
}

impl AnchorStore for RecordingAnchors {
    fn check_and_update(&self, did: &str, presented: &crate::PresentedRoster) -> Result<(), RpError> {
        self.seen.lock().unwrap().push((did.to_owned(), presented.clone()));
        self.inner.check_and_update(did, presented)
    }

    fn pq_anchor(&self, did: &str) -> Result<crate::PqAnchor, RpError> {
        self.inner.pq_anchor(did)
    }
}

#[test]
fn anchor_store_is_lent_the_sessions_presented_roster() {
    // The Authenticator lends the session's roster hashes to the store
    // instead of cloning them; the store must see exactly what
    // presented_roster() builds, and the returned session must still hold
    // its hashes.
    let identity = IdentityFixture::new("genesis", "dev-laptop");
    let phone = DeviceKey::new("new-phone", "dev-phone");
    let recorder = Arc::new(RecordingAnchors {
        seen: std::sync::Mutex::new(Vec::new()),
        inner: InMemoryAnchorStore::new(),
    });
    let auth = Authenticator::new(Arc::new(InMemoryNonceStore::new()), recorder.clone());

    let v1 = fresh_identity(&identity);
    let laptop_signer = InMemoryDeviceSigner::new("dev-laptop", make_signing_key("genesis"));
    let v2 = two_device_identity(&identity, &phone);
    let phone_signer = InMemoryDeviceSigner::new("dev-phone", make_signing_key("new-phone"));

    let mut sessions = Vec::new();

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&v1, &laptop_signer, RP, &nonce, IAT);
    sessions.push(auth.authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW)).unwrap());

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&v2, &phone_signer, RP, &nonce, IAT);
    sessions.push(auth.authenticate_with_embedded_nonce(&jwt, RP, NOW, 120).unwrap());

    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&v2, &phone_signer, RP, &nonce, IAT);
    sessions.push(auth.authenticate_with_embedded_nonce_pq(&jwt, None, RP, NOW, 120).unwrap());

    let seen = recorder.seen.lock().unwrap();
    assert_eq!(seen.len(), sessions.len());
    for (session, (did, presented)) in sessions.iter().zip(seen.iter()) {
        assert_eq!(did, &session.did);
        assert_eq!(presented, &session.presented_roster());
        assert!(!session.roster_hashes.is_empty(), "the session keeps its roster hashes");
    }
    assert_eq!(sessions[0].roster_hashes.len(), 1);
    assert_eq!(sessions[1].roster_hashes.len(), 2);

    // A refused check (the rollback) still leaves the store's view intact.
    drop(seen);
    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&v1, &laptop_signer, RP, &nonce, IAT);
    let err = auth.authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW)).unwrap_err();
    assert!(matches!(err, RpError::Rollback { .. }), "got {err:?}");
    let seen = recorder.seen.lock().unwrap();
    assert_eq!(seen.last().unwrap().1, sessions[0].presented_roster());
}

// ─── Session expiry helpers ─────────────────────────────────────────────────

#[test]
fn session_expiry_helpers() {
    let (identity, signer) = single_device_setup();
    let snapshot = fresh_identity(&identity);
    let auth = Authenticator::in_memory();
    let nonce = auth.issue_nonce(NOW).unwrap();
    let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);
    let session = auth
        .authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
        .unwrap();

    assert!(session.ensure_valid(NOW).is_ok());
    let past_exp = session.exp + 1;
    assert!(session.is_expired(past_exp));
    assert!(matches!(
        session.ensure_valid(past_exp).unwrap_err(),
        RpError::SessionExpired { .. }
    ));
}

// ─── RedbStore (feature-gated) ──────────────────────────────────────────────

#[cfg(feature = "redb-store")]
mod redb_store {
    use super::*;
    use crate::RedbStore;

    #[test]
    fn nonce_survives_reopen_and_single_use_holds_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.redb");

        let nonce = {
            let store = RedbStore::open(&path).unwrap();
            store.issue(NOW).unwrap()
        };
        // Reopen: the issued nonce is still live exactly once.
        let store = RedbStore::open(&path).unwrap();
        assert!(store.consume(&nonce, NOW).unwrap());
        drop(store);
        let store = RedbStore::open(&path).unwrap();
        assert!(!store.consume(&nonce, NOW).unwrap(), "replay across reopen");
    }

    #[test]
    fn rollback_detected_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.redb");

        {
            let store = RedbStore::open(&path).unwrap();
            store
                .check_and_update("did:mata:x", &roster(7, &[(4, 4), (5, 5)]))
                .unwrap();
        }
        let store = RedbStore::open(&path).unwrap();
        let err = store
            .check_and_update("did:mata:x", &roster(7, &[(4, 4)]))
            .unwrap_err();
        assert!(matches!(
            err,
            RpError::Rollback {
                presented: 4,
                last_seen: 5,
                ..
            }
        ));
        // Genesis mismatch also persists.
        let err = store
            .check_and_update("did:mata:x", &roster(8, &[(6, 6)]))
            .unwrap_err();
        assert!(matches!(err, RpError::GenesisMismatch { .. }));
        // And so does the head: a branched v5 is refused after a reopen.
        let err = store
            .check_and_update("did:mata:x", &roster(7, &[(4, 4), (5, 55), (6, 6)]))
            .unwrap_err();
        assert!(matches!(err, RpError::Fork { version: 5, .. }), "{err:?}");
    }

    #[test]
    fn end_to_end_through_persistent_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.redb");
        let store = Arc::new(RedbStore::open(&path).unwrap());
        let auth = Authenticator::new(store.clone(), store);

        let (identity, signer) = single_device_setup();
        let snapshot = fresh_identity(&identity);
        let nonce = auth.issue_nonce(NOW).unwrap();
        let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, IAT);
        let session = auth
            .authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
            .expect("end-to-end over redb");
        assert_eq!(session.did, identity.did());
        // Replay still rejected through the persistent store.
        assert!(matches!(
            auth.authenticate(&jwt, &VerifyParams::new(RP, &nonce, NOW))
                .unwrap_err(),
            RpError::NonceRejected
        ));
    }
}

// ─── Drop-in routes (feature-gated) ─────────────────────────────────────────

#[cfg(feature = "routes")]
mod routes {
    use super::*;
    use crate::routes::{router, router_with, MidRp, MidRpConfig, OnVerified};
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn rp() -> Arc<MidRp> {
        Arc::new(MidRp::new(MidRpConfig::new(RP), Authenticator::in_memory()))
    }

    fn post_json(uri: &str, body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn nonce_then_verify_round_trip() {
        let rp = rp();
        let app = router(rp);

        // 1. Mint a nonce over HTTP.
        let response = app
            .clone()
            .oneshot(post_json("/auth/mid/nonce", "{}".into()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let nonce = body_json(response).await["nonce"].as_str().unwrap().to_owned();

        // 2. Wallet-side: mint a real JWT echoing that nonce.
        let (identity, signer) = single_device_setup();
        let snapshot = fresh_identity(&identity);
        // iat must be near the real wall clock — the route reads SystemTime.
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, iat);

        // 3. Verify over HTTP.
        let body = serde_json::json!({ "jwt": jwt }).to_string();
        let response = app
            .clone()
            .oneshot(post_json("/auth/mid/verify", body.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let verified = body_json(response).await;
        assert_eq!(verified["did"].as_str().unwrap(), identity.did());
        assert_eq!(verified["roster_version"].as_u64().unwrap(), 1);

        // 4. Replay over HTTP → 401 nonce_rejected.
        let response = app
            .oneshot(post_json("/auth/mid/verify", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(response).await["error"].as_str().unwrap(),
            "nonce_rejected"
        );
    }

    /// A relying party whose anchor store is full answers a new DID with 503
    /// `anchor_capacity`, as a full nonce store answers with 503
    /// `nonce_capacity`: the service is out of room, the person did nothing
    /// wrong.
    #[tokio::test]
    async fn a_full_anchor_store_is_service_unavailable() {
        let auth = Authenticator::new(
            Arc::new(InMemoryNonceStore::new()),
            Arc::new(InMemoryAnchorStore::with_max_dids(0)),
        );
        let app = router(Arc::new(MidRp::new(MidRpConfig::new(RP), auth)));
        let response = app
            .clone()
            .oneshot(post_json("/auth/mid/nonce", "{}".into()))
            .await
            .unwrap();
        let nonce = body_json(response).await["nonce"].as_str().unwrap().to_owned();
        let (identity, signer) = single_device_setup();
        let snapshot = fresh_identity(&identity);
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, iat);
        let body = serde_json::json!({ "jwt": jwt }).to_string();
        let response = app
            .oneshot(post_json("/auth/mid/verify", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body_json(response).await["error"].as_str().unwrap(),
            "anchor_capacity"
        );
    }

    #[tokio::test]
    async fn malformed_token_is_bad_request() {
        let app = router(rp());
        let body = serde_json::json!({ "jwt": "garbage" }).to_string();
        let response = app
            .oneshot(post_json("/auth/mid/verify", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await["error"].as_str().unwrap(),
            "malformed_token"
        );
    }

    #[tokio::test]
    async fn on_verified_hook_takes_over_the_response() {
        let rp = rp();
        let hook: OnVerified = Arc::new(|session| {
            Some(
                (
                    StatusCode::OK,
                    [(header::SET_COOKIE, format!("sid={}", session.did))],
                    "signed-in",
                )
                    .into_response(),
            )
        });
        let app = router_with(rp.clone(), hook);

        let nonce = rp.issue_nonce().unwrap();
        let (identity, signer) = single_device_setup();
        let snapshot = fresh_identity(&identity);
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let jwt = mint_jwt(&snapshot, &signer, RP, &nonce, iat);

        let body = serde_json::json!({ "jwt": jwt }).to_string();
        let response = app
            .oneshot(post_json("/auth/mid/verify", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(cookie.starts_with("sid=did:mata:"));
    }
}
