//! ir_kms_verify: instruction-count driver for `kms_verifier::Verifier`.
//! Thirty identities of three devices in the in-memory resolver. Every
//! device signs four assertions (issue nonce, sign, verify) across three
//! purposes; every identity verifies a roster update and a genesis; replays
//! and wrong-purpose assertions are refused. Clock, nonces and keys are
//! fixed, so the count is exact. Prints work-parity anchors.

#[path = "../../mid-signin/examples/ir_common/cg.rs"]
mod cg;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use kms_verifier::{
    verify_genesis, Clock, DidDocumentV2, InMemoryDidResolver, InMemoryNonceStore, NonceEnvelope,
    NonceGenerator, RosterEntry, RosterUpdate, SignedAssertion, Verifier,
};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};

const NOW: u64 = 1_788_470_400;
const PURPOSES: [&str; 3] = ["get_accounts", "contact_pull", "doc_sign_create"];

struct FixedClock;
impl Clock for FixedClock {
    fn now_secs(&self) -> u64 {
        NOW
    }
}

struct Counting(AtomicU64);
impl NonceGenerator for Counting {
    fn random_32(&self) -> [u8; 32] {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let mut out = [0x5au8; 32];
        out[..8].copy_from_slice(&n.to_be_bytes());
        out
    }
}

struct Fnv(u64);
impl Fnv {
    fn eat(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn key(id: u32, dev: u32) -> SigningKey {
    let mut b = [0x22u8; 32];
    b[0] = 0x02;
    b[28..32].copy_from_slice(&(id * 16 + dev + 1).to_be_bytes());
    SigningKey::from_bytes(&b.into()).expect("key")
}

fn pubkey(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_encoded_point(false).as_bytes().to_vec()
}

fn entry(k: &SigningKey, dev: u32) -> RosterEntry {
    RosterEntry {
        device_id: format!("dev-{dev}"),
        pubkey: pubkey(k),
        added_at: NOW - 5_000 + dev as u64,
        label: format!("device number {dev}"),
    }
}

/// The wallet's half: not counted (collection paused while signing).
fn sign(env: &NonceEnvelope, k: &SigningKey, device: &str) -> SignedAssertion {
    cg::off();
    let raw: Signature = k.sign_prehash(&env.canonical_bytes()).expect("sign");
    let a = SignedAssertion {
        envelope_version: SignedAssertion::CURRENT_VERSION,
        envelope_type: SignedAssertion::TYPE.into(),
        nonce_envelope: env.clone(),
        device_id: device.into(),
        signature: raw.normalize_s().unwrap_or(raw).to_bytes().to_vec(),
    };
    cg::on();
    a
}

fn roster_update(did: &str, prior: u64, roster: Vec<RosterEntry>, signer: &str, k: &SigningKey) -> RosterUpdate {
    cg::off();
    let mut u = RosterUpdate {
        envelope_version: RosterUpdate::CURRENT_VERSION,
        envelope_type: RosterUpdate::TYPE.to_string(),
        did: did.to_string(),
        prior_version: prior,
        new_version: prior + 1,
        new_roster: roster,
        signed_at: NOW,
        signer_device_id: signer.to_string(),
        signature: Vec::new(),
    };
    let sig: Signature = k.sign_prehash(&u.canonical_bytes()).expect("sign");
    u.signature = sig.normalize_s().unwrap_or(sig).to_bytes().to_vec();
    cg::on();
    u
}

fn main() {
    if std::env::var_os("IR_GEN").is_some() {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(run());
}

async fn run() {
    let resolver = Arc::new(InMemoryDidResolver::new());
    let verifier = Verifier::new(
        "kms-banking-proxy",
        "kms-banking",
        PURPOSES.iter().map(|p| p.to_string()),
        Arc::new(InMemoryNonceStore::new()),
        resolver.clone(),
    )
    .with_clock(Arc::new(FixedClock))
    .with_nonce_generator(Arc::new(Counting(AtomicU64::new(0))));

    let ids: Vec<(String, [SigningKey; 3])> = (0..30u32)
        .map(|i| {
            let ks = [key(i, 0), key(i, 1), key(i, 2)];
            (kms_verifier::did_from_pubkey_sec1(&pubkey(&ks[0])).unwrap(), ks)
        })
        .collect();
    for (did, ks) in &ids {
        resolver
            .upsert(DidDocumentV2 {
                did: did.clone(),
                roster_version: 3,
                roster: (0..3).map(|d| entry(&ks[d as usize], d)).collect(),
                updated_at: NOW - 100,
            })
            .await;
    }

    // Measured from here: the verifier's work only.
    cg::on();
    let mut fnv = Fnv(0xcbf2_9ce4_8422_2325);
    let (mut ok, mut refused) = (0u64, 0u64);
    let mut note = |r: Result<String, String>, fnv: &mut Fnv| match r {
        Ok(s) => {
            ok += 1;
            fnv.eat(s.as_bytes());
        }
        Err(e) => {
            refused += 1;
            fnv.eat(e.as_bytes());
        }
    };

    for round in 0..4usize {
        for (did, ks) in &ids {
            for d in 0..3usize {
                let purpose = PURPOSES[(round + d) % 3];
                let env = verifier.issue_nonce(did, purpose).await.expect("nonce");
                let a = sign(&env, &ks[d], &format!("dev-{d}"));
                let r = verifier.verify(&a, purpose).await;
                note(r.map(|v| format!("{}|{}|{}|{}", v.did, v.device_id, v.purpose, v.roster_version)).map_err(|e| e.to_string()), &mut fnv);
                if round == 0 && d == 0 {
                    // Replay of a spent nonce, then a wrong-purpose assertion.
                    let r = verifier.verify(&a, purpose).await;
                    note(r.map(|v| v.did).map_err(|e| e.to_string()), &mut fnv);
                    let env = verifier.issue_nonce(did, PURPOSES[0]).await.expect("nonce");
                    let a = sign(&env, &ks[0], "dev-0");
                    let r = verifier.verify(&a, PURPOSES[1]).await;
                    note(r.map(|v| v.did).map_err(|e| e.to_string()), &mut fnv);
                }
            }
        }
    }
    for (did, ks) in &ids {
        let roster: Vec<RosterEntry> = (0..3).map(|d| entry(&ks[d as usize], d)).collect();
        let u = roster_update(did, 3, roster[..2].to_vec(), "dev-1", &ks[1]);
        let r = verifier.verify_roster_update(&u).await;
        note(r.map(|v| format!("{}|{}|{}", v.did, v.signer_device_id, v.new_roster_version)).map_err(|e| e.to_string()), &mut fnv);
        let g = roster_update(did, 0, roster[..1].to_vec(), "dev-0", &ks[0]);
        let r = verify_genesis(&g, NOW);
        note(r.map(|v| format!("{}|{}|{}", v.did, v.signer_device_id, v.new_roster_version)).map_err(|e| e.to_string()), &mut fnv);
    }
    drop(note);
    cg::off();
    println!("ANCHOR kverify ok {ok} refused {refused} fnv {:016x}", fnv.0);
}
