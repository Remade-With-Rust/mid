//! Instruction-count driver for mata-sign (run under callgrind by the campaign
//! harness; measurement only, never shipped). `ir_sign <part>`, part one of
//! `sign`, `verify`, `chain`. Each prints one anchor line: its counts and an FNV
//! over every output byte (tokens, DIDs, hashes, versions), so a change that
//! alters any output moves the anchor.
//!
//! Fixed keys, fixed content and fixed times only: ECDSA signing is RFC 6979
//! (deterministic), so the counts repeat exactly.
//!
//! - `sign`: 150 statements of a genesis identity, content 40 B to 4 KiB, with
//!   and without context / nonce / preview (the IAMHUMAN post and chat-proof
//!   shapes).
//! - `verify`: verifying those 150 tokens and matching their content.
//! - `chain`: 150 statements signed by a second device, added through a roster
//!   chain entry, then verified (one more roster signature per verify).

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kms_client::InMemoryDeviceSigner;
use mid_issuer::{
    EmbeddedGenesisRoster, EmbeddedRosterChainEntry, EmbeddedVerificationMethod, IdentitySnapshot,
    VerificationMethod,
};
use mid_verify::keys::{did_from_pubkey, multibase_from_pubkey};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

use mata_sign::{sign_statement, verify_statement, StatementInput, VerifyOptions};

const N: usize = 150;
const IAT: u64 = 1_716_700_000;

struct Fnv(u64);
impl Fnv {
    fn add(&mut self, b: &[u8]) {
        for x in b {
            self.0 ^= *x as u64;
            self.0 = self.0.wrapping_mul(0x100_0000_01b3);
        }
    }
}

fn key(seed: &str) -> SigningKey {
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(b"-mata-sign-ir-seed");
    let b: [u8; 32] = h.finalize().into();
    SigningKey::from_bytes(&b.into()).unwrap()
}

fn sig_b64(canonical: &[u8], k: &SigningKey) -> String {
    let prehash: [u8; 32] = Sha256::digest(canonical).into();
    let sig: Signature = k.sign_prehash(&prehash).unwrap();
    URL_SAFE_NO_PAD.encode(sig.normalize_s().unwrap_or(sig).to_bytes())
}

fn vm(did: &str, id: &str, k: &SigningKey) -> VerificationMethod {
    VerificationMethod {
        id: format!("{did}#{id}"),
        vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
        controller: did.to_string(),
        public_key_multibase: multibase_from_pubkey(k.verifying_key()),
    }
}

fn head(v: &VerificationMethod) -> EmbeddedVerificationMethod {
    EmbeddedVerificationMethod {
        id: v.id.clone(),
        vm_type: v.vm_type.clone(),
        controller: v.controller.clone(),
        public_key_multibase: v.public_key_multibase.clone(),
    }
}

/// A genesis identity, and (with `chain`) the same identity after a device add,
/// signing from the added device.
fn identity(chain: bool) -> (IdentitySnapshot, InMemoryDeviceSigner) {
    let gk = key("alice");
    let did = did_from_pubkey(gk.verifying_key());
    let laptop = vm(&did, "laptop", &gk);
    let mut genesis = EmbeddedGenesisRoster {
        version: 1,
        did: did.clone(),
        verification_methods: vec![laptop.clone()],
        signed_at: 1_700_000_000,
        self_signed_by_genesis_key: String::new(),
    };
    genesis.self_signed_by_genesis_key =
        sig_b64(&mid_issuer::canonical::genesis_canonical_bytes(&genesis), &gk);
    if !chain {
        let snap = IdentitySnapshot {
            did: did.clone(),
            genesis_roster: genesis,
            roster_chain: vec![],
            current_verification_method: head(&laptop),
            approved_claims: BTreeMap::new(),
        };
        return (snap, InMemoryDeviceSigner::new("laptop", gk));
    }
    let pk = key("alice-phone");
    let phone = vm(&did, "phone", &pk);
    let mut entry = EmbeddedRosterChainEntry {
        version: 2,
        did: did.clone(),
        verification_methods: vec![laptop, phone.clone()],
        signed_at: 1_700_000_100,
        signed_by_signer_in_prior_roster: String::new(),
        signer_kid: "laptop".into(),
    };
    entry.signed_by_signer_in_prior_roster =
        sig_b64(&mid_issuer::canonical::chain_entry_canonical_bytes(&entry), &gk);
    let snap = IdentitySnapshot {
        did,
        genesis_roster: genesis,
        roster_chain: vec![entry],
        current_verification_method: head(&phone),
        approved_claims: BTreeMap::new(),
    };
    (snap, InMemoryDeviceSigner::new("phone", pk))
}

/// Content `i`: 40 B to 4 KiB of fixed text.
fn content(i: usize) -> Vec<u8> {
    let len = [40usize, 280, 1024, 4096][i % 4];
    (0..len).map(|j| b"abcdefghijklmnopqrstuvwxyz .,"[(i * 7 + j) % 29]).collect()
}

fn input(i: usize, c: &[u8]) -> StatementInput<'_> {
    let mut s = StatementInput::bytes(c, if i % 2 == 0 { "text/plain" } else { "application/json" });
    if i % 3 == 0 {
        s.context = Some("mata-chatting/proof/v1".into());
    }
    if i % 5 == 0 {
        s.nonce = Some(format!("nonce-{i:04}"));
    }
    if i % 4 == 1 {
        s.preview = Some(String::from_utf8_lossy(&c[..40]).into_owned());
    }
    s
}

fn tokens(snap: &IdentitySnapshot, signer: &InMemoryDeviceSigner, contents: &[Vec<u8>]) -> Vec<String> {
    contents
        .iter()
        .enumerate()
        .map(|(i, c)| sign_statement(&input(i, c), snap, signer, IAT + i as u64).unwrap())
        .collect()
}

fn verify_all(toks: &[String], contents: &[Vec<u8>], f: &mut Fnv) -> usize {
    let opts = VerifyOptions { now_unix_secs: IAT + 1_000, max_iat_skew_secs: 120, ..Default::default() };
    let mut ok = 0;
    for (t, c) in toks.iter().zip(contents) {
        let v = verify_statement(t, &opts).unwrap();
        f.add(v.did.as_bytes());
        f.add(&v.content_hash);
        f.add(&v.current_version.to_le_bytes());
        f.add(&v.genesis_roster_hash);
        ok += v.matches_content(c) as usize;
    }
    ok
}

fn main() {
    let part = std::env::args().nth(1).unwrap_or_default();
    let contents: Vec<Vec<u8>> = (0..N).map(content).collect();
    let mut f = Fnv(0xcbf2_9ce4_8422_2325);
    let counts = match part.as_str() {
        "sign" => {
            let (snap, signer) = identity(false);
            let toks = tokens(&snap, &signer, &contents);
            let bytes: usize = toks.iter().map(|t| t.len()).sum();
            toks.iter().for_each(|t| f.add(t.as_bytes()));
            format!("signed {} bytes {bytes}", toks.len())
        }
        "verify" | "chain" => {
            let (snap, signer) = identity(part == "chain");
            let toks = tokens(&snap, &signer, &contents);
            // Signing is setup here; the same count is in `sign`, so the
            // difference is the verify cost.
            let ok = verify_all(&toks, &contents, &mut f);
            format!("verified {ok}")
        }
        _ => {
            eprintln!("usage: ir_sign sign|verify|chain");
            std::process::exit(2)
        }
    };
    println!("ir {part} {counts} fnv {:016x}", f.0);
}
