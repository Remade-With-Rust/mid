//! ir_mid_signin: instruction-count driver for the whole sign-in round trip.
//! The RP issues a nonce, the wallet mints a token for it
//! (`mid_issuer::build_mid_jwt`), and the RP authenticates it with the nonce
//! read from the token (`Authenticator::authenticate_with_embedded_nonce`),
//! which verifies, consumes the nonce and checks the rollback anchor. Eight
//! identities sign in six times each; each first token is replayed once.

#[path = "ir_common/mod.rs"]
mod common;
#[path = "ir_common/cg.rs"]
mod cg;

use common::{identity, Fnv, NOW, RP};
use mid_signin::Authenticator;

fn main() {
    if std::env::var_os("IR_GEN").is_some() {
        return;
    }
    let ids: Vec<common::Identity> =
        (0..8).map(|i| identity(&format!("s{i}"), 1 + i % 3)).collect();
    let signers: Vec<_> = ids.iter().map(|id| id.signer()).collect();
    let line = ir_measured(&ids, &signers);
    println!("{line}");
}

/// The measured region: nonce, mint, authenticate, for every sign-in.
#[inline(never)]
fn ir_measured(ids: &[common::Identity], signers: &[kms_client::InMemoryDeviceSigner]) -> String {
    cg::on();
    let auth = Authenticator::in_memory();
    let (mut ok, mut rejected, mut token_bytes) = (0u64, 0u64, 0u64);
    let mut fnv = Fnv::new();
    for round in 0..6u64 {
        for (id, signer) in ids.iter().zip(signers) {
            let now = NOW + round;
            let nonce = auth.issue_nonce(now).expect("nonce");
            let jwt = id.mint(signer, &nonce, now);
            token_bytes += jwt.len() as u64;
            fnv.eat(jwt.as_bytes());
            let tries = if round == 0 { 2 } else { 1 };
            for _ in 0..tries {
                match auth.authenticate_with_embedded_nonce(&jwt, RP, now, 120) {
                    Ok(s) => {
                        ok += 1;
                        fnv.eat(s.did.as_bytes());
                        fnv.eat(&s.genesis_roster_hash);
                        fnv.eat(&s.current_version.to_be_bytes());
                    }
                    Err(e) => {
                        rejected += 1;
                        fnv.eat(e.to_string().as_bytes());
                    }
                }
            }
        }
    }
    cg::off();
    format!("ANCHOR msignin ok {ok} rejected {rejected} token_bytes {token_bytes} fnv {:016x}", fnv.0)
}
