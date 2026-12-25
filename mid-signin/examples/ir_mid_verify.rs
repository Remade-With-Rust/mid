//! ir_mid_verify: instruction-count driver for the relying party's verify
//! (`mid_verify::verify_mid_response`). Twelve identities of one to four
//! devices; each token verified five times, plus a wrong-audience and a
//! tampered-signature rejection per identity. Prints work-parity anchors:
//! counts, and an FNV over every verified field and every error message.

#[path = "ir_common/mod.rs"]
mod common;
#[path = "ir_common/cg.rs"]
mod cg;

use common::{identity, Fnv, NOW, RP};
use mid_verify::{verify_mid_response, VerifyConfig};

fn cfg(aud: &str, i: usize) -> VerifyConfig {
    VerifyConfig {
        expected_audience: aud.into(),
        expected_nonce: format!("nonce-{i:04}"),
        now_unix_secs: NOW,
        max_iat_skew_secs: 120,
    }
}

fn main() {
    if std::env::var_os("IR_GEN").is_some() {
        return; // nothing to make ahead: the fixtures are a pure function of seeds
    }
    let ids: Vec<common::Identity> =
        (0..12).map(|i| identity(&format!("v{i}"), 1 + i % 4)).collect();
    let tokens: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| id.mint(&id.signer(), &format!("nonce-{i:04}"), NOW - 30))
        .collect();
    let line = ir_measured(&tokens);
    println!("{line}");
}

/// The measured region (callgrind --toggle-collect=*ir_measured*): verification only.
#[inline(never)]
fn ir_measured(tokens: &[String]) -> String {
    cg::on();
    let (mut ok, mut rejected, mut versions, mut hashes) = (0u64, 0u64, 0u64, 0u64);
    let mut fnv = Fnv::new();
    let mut record = |r: Result<mid_verify::VerifiedMid, mid_verify::VerifyError>| match r {
        Ok(v) => {
            ok += 1;
            versions += v.current_version;
            hashes += v.roster_hashes.len() as u64;
            fnv.eat(v.did.as_bytes());
            fnv.eat(&v.genesis_roster_hash);
            for (ver, h) in &v.roster_hashes {
                fnv.eat(&ver.to_be_bytes());
                fnv.eat(h);
            }
            fnv.eat(serde_json::to_string(&v.claims).unwrap().as_bytes());
        }
        Err(e) => {
            rejected += 1;
            fnv.eat(e.to_string().as_bytes());
        }
    };
    for _ in 0..5 {
        for (i, jwt) in tokens.iter().enumerate() {
            record(verify_mid_response(jwt, &cfg(RP, i)));
        }
    }
    for (i, jwt) in tokens.iter().enumerate() {
        record(verify_mid_response(jwt, &cfg("https://elsewhere.example", i)));
        let mut tampered = jwt.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        record(verify_mid_response(&tampered, &cfg(RP, i)));
    }
    drop(record);
    cg::off();
    format!("ANCHOR mverify ok {ok} rejected {rejected} versions {versions} hashes {hashes} fnv {:016x}", fnv.0)
}
