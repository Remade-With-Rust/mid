//! Instruction-count driver for mata-identity (run under callgrind by the
//! campaign harness). `ir_identity <part>`, part one of `sign`, `verify`,
//! `proof`, `derive`. Each part prints one anchor line: its counts and an FNV
//! checksum over every output byte (signatures, DIDs, keys, error messages),
//! so a change that alters any output changes the anchor.
//!
//! Fixed keys and messages only: signing is RFC 6979 (deterministic), and the
//! DID documents get a fixed `updated`, so the counts repeat exactly.

use mata_identity::p256::ecdsa::VerifyingKey;
use mata_identity::*;

struct Fnv(u64);
impl Fnv {
    fn eat(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn scalar(i: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (j, b) in s.iter_mut().enumerate() {
        *b = (i as usize * 37 + j * 11 + 1) as u8;
    }
    s[0] = 0x3f; // well below the group order
    s
}

fn message(k: usize, m: usize) -> Vec<u8> {
    format!("mesh-frame/{k}/{m}/payload-{}", "x".repeat(40 + m % 50)).into_bytes()
}

fn keys() -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..8).map(|i| keypair_from_scalar_bytes(&scalar(i)).unwrap()).collect()
}

fn compressed(sec1: &[u8]) -> Vec<u8> {
    VerifyingKey::from_sec1_bytes(sec1).unwrap().to_encoded_point(true).as_bytes().to_vec()
}

fn sign(f: &mut Fnv) -> String {
    let keys = keys();
    let mut n = 0;
    for (k, (sk, _)) in keys.iter().enumerate() {
        for m in 0..25 {
            let der = sign_with_private_key(sk, &message(k, m)).unwrap();
            f.eat(&der);
            n += 1;
        }
    }
    // Out-of-range scalars are errors. (Wrong lengths panicked before the
    // fix; that is pinned by a unit test, not here, so the baseline runs.)
    for bad in [&[0u8; 32][..], &[0xffu8; 32][..]] {
        let e = sign_with_private_key(bad, b"m").unwrap_err();
        f.eat(e.to_string().as_bytes());
    }
    format!("signs {n}")
}

fn verify(f: &mut Fnv) -> String {
    let keys = keys();
    let (mut ok, mut bad) = (0, 0);
    for (k, (sk, pk)) in keys.iter().enumerate() {
        let pk_c = compressed(pk);
        let jwk = public_key_to_jwk(pk).unwrap();
        for m in 0..25 {
            let msg = message(k, m);
            let der = sign_with_private_key(sk, &msg).unwrap();
            for r in [
                verify_signature_sec1(pk, &msg, &der),
                verify_signature_sec1(&pk_c, &msg, &der),
                verify_signature(&jwk, &msg, &der),
            ] {
                match r {
                    Ok(()) => ok += 1,
                    Err(e) => {
                        bad += 1;
                        f.eat(e.to_string().as_bytes());
                    }
                }
            }
            if m % 5 == 0 {
                // Wrong message, wrong key, and a corrupted signature.
                let other = &keys[(k + 1) % keys.len()].1;
                let mut flipped = der.clone();
                let last = flipped.len() - 1;
                flipped[last] ^= 1;
                for r in [
                    verify_signature_sec1(pk, b"another message", &der),
                    verify_signature_sec1(other, &msg, &der),
                    verify_signature_sec1(pk, &msg, &flipped),
                    verify_signature_sec1(&pk[..64], &msg, &der),
                ] {
                    match r {
                        Ok(()) => ok += 1,
                        Err(e) => {
                            bad += 1;
                            f.eat(e.to_string().as_bytes());
                        }
                    }
                }
            }
        }
    }
    format!("ok {ok} rejected {bad}")
}

fn proof(f: &mut Fnv) -> String {
    let keys = keys();
    let (mut ok, mut bad) = (0, 0);
    for (k, (sk, pk)) in keys.iter().enumerate() {
        let controller = did_from_public_key_sec1(pk).unwrap();
        let entity = derive_entity_identity(&scalar(k as u8 + 40), &format!("holding-{k}")).unwrap();
        let p = build_control_proof(sk, &controller, &entity.entity_did, 1_788_470_400_000 + k as i64).unwrap();
        f.eat(p.signature_b64.as_bytes());
        // A proof is presented on every request that acts for the company.
        for _ in 0..10 {
            match verify_control_proof(&p, pk) {
                Ok(()) => ok += 1,
                Err(e) => {
                    bad += 1;
                    f.eat(e.to_string().as_bytes());
                }
            }
        }
        let mut forged = p.clone();
        forged.created_at_unix_ms += 1;
        if let Err(e) = verify_control_proof(&forged, pk) {
            bad += 1;
            f.eat(e.to_string().as_bytes());
        }

        // A DID document, self-signed once and verified on every read.
        let enc = keypair_from_scalar_bytes(&scalar(k as u8 + 80)).unwrap().1;
        let mut doc = build_initial_did_document(uuid::Uuid::from_bytes([k as u8 + 1; 16]), pk, &enc).unwrap();
        doc.updated = chrono::DateTime::from_timestamp(1_788_470_400, 0).unwrap();
        self_sign_did_document(&mut doc, sk).unwrap();
        f.eat(doc.proof.as_ref().unwrap().signature.as_bytes());
        f.eat(&canonicalize_for_signing_unsigned(&doc).unwrap());
        for _ in 0..10 {
            match verify_did_document_self_signature(&doc) {
                Ok(()) => ok += 1,
                Err(e) => {
                    bad += 1;
                    f.eat(e.to_string().as_bytes());
                }
            }
        }
        let mut tampered = doc.clone();
        tampered.version += 1;
        if let Err(e) = verify_did_document_self_signature(&tampered) {
            bad += 1;
            f.eat(e.to_string().as_bytes());
        }
    }
    format!("ok {ok} rejected {bad}")
}

fn derive(f: &mut Fnv) -> String {
    let mut n = 0;
    for i in 0..20u8 {
        let vault = scalar(i + 120);
        let root = derive_root_identity(&vault).unwrap();
        f.eat(root.did.as_bytes());
        f.eat(root.public_key_multibase.as_bytes());
        f.eat(&root.public_key_sec1);
        let entity = derive_entity_identity(&vault, &format!("holding-{i}")).unwrap();
        f.eat(entity.entity_did.as_bytes());
        let home = derive_home_key(&vault).unwrap();
        let keys = HomeKeys::from_home_key(&home);
        f.eat(&*keys.files);
        f.eat(&*keys.index);
        f.eat(&*keys.business);
        f.eat(&*derive_business_key(&vault).unwrap());
        f.eat(&derive_subordinate_key(&vault, PURPOSE_ENCRYPTION));
        n += 1;
    }
    format!("vaults {n}")
}

fn main() {
    let part = std::env::args().nth(1).unwrap_or_default();
    let mut f = Fnv(0xcbf2_9ce4_8422_2325);
    let counts = match part.as_str() {
        "sign" => sign(&mut f),
        "verify" => verify(&mut f),
        "proof" => proof(&mut f),
        "derive" => derive(&mut f),
        other => panic!("unknown part {other:?}"),
    };
    println!("ir {part} {counts} fnv {:016x}", f.0);
}
