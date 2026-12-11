//! Shared fixtures for the mID instruction-count drivers (`ir_mid_verify`,
//! `ir_mid_signin`). Every identity, key and token is a pure function of a
//! seed, so a run is the same work every time and callgrind's count is exact.
//! Measurement-only code: never linked into a deliverable.
#![allow(dead_code)]

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use kms_client::InMemoryDeviceSigner;
use mid_issuer::{
    build_mid_jwt, AttestedBy, ClaimRequest, ClaimValue, EmbeddedGenesisRoster,
    EmbeddedRosterChainEntry, EmbeddedVerificationMethod, IdentitySnapshot, RpRequest,
    VerificationMethod,
};
use mid_verify::keys;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

pub const VM_TYPE: &str = "EcdsaSecp256r1VerificationKey2019";
pub const RP: &str = "https://crm.example.com";
pub const NOW: u64 = 1_760_000_000;

pub fn key(seed: &str) -> SigningKey {
    let bytes: [u8; 32] = Sha256::digest(format!("{seed}-ir-mid").as_bytes()).into();
    SigningKey::from_bytes(&bytes.into()).expect("seed key")
}

/// An identity with `devices` devices: a genesis roster holding device 0,
/// then one chain entry per added device, each signed by the genesis key.
pub struct Identity {
    pub did: String,
    pub keys: Vec<SigningKey>,
    pub snapshot: IdentitySnapshot,
}

fn vm(did: &str, n: usize, k: &SigningKey) -> VerificationMethod {
    VerificationMethod {
        id: format!("{did}#dev-{n}"),
        vm_type: VM_TYPE.into(),
        controller: did.into(),
        public_key_multibase: keys::multibase_from_pubkey(k.verifying_key()),
    }
}

fn sign_b64(canonical: &[u8], k: &SigningKey) -> String {
    let prehash: [u8; 32] = Sha256::digest(canonical).into();
    let sig: Signature = k.sign_prehash(&prehash).expect("sign");
    URL_SAFE_NO_PAD.encode(sig.normalize_s().unwrap_or(sig).to_bytes())
}

fn claim(value: String) -> ClaimValue {
    ClaimValue {
        value: serde_json::Value::String(value),
        attested_by: AttestedBy::SelfAttested,
        verified_at_signup: None,
        computed_at: None,
        formula_version: None,
    }
}

pub fn identity(seed: &str, devices: usize) -> Identity {
    let keys_: Vec<SigningKey> = (0..devices).map(|n| key(&format!("{seed}-{n}"))).collect();
    let did = keys::did_from_pubkey(keys_[0].verifying_key());
    let mut genesis = EmbeddedGenesisRoster {
        version: 1,
        did: did.clone(),
        verification_methods: vec![vm(&did, 0, &keys_[0])],
        signed_at: 1_700_000_000,
        self_signed_by_genesis_key: String::new(),
    };
    genesis.self_signed_by_genesis_key =
        sign_b64(&mid_issuer::canonical::genesis_canonical_bytes(&genesis), &keys_[0]);
    let mut chain = Vec::new();
    for n in 1..devices {
        let mut entry = EmbeddedRosterChainEntry {
            version: (n + 1) as u64,
            did: did.clone(),
            verification_methods: (0..=n).map(|m| vm(&did, m, &keys_[m])).collect(),
            signed_at: 1_700_000_000 + n as u64 * 1_000,
            signed_by_signer_in_prior_roster: String::new(),
            signer_kid: "dev-0".into(),
        };
        entry.signed_by_signer_in_prior_roster =
            sign_b64(&mid_issuer::canonical::chain_entry_canonical_bytes(&entry), &keys_[0]);
        chain.push(entry);
    }
    let last = devices - 1;
    let current = EmbeddedVerificationMethod {
        id: format!("{did}#dev-{last}"),
        vm_type: VM_TYPE.into(),
        controller: did.clone(),
        public_key_multibase: keys::multibase_from_pubkey(keys_[last].verifying_key()),
    };
    let mut approved = BTreeMap::new();
    approved.insert("did".to_string(), claim(did.clone()));
    approved.insert("display_name".to_string(), claim(format!("Ada {seed}")));
    let snapshot = IdentitySnapshot {
        did: did.clone(),
        genesis_roster: genesis,
        roster_chain: chain,
        current_verification_method: current,
        approved_claims: approved,
    };
    Identity { did, keys: keys_, snapshot }
}

impl Identity {
    pub fn signer(&self) -> InMemoryDeviceSigner {
        let last = self.keys.len() - 1;
        InMemoryDeviceSigner::new(format!("dev-{last}"), self.keys[last].clone())
    }

    pub fn mint(&self, signer: &InMemoryDeviceSigner, nonce: &str, iat: u64) -> String {
        let req = RpRequest {
            rp_origin: RP.into(),
            nonce: nonce.into(),
            claims: ClaimRequest {
                required: vec!["did".into()],
                optional: vec!["display_name".into()],
                custom: BTreeMap::new(),
            },
        };
        build_mid_jwt(&req, &self.snapshot, signer, iat).expect("mint")
    }
}

/// FNV-1a over everything a driver produces, so any output change moves the anchor.
pub struct Fnv(pub u64);
impl Fnv {
    pub fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
    pub fn eat(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 ^= *b as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}
