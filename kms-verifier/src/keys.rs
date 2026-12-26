//! Roster keys, decoded once and remembered.
//!
//! Every verify decodes the signer's SEC1 public key from the roster: field
//! conversions plus an on-curve check (and a square root for a compressed
//! key). A service sees the same few device keys over and over, one decode per
//! request each time. Decoding is a pure function of the exact bytes, and only
//! keys that decoded are kept, so a hit returns exactly what
//! `VerifyingKey::from_sec1_bytes` would. The same pattern as mid-verify's
//! `decoded_point`.
//!
//! Bounded: at `CAP` entries the map is cleared and refills, so someone
//! sending fresh keys can cost memory up to the cap and time no worse than
//! before this existed.
//!
//! Each key is kept prepared (`mata_ecdsa::PreparedKey`: the key and its odd
//! multiples `Q, 3Q, .., 15Q`, which every verify would otherwise rebuild),
//! so a verify under a remembered key skips that work too.
//! `PreparedKey::from_sec1_bytes` accepts exactly the keys
//! `VerifyingKey::from_sec1_bytes` does. Memory: an entry is the 66-byte slot
//! and a pointer in the map plus about 860 bytes behind the `Arc` (the
//! prepared key, about 840, and the counts), and once the key has verified
//! a signature another 768 bytes for the upper half of its table, so the cap
//! holds about 7.1 MB at most.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use mata_ecdsa::PreparedKey;

/// The longest SEC1 encoding of a P-256 point (uncompressed).
const MAX_SEC1_LEN: usize = 65;
const CAP: usize = 4096;

/// The exact SEC1 bytes, their length first, so a short key padded with
/// zeros can never stand for a longer one.
type Slot = [u8; 1 + MAX_SEC1_LEN];

fn slot(sec1: &[u8]) -> Option<Slot> {
    if sec1.len() > MAX_SEC1_LEN {
        return None;
    }
    let mut s = [0u8; 1 + MAX_SEC1_LEN];
    s[0] = sec1.len() as u8;
    s[1..1 + sec1.len()].copy_from_slice(sec1);
    Some(s)
}

fn points() -> &'static Mutex<HashMap<Slot, Arc<PreparedKey>>> {
    static POINTS: OnceLock<Mutex<HashMap<Slot, Arc<PreparedKey>>>> = OnceLock::new();
    POINTS.get_or_init(Default::default)
}

/// `VerifyingKey::from_sec1_bytes(sec1).ok()`, prepared and remembered.
pub(crate) fn decode_sec1(sec1: &[u8]) -> Option<Arc<PreparedKey>> {
    // Longer than any point encoding: it cannot decode, and is not kept.
    let Some(s) = slot(sec1) else {
        return PreparedKey::from_sec1_bytes(sec1).ok().map(Arc::new);
    };
    if let Some(k) = points().lock().ok().and_then(|m| m.get(&s).cloned()) {
        return Some(k);
    }
    let key = Arc::new(PreparedKey::from_sec1_bytes(sec1).ok()?);
    if let Ok(mut m) = points().lock() {
        if m.len() >= CAP {
            m.clear();
        }
        m.insert(s, Arc::clone(&key));
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, VerifyingKey};

    fn plain(sec1: &[u8]) -> Option<Vec<u8>> {
        VerifyingKey::from_sec1_bytes(sec1)
            .ok()
            .map(|k| k.to_encoded_point(false).as_bytes().to_vec())
    }

    fn remembered(sec1: &[u8]) -> Option<Vec<u8>> {
        decode_sec1(sec1).map(|k| k.verifying_key().to_encoded_point(false).as_bytes().to_vec())
    }

    /// The remembered decode answers exactly as a fresh decode, on the first
    /// call (a miss) and on every later one (a hit), for keys and non-keys.
    #[test]
    fn remembered_decode_equals_plain_decode() {
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        for seed in 1u8..=24 {
            let sk = SigningKey::from_slice(&[seed; 32]).unwrap();
            let vk = sk.verifying_key();
            let full = vk.to_encoded_point(false).as_bytes().to_vec();
            let short = vk.to_encoded_point(true).as_bytes().to_vec();
            // A one-bit change in x is (almost always) off the curve.
            let mut off = full.clone();
            off[10] ^= 1;
            // The compressed form with the other parity is the negated point.
            let mut flipped = short.clone();
            flipped[0] ^= 1;
            // The compressed bytes zero-padded to 65 must not match the key.
            let mut padded = short.clone();
            padded.resize(65, 0);
            inputs.extend([full, short, off, flipped, padded]);
        }
        inputs.push(Vec::new());
        inputs.push(vec![0u8]);
        inputs.push(vec![4u8; 65]);
        inputs.push(vec![2u8; 33]);
        inputs.push(vec![4u8; 66]);
        inputs.push(vec![7u8; 200]);
        for round in 0..3 {
            for input in &inputs {
                assert_eq!(remembered(input), plain(input), "round {round}, input {input:?}");
            }
        }
    }
}
