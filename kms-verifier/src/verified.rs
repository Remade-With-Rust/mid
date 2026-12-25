//! ES256 signatures this process has already verified.
//!
//! The same assertion, roster update or genesis can arrive more than once: a
//! replayed assertion is verified in full before the nonce store refuses it,
//! and a re-sent roster envelope is verified again. Each is a full ECDSA
//! verification, the largest cost of a verify.
//!
//! **Why remembering is sound.** ECDSA verification is a pure function of
//! three inputs: the signer's key, the 32-byte message hash and the 64-byte
//! signature. An entry here is exactly those three, byte for byte (the key as
//! the SEC1 bytes it was decoded from, its length first), written only AFTER
//! the signature verified. So an entry admits precisely the inputs that
//! already passed, and any change to one bit of the key, the hash or the
//! signature misses and is verified in full. Nothing about trust is kept:
//! which key must sign, the roster version, the nonce and the freshness
//! window are still decided by the checks around this, on every call. The
//! mid-verify `verified` set, extended to kms-verifier.
//!
//! Bounded: at `CAP` entries the set is cleared and refills, so someone
//! sending fresh valid signatures can cost memory up to the cap and time no
//! worse than before this existed.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

/// The longest SEC1 encoding of a P-256 point (uncompressed).
const MAX_SEC1_LEN: usize = 65;

/// Key length | key (SEC1, zero-padded) | message hash | signature (r | s).
pub(crate) type Entry = [u8; 1 + MAX_SEC1_LEN + 32 + 64];
const CAP: usize = 4096;

fn set() -> &'static Mutex<HashSet<Entry>> {
    static SET: OnceLock<Mutex<HashSet<Entry>>> = OnceLock::new();
    SET.get_or_init(Default::default)
}

/// The entry for these inputs, or `None` when the key is longer than any
/// point encoding (then it is never remembered and always checked in full).
pub(crate) fn entry(sec1: &[u8], prehash: &[u8; 32], sig: &[u8; 64]) -> Option<Entry> {
    if sec1.len() > MAX_SEC1_LEN {
        return None;
    }
    let mut e = [0u8; 1 + MAX_SEC1_LEN + 32 + 64];
    e[0] = sec1.len() as u8;
    e[1..1 + sec1.len()].copy_from_slice(sec1);
    e[1 + MAX_SEC1_LEN..1 + MAX_SEC1_LEN + 32].copy_from_slice(prehash);
    e[1 + MAX_SEC1_LEN + 32..].copy_from_slice(sig);
    Some(e)
}

pub(crate) fn verified_before(e: &Entry) -> bool {
    set().lock().map(|s| s.contains(e)).unwrap_or(false)
}

/// Record a signature that has just verified. Call only after success.
pub(crate) fn remember(e: Entry) {
    if let Ok(mut s) = set().lock() {
        if s.len() >= CAP {
            s.clear();
        }
        s.insert(e);
    }
}
