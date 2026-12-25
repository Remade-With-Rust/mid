use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Mutex;

use crate::error::RpError;

/// Default time-to-live for an issued, unconsumed nonce: 10 minutes — ample
/// for a human to complete the consent screen, short enough that abandoned
/// nonces don't accumulate.
pub const DEFAULT_NONCE_TTL_SECS: u64 = 600;

/// Default ceiling on simultaneously-live nonces. Bounds memory/disk under a
/// nonce-issuance flood; the in-memory store keeps each nonce's 32 bytes
/// twice (the lookup map and the issue-time order), about 10 MB when full.
pub const DEFAULT_MAX_LIVE_NONCES: usize = 100_000;

/// A single-use nonce store. The RP issues a nonce per sign-in (embedded in
/// the mID request, echoed in the returned JWT) and consumes it when the
/// token verifies; a second presentation of the same nonce fails, defeating
/// token replay. The verifier only checks nonce *equality* — proving the
/// nonce was ours and enforcing single use is this store's job.
///
/// `now_unix_secs` is a parameter (never read from a clock inside the store)
/// so implementations stay pure and deterministic under test.
pub trait NonceStore: Send + Sync {
    /// Issue and record a fresh single-use nonce.
    ///
    /// Errors with [`RpError::NonceCapacity`] when the live set is full and
    /// holds nothing expired to evict, or [`RpError::Store`] on backend
    /// failure.
    fn issue(&self, now_unix_secs: u64) -> Result<String, RpError>;

    /// Consume a nonce. Returns `true` iff it had been issued, had not
    /// expired, and had not yet been used. Expired or unknown nonces return
    /// `false` — indistinguishable by design (both are rejections).
    fn consume(&self, nonce: &str, now_unix_secs: u64) -> Result<bool, RpError>;
}

/// Process-local [`NonceStore`] with TTL expiry and a live-set ceiling.
/// For persistence across restarts use `RedbStore` (feature `redb-store`)
/// or implement the trait over your own database.
pub struct InMemoryNonceStore {
    ttl_secs: u64,
    max_live: usize,
    live: Mutex<LiveNonces>,
}

/// The live nonces, held twice: by nonce for `consume`, and in issue-time
/// order so a full store finds its expired nonces at the front instead of
/// walking every one. Both always hold exactly the same nonces.
#[derive(Default)]
struct LiveNonces {
    /// nonce → issued_at (Unix seconds), keyed by the nonce's 32 raw bytes
    /// rather than its 64-character hex: issuing keeps no second copy of
    /// the hex String, and see [`NonceKeyHasher`] for why the keys need no
    /// keyed hash.
    by_nonce: HashMap<[u8; 32], u64, BuildHasherDefault<NonceKeyHasher>>,
    /// `(issued_at, nonce)` for every entry of `by_nonce`, oldest first.
    by_time: BTreeSet<(u64, [u8; 32])>,
}

impl LiveNonces {
    fn len(&self) -> usize {
        self.by_nonce.len()
    }

    fn insert(&mut self, nonce: [u8; 32], issued_at: u64) {
        // 32 random bytes never repeat in practice; if they ever did, the
        // older entry's place in the time order goes with it.
        if let Some(older) = self.by_nonce.insert(nonce, issued_at) {
            self.by_time.remove(&(older, nonce));
        }
        self.by_time.insert((issued_at, nonce));
    }

    fn remove(&mut self, nonce: &[u8; 32]) -> Option<u64> {
        let issued_at = self.by_nonce.remove(nonce)?;
        self.by_time.remove(&(issued_at, *nonce));
        Some(issued_at)
    }

    /// Drop every nonce whose TTL has run out at `now_unix_secs`: the same
    /// set the old whole-map `retain` dropped. Being expired only gets more
    /// likely the earlier a nonce was issued, so the expired ones are exactly
    /// the front of the time order; this stops at the first live one and
    /// costs one step per expired nonce, however many are live.
    fn sweep_expired(&mut self, now_unix_secs: u64, ttl_secs: u64) {
        while let Some(&(issued_at, nonce)) = self.by_time.first() {
            if now_unix_secs < issued_at.saturating_add(ttl_secs) {
                break;
            }
            self.by_time.pop_first();
            self.by_nonce.remove(&nonce);
        }
    }
}

impl Default for InMemoryNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryNonceStore {
    /// A store with the default TTL ([`DEFAULT_NONCE_TTL_SECS`]) and ceiling
    /// ([`DEFAULT_MAX_LIVE_NONCES`]).
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_NONCE_TTL_SECS, DEFAULT_MAX_LIVE_NONCES)
    }

    /// A store with explicit TTL and live-set ceiling.
    pub fn with_limits(ttl_secs: u64, max_live: usize) -> Self {
        Self {
            ttl_secs,
            max_live,
            live: Mutex::new(LiveNonces::default()),
        }
    }
}

impl NonceStore for InMemoryNonceStore {
    fn issue(&self, now_unix_secs: u64) -> Result<String, RpError> {
        let mut live = self.live.lock().expect("nonce mutex poisoned");
        if live.len() >= self.max_live {
            // Sweep expired entries before declaring capacity. Only the
            // expired front of the time order is visited, so a flood that
            // keeps the store full cannot make each refusal walk every live
            // nonce while `consume` waits for the lock.
            live.sweep_expired(now_unix_secs, self.ttl_secs);
            if live.len() >= self.max_live {
                return Err(RpError::NonceCapacity {
                    max_live: self.max_live,
                });
            }
        }
        let bytes = fresh_nonce_bytes()?;
        live.insert(bytes, now_unix_secs);
        Ok(to_hex(&bytes))
    }

    fn consume(&self, nonce: &str, now_unix_secs: u64) -> Result<bool, RpError> {
        let mut live = self.live.lock().expect("nonce mutex poisoned");
        // Every issued nonce is exactly 64 lowercase hex characters, so
        // anything else was never issued: `false`, as the unknown-nonce
        // lookup it replaces returned. Decoding is strict (no uppercase),
        // so only the exact text `issue` returned finds its entry.
        let Some(key) = from_hex_lower_32(nonce) else {
            return Ok(false);
        };
        match live.remove(&key) {
            Some(issued_at) => Ok(now_unix_secs < issued_at.saturating_add(self.ttl_secs)),
            None => Ok(false),
        }
    }
}

/// 32 bytes of OS randomness, hex-encoded (64 chars). ~256 bits of entropy —
/// unguessable, collision-free at any realistic issuance volume.
///
/// The in-memory store keeps the raw bytes and calls [`fresh_nonce_bytes`]
/// itself, so without the redb store this is used only by the tests.
#[cfg_attr(not(any(test, feature = "redb-store")), allow(dead_code))]
pub(crate) fn fresh_nonce() -> Result<String, RpError> {
    Ok(to_hex(&fresh_nonce_bytes()?))
}

/// The 32 random bytes behind [`fresh_nonce`].
fn fresh_nonce_bytes() -> Result<[u8; 32], RpError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| RpError::Store(format!("OS RNG unavailable for nonce issuance: {e}")))?;
    Ok(bytes)
}

/// Hashes an in-memory nonce key by its own first eight bytes.
///
/// Every key in the map was drawn by [`fresh_nonce_bytes`] from the OS
/// random source, never chosen by a caller, so any eight of its bytes are
/// already a uniform hash and a keyed SipHash over all of them adds
/// nothing. A presented nonce only looks up, and the run it probes is as
/// short as random keys make it. This must stay so: a map that ever holds
/// caller-chosen keys needs the default keyed hasher back.
#[derive(Default)]
struct NonceKeyHasher(u64);

impl Hasher for NonceKeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    /// `[u8; 32]` hashes as its length (written as eight bytes, the same
    /// for every key) and then its 32 bytes; each write folds in its first
    /// eight bytes.
    fn write(&mut self, bytes: &[u8]) {
        let mut word = [0u8; 8];
        let n = bytes.len().min(8);
        word[..n].copy_from_slice(&bytes[..n]);
        self.0 ^= u64::from_le_bytes(word);
    }
}

/// Value of each lowercase hex digit, and 0x80 for every other byte.
const HEX_VALUES: [u8; 256] = {
    let mut table = [0x80u8; 256];
    let mut i = 0;
    while i < 10 {
        table[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        table[b'a' as usize + i] = 10 + i as u8;
        i += 1;
    }
    table
};

/// The inverse of [`to_hex`] on 32 bytes: `Some` only for exactly 64
/// lowercase hex characters, the only text [`to_hex`] produces for them.
fn from_hex_lower_32(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    // Any byte that is not a lowercase hex digit maps to 0x80; collect
    // those bits and refuse once at the end instead of branching per digit.
    let mut bad = 0u8;
    for (byte, pair) in out.iter_mut().zip(text.chunks_exact(2)) {
        let hi = HEX_VALUES[usize::from(pair[0])];
        let lo = HEX_VALUES[usize::from(pair[1])];
        bad |= hi | lo;
        *byte = (hi << 4) | lo;
    }
    if bad & 0x80 != 0 {
        None
    } else {
        Some(out)
    }
}

/// Lowercase hex digits, indexed by nibble.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex, two digits per byte, high nibble first: the same text
/// `write!("{b:02x}")` gives, read from a table instead of going through
/// the formatting machinery 32 times per nonce.
fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The formatting-machinery encoder `to_hex` replaced. Kept as the oracle.
    fn to_hex_fmt(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn to_hex_matches_format_for_every_byte_and_length() {
        let all: Vec<u8> = (0..=255u8).collect();
        for b in &all {
            assert_eq!(to_hex(std::slice::from_ref(b)), to_hex_fmt(std::slice::from_ref(b)));
        }
        for len in 0..=all.len() {
            assert_eq!(to_hex(&all[..len]), to_hex_fmt(&all[..len]));
        }
        let mut rev = all.clone();
        rev.reverse();
        assert_eq!(to_hex(&rev), to_hex_fmt(&rev));
    }

    #[test]
    fn from_hex_lower_32_inverts_to_hex_and_refuses_everything_else() {
        let mut samples: Vec<[u8; 32]> = vec![[0u8; 32], [0xff; 32]];
        let mut ramp = [0u8; 32];
        for (i, b) in ramp.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(73).wrapping_add(19);
        }
        samples.push(ramp);
        for _ in 0..64 {
            samples.push(fresh_nonce_bytes().unwrap());
        }
        for bytes in &samples {
            let hex = to_hex(bytes);
            assert_eq!(from_hex_lower_32(&hex), Some(*bytes));
            // Text that was never issued: wrong case, wrong length, a
            // stray character, or non-ASCII of the right byte length.
            assert_eq!(from_hex_lower_32(&hex.to_uppercase()).is_some(), !hex.bytes().any(|c| c.is_ascii_alphabetic()));
            assert_eq!(from_hex_lower_32(&hex[..63]), None);
            assert_eq!(from_hex_lower_32(&format!("{hex}0")), None);
            assert_eq!(from_hex_lower_32(&format!("{}g", &hex[..63])), None);
            assert_eq!(from_hex_lower_32(&format!(" {}", &hex[1..])), None);
            assert_eq!(from_hex_lower_32(&format!("\u{e9}{}", &hex[2..])), None);
        }
        assert_eq!(from_hex_lower_32(""), None);

        // Every single byte value in every position: only lowercase hex
        // digits decode, to their own value.
        let base = "0".repeat(64);
        for pos in 0..64 {
            for c in 0..=255u8 {
                let mut text = base.clone().into_bytes();
                text[pos] = c;
                let want = match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    _ => None,
                };
                let got = std::str::from_utf8(&text).ok().and_then(from_hex_lower_32);
                let expected = want.map(|v| {
                    let mut out = [0u8; 32];
                    out[pos / 2] = if pos % 2 == 0 { v << 4 } else { v };
                    out
                });
                assert_eq!(got, expected, "byte {c:#04x} at {pos}");
            }
        }
    }

    #[test]
    fn nonce_key_hasher_spreads_random_keys() {
        use std::hash::BuildHasher as _;
        let build = BuildHasherDefault::<NonceKeyHasher>::default();
        let a = fresh_nonce_bytes().unwrap();
        let mut b = a;
        b[31] ^= 1;
        let mut c = a;
        c[0] ^= 1;
        // The hash is the key's first eight bytes (folded with the length
        // prefix, the same for every key): later bytes do not move it, the
        // first ones do.
        assert_eq!(build.hash_one(a), build.hash_one(b));
        assert_ne!(build.hash_one(a), build.hash_one(c));
    }

    /// `InMemoryNonceStore::consume` returns what the old String-keyed map
    /// returned: `true` only for the exact issued text, once, inside the
    /// TTL; `false` for everything else, malformed or not.
    #[test]
    fn consume_matches_the_string_keyed_store() {
        let store = InMemoryNonceStore::with_limits(60, 1_000);
        let mut reference: HashMap<String, u64> = HashMap::new();
        let mut issued = Vec::new();
        for i in 0..20u64 {
            let nonce = store.issue(1_000 + i).unwrap();
            reference.insert(nonce.clone(), 1_000 + i);
            issued.push(nonce);
        }
        let mut presented: Vec<String> = Vec::new();
        for nonce in &issued {
            presented.push(nonce.clone());
            presented.push(nonce.to_uppercase());
            presented.push(nonce[..63].to_string());
            presented.push(format!("{nonce}0"));
            presented.push(format!("{}x", &nonce[..63]));
        }
        presented.push(String::new());
        presented.push("0".repeat(64));
        presented.push("\u{e9}".repeat(32));
        // Consume everything twice, at a time inside the TTL of the early
        // nonces only, so expired, live, replayed and malformed all occur.
        for now in [1_065u64, 1_070] {
            for text in &presented {
                let want = match reference.remove(text.as_str()) {
                    Some(issued_at) => now < issued_at.saturating_add(60),
                    None => false,
                };
                assert_eq!(store.consume(text, now).unwrap(), want, "{text:?} at {now}");
            }
        }
        let live = store.live.lock().unwrap();
        assert!(live.by_nonce.is_empty());
        assert!(live.by_time.is_empty());
    }

    /// The whole-map store `issue` sweeps replaced: at capacity, `retain`
    /// every unexpired nonce, then refuse if still full. Kept as the oracle.
    struct RetainStore {
        ttl_secs: u64,
        max_live: usize,
        live: HashMap<String, u64>,
    }

    impl RetainStore {
        /// Whether `issue(now)` must succeed; records `nonce` if so.
        fn issue(&mut self, now: u64, nonce: &str) -> bool {
            if self.live.len() >= self.max_live {
                let ttl = self.ttl_secs;
                self.live.retain(|_, issued_at| now < issued_at.saturating_add(ttl));
                if self.live.len() >= self.max_live {
                    return false;
                }
            }
            self.live.insert(nonce.to_owned(), now);
            true
        }

        fn consume(&mut self, nonce: &str, now: u64) -> bool {
            match self.live.remove(nonce) {
                Some(issued_at) => now < issued_at.saturating_add(self.ttl_secs),
                None => false,
            }
        }
    }

    /// Sweeping only the expired front keeps the old semantics exactly:
    /// the same issues refused, the same consumes accepted, the same live
    /// count, also when the caller's clock steps backwards, and with
    /// issue times near `u64::MAX` where the expiry saturates.
    #[test]
    fn front_sweep_matches_the_whole_map_retain() {
        for (ttl, max_live, base) in [(50u64, 8usize, 1_000u64), (3, 1, 0), (50, 8, u64::MAX - 120)] {
            let store = InMemoryNonceStore::with_limits(ttl, max_live);
            let mut oracle = RetainStore { ttl_secs: ttl, max_live, live: HashMap::new() };
            let mut issued: Vec<String> = Vec::new();
            // A fixed pseudo-random walk (64-bit LCG), so failures repeat.
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ ttl;
            let mut next = || {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                state >> 33
            };
            for step in 0..4_000 {
                // Time wanders over twice the TTL, forwards and backwards.
                let now = base.saturating_add(next() % (2 * ttl + 40));
                match next() % 10 {
                    0..=5 => {
                        let got = store.issue(now);
                        let want_ok = match &got {
                            Ok(nonce) => oracle.issue(now, nonce),
                            Err(_) => oracle.issue(now, "never-issued"),
                        };
                        match got {
                            Ok(nonce) => {
                                assert!(want_ok, "step {step}: issued where the oracle refused");
                                issued.push(nonce);
                            }
                            Err(err) => {
                                assert!(!want_ok, "step {step}: refused where the oracle issued");
                                assert!(matches!(err, RpError::NonceCapacity { .. }), "{err:?}");
                                // The oracle recorded the placeholder; take it back.
                                oracle.live.remove("never-issued");
                            }
                        }
                    }
                    6..=8 if !issued.is_empty() => {
                        let i = (next() as usize) % issued.len();
                        let nonce = issued.swap_remove(i);
                        assert_eq!(store.consume(&nonce, now).unwrap(), oracle.consume(&nonce, now), "step {step}");
                    }
                    _ => {
                        let text = to_hex(&fresh_nonce_bytes().unwrap());
                        assert_eq!(store.consume(&text, now).unwrap(), oracle.consume(&text, now), "step {step}");
                    }
                }
                let live = store.live.lock().unwrap();
                assert_eq!(live.by_nonce.len(), oracle.live.len(), "step {step}");
                assert_eq!(live.by_time.len(), live.by_nonce.len(), "step {step}");
            }
        }
    }

    #[test]
    fn fresh_nonce_is_64_lowercase_hex() {
        let nonce = fresh_nonce().unwrap();
        assert_eq!(nonce.len(), 64);
        assert!(nonce.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    }
}
