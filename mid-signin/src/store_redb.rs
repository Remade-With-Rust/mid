//! Embedded persistent [`NonceStore`] + [`AnchorStore`] over redb — the
//! pure-Rust storage engine spacedb-store uses. One file, two tables, no
//! schema for the adopter to manage: this is the "bolt into your database"
//! default for RPs that don't want to wire the traits into their own DB.

use std::path::Path;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::anchor::{
    check_against_anchor, check_pq_against_anchor, next_pq_anchor, AnchorStore, PqAnchor,
    PresentedRoster,
};
use crate::error::RpError;
use crate::nonce::{fresh_nonce, NonceStore, DEFAULT_MAX_LIVE_NONCES, DEFAULT_NONCE_TTL_SECS};

/// nonce (hex) → issued_at (Unix seconds)
const NONCES: TableDefinition<&str, u64> = TableDefinition::new("mid_rp_nonces");
/// (issued_at, nonce) for every row of [`NONCES`], so a full store finds its
/// expired nonces at the front instead of reading every row. Rebuilt from
/// [`NONCES`] whenever the store opens: a file from an earlier release has no
/// such table, and an earlier release that opens this file keeps
/// [`NONCES`] without it.
const NONCES_BY_TIME: TableDefinition<(u64, &str), ()> = TableDefinition::new("mid_rp_nonces_by_time");
/// did → 40 bytes: genesis_roster_hash (32) ‖ last_seen_version (u64 BE)
const ANCHORS: TableDefinition<&str, &[u8]> = TableDefinition::new("mid_rp_anchors");

/// A single-file persistent store implementing both [`NonceStore`] and
/// [`AnchorStore`]. Live nonces survive a restart (an issued nonce can be
/// consumed by the post-restart process) and — more importantly — anchors
/// survive, so genesis-spoofing and rollback detection keep their memory
/// across deploys.
///
/// ```ignore
/// let store = Arc::new(RedbStore::open("mata-auth.redb")?);
/// let auth = Authenticator::new(store.clone(), store);
/// ```
pub struct RedbStore {
    db: Database,
    ttl_secs: u64,
    max_live: usize,
}

impl RedbStore {
    /// Open (or create) the store at `path` with default nonce limits.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RpError> {
        Self::open_with_limits(path, DEFAULT_NONCE_TTL_SECS, DEFAULT_MAX_LIVE_NONCES)
    }

    /// Open (or create) the store with explicit nonce TTL and live ceiling.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        ttl_secs: u64,
        max_live: usize,
    ) -> Result<Self, RpError> {
        let db = Database::create(path).map_err(store_err)?;
        // Materialize both tables so later read transactions never hit
        // TableDoesNotExist on a fresh file.
        let txn = db.begin_write().map_err(store_err)?;
        {
            txn.open_table(NONCES).map_err(store_err)?;
            txn.open_table(ANCHORS).map_err(store_err)?;
        }
        // The time index, rebuilt from the nonces themselves (one pass over
        // the live nonces, once per open), so it holds exactly them however
        // the file was last written.
        txn.delete_table(NONCES_BY_TIME).map_err(store_err)?;
        {
            let nonces = txn.open_table(NONCES).map_err(store_err)?;
            let mut by_time = txn.open_table(NONCES_BY_TIME).map_err(store_err)?;
            for entry in nonces.iter().map_err(store_err)? {
                let (nonce, issued_at) = entry.map_err(store_err)?;
                by_time
                    .insert((issued_at.value(), nonce.value()), ())
                    .map_err(store_err)?;
            }
        }
        txn.commit().map_err(store_err)?;
        Ok(Self {
            db,
            ttl_secs,
            max_live,
        })
    }
}

impl NonceStore for RedbStore {
    fn issue(&self, now_unix_secs: u64) -> Result<String, RpError> {
        let txn = self.db.begin_write().map_err(store_err)?;
        let issued = {
            let mut table = txn.open_table(NONCES).map_err(store_err)?;
            let mut by_time = txn.open_table(NONCES_BY_TIME).map_err(store_err)?;
            let mut full = false;
            if table.len().map_err(store_err)? as usize >= self.max_live {
                // Sweep expired entries before declaring capacity. Being
                // expired only gets more likely the earlier a nonce was
                // issued, so the expired ones are exactly the front of the
                // time index: read up to the first live one and stop. A flood
                // that keeps the store full then costs each refusal one read,
                // not a walk over every live nonce inside the write
                // transaction `consume` waits for.
                let mut expired: Vec<(u64, String)> = Vec::new();
                for entry in by_time.iter().map_err(store_err)? {
                    let (key, _) = entry.map_err(store_err)?;
                    let (issued_at, nonce) = key.value();
                    if now_unix_secs < issued_at.saturating_add(self.ttl_secs) {
                        break;
                    }
                    expired.push((issued_at, nonce.to_owned()));
                }
                for (issued_at, nonce) in &expired {
                    table.remove(nonce.as_str()).map_err(store_err)?;
                    by_time.remove((*issued_at, nonce.as_str())).map_err(store_err)?;
                }
                if table.len().map_err(store_err)? as usize >= self.max_live {
                    if expired.is_empty() {
                        // Nothing changed: the transaction is dropped unwritten.
                        return Err(RpError::NonceCapacity {
                            max_live: self.max_live,
                        });
                    }
                    // Still full, but keep the sweep, so the next refusal
                    // does not read the same expired nonces again.
                    full = true;
                }
            }
            if full {
                None
            } else {
                let nonce = fresh_nonce()?;
                table
                    .insert(nonce.as_str(), now_unix_secs)
                    .map_err(store_err)?;
                by_time
                    .insert((now_unix_secs, nonce.as_str()), ())
                    .map_err(store_err)?;
                Some(nonce)
            }
        };
        txn.commit().map_err(store_err)?;
        issued.ok_or(RpError::NonceCapacity {
            max_live: self.max_live,
        })
    }

    fn consume(&self, nonce: &str, now_unix_secs: u64) -> Result<bool, RpError> {
        let txn = self.db.begin_write().map_err(store_err)?;
        let consumed = {
            let mut table = txn.open_table(NONCES).map_err(store_err)?;
            let issued_at = table
                .remove(nonce)
                .map_err(store_err)?
                .map(|guard| guard.value());
            match issued_at {
                Some(issued_at) => {
                    let mut by_time = txn.open_table(NONCES_BY_TIME).map_err(store_err)?;
                    by_time.remove((issued_at, nonce)).map_err(store_err)?;
                    now_unix_secs < issued_at.saturating_add(self.ttl_secs)
                }
                None => false,
            }
        };
        txn.commit().map_err(store_err)?;
        Ok(consumed)
    }
}

impl RedbStore {
    /// Forget the anchor kept for `did`, so its next sign-in anchors afresh.
    /// Returns whether one was kept.
    ///
    /// For an operator, after a person's roster was legitimately re-minted (a
    /// wallet whose cache was cleared rebuilt its chain, 2026-10-15): the
    /// anchor then refuses that person as a fork for good, and nothing in the
    /// protocol can tell the two apart. One DID only; every other anchor keeps
    /// its protection.
    pub fn forget_anchor(&self, did: &str) -> Result<bool, RpError> {
        let txn = self.db.begin_write().map_err(store_err)?;
        let removed = {
            let mut table = txn.open_table(ANCHORS).map_err(store_err)?;
            // Bound, so the guard `remove` returns is dropped before `table`.
            let removed = table.remove(did).map_err(store_err)?.is_some();
            removed
        };
        txn.commit().map_err(store_err)?;
        Ok(removed)
    }
}

impl AnchorStore for RedbStore {
    fn check_and_update(&self, did: &str, presented: &PresentedRoster) -> Result<(), RpError> {
        let txn = self.db.begin_write().map_err(store_err)?;
        {
            let mut table = txn.open_table(ANCHORS).map_err(store_err)?;
            let existing = table
                .get(did)
                .map_err(store_err)?
                .map(|guard| decode_anchor(guard.value()))
                .transpose()?;
            let mut pq = PqAnchor::default();
            if let Some((anchored_hash, last_seen_version, last_seen_head, anchored_pq)) = existing {
                check_against_anchor(did, &anchored_hash, last_seen_version, last_seen_head, presented)?;
                check_pq_against_anchor(did, anchored_pq, presented)?;
                pq = anchored_pq;
            }
            let encoded = encode_anchor(
                &presented.genesis_roster_hash,
                presented.current_version,
                &presented.head_hash(),
                next_pq_anchor(pq, presented),
            );
            table
                .insert(did, encoded.as_slice())
                .map_err(store_err)?;
        }
        txn.commit().map_err(store_err)?;
        Ok(())
    }

    fn pq_anchor(&self, did: &str) -> Result<PqAnchor, RpError> {
        let txn = self.db.begin_read().map_err(store_err)?;
        let table = txn.open_table(ANCHORS).map_err(store_err)?;
        let record = table.get(did).map_err(store_err)?;
        match record {
            Some(guard) => decode_anchor(guard.value()).map(|(_, _, _, pq)| pq),
            None => Ok(PqAnchor::default()),
        }
    }
}

/// genesis hash (32) ‖ version (8, big-endian) ‖ head roster hash (32), and
/// once a post-quantum binding is recorded (ADR 0017) ‖ binding version (8) ‖
/// verified-through (8). Roster versions start at 1, so 0 encodes "none".
///
/// An unbound record stays the 72-byte form every earlier release reads, so a
/// service rolled back to a release from before ADR 0017 still reads every
/// anchor of an unbound DID. Only a bound DID's record grows to 88 bytes.
fn encode_anchor(genesis_roster_hash: &[u8; 32], version: u64, head: &[u8; 32], pq: PqAnchor) -> Vec<u8> {
    let mut out = Vec::with_capacity(88);
    out.extend_from_slice(genesis_roster_hash);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(head);
    if pq != PqAnchor::default() {
        out.extend_from_slice(&pq.bound_at.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&pq.verified_through.unwrap_or(0).to_be_bytes());
    }
    out
}

/// genesis hash, version, head (if recorded), post-quantum binding.
type AnchorRecord = ([u8; 32], u64, Option<[u8; 32]>, PqAnchor);

/// Reads the 88-byte record; the 72-byte one written before ADR 0017 (never
/// bound); and the 40-byte one written before heads were kept (its head is
/// `None` until the next sign-in rewrites it).
fn decode_anchor(bytes: &[u8]) -> Result<AnchorRecord, RpError> {
    if bytes.len() != 40 && bytes.len() != 72 && bytes.len() != 88 {
        return Err(RpError::Store(format!(
            "corrupt anchor record: {} bytes, expected 88 (or 72 or 40 from older versions)",
            bytes.len()
        )));
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[..32]);
    let mut version_bytes = [0u8; 8];
    version_bytes.copy_from_slice(&bytes[32..40]);
    let head = (bytes.len() >= 72).then(|| {
        let mut head = [0u8; 32];
        head.copy_from_slice(&bytes[40..72]);
        head
    });
    let read = |at: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[at..at + 8]);
        Some(u64::from_be_bytes(b)).filter(|&v| v != 0)
    };
    let pq = if bytes.len() == 88 {
        PqAnchor { bound_at: read(72), verified_through: read(80) }
    } else {
        PqAnchor::default()
    };
    Ok((hash, u64::from_be_bytes(version_bytes), head, pq))
}

fn store_err(e: impl std::fmt::Display) -> RpError {
    RpError::Store(e.to_string())
}

#[cfg(test)]
mod anchor_record_tests {
    use super::*;

    #[test]
    fn a_record_from_before_heads_still_reads() {
        let mut old = [0u8; 40];
        old[..32].copy_from_slice(&[3u8; 32]);
        old[32..].copy_from_slice(&9u64.to_be_bytes());
        assert_eq!(decode_anchor(&old).unwrap(), ([3u8; 32], 9, None, PqAnchor::default()));
        assert!(decode_anchor(&[0u8; 41]).is_err());
    }

    /// Every anchor in the field is a 72-byte record written before ADR 0017:
    /// it must read as never bound, and a bound record must round-trip.
    #[test]
    fn a_record_from_before_pq_reads_as_unbound_and_bound_records_round_trip() {
        let mut pre_pq = [0u8; 72];
        pre_pq[..32].copy_from_slice(&[3u8; 32]);
        pre_pq[32..40].copy_from_slice(&9u64.to_be_bytes());
        pre_pq[40..].copy_from_slice(&[4u8; 32]);
        assert_eq!(decode_anchor(&pre_pq).unwrap(), ([3u8; 32], 9, Some([4u8; 32]), PqAnchor::default()));
        let unbound = encode_anchor(&[3u8; 32], 9, &[4u8; 32], PqAnchor::default());
        assert_eq!(unbound.as_slice(), &pre_pq[..], "an unbound record is the 72-byte form earlier releases read");
        assert_eq!(decode_anchor(&unbound).unwrap(), ([3u8; 32], 9, Some([4u8; 32]), PqAnchor::default()));
        let bound = PqAnchor { bound_at: Some(5), verified_through: Some(9) };
        let record = encode_anchor(&[3u8; 32], 9, &[4u8; 32], bound);
        assert_eq!(decode_anchor(&record).unwrap(), ([3u8; 32], 9, Some([4u8; 32]), bound));
        assert!(decode_anchor(&[0u8; 87]).is_err());
    }
}

#[cfg(test)]
mod nonce_index_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A store file holding `n` nonces issued at `issued_at`, written
    /// straight through redb in one transaction: what an earlier release,
    /// which kept no time index, leaves behind.
    fn file_with_nonces(path: &Path, n: usize, issued_at: u64) {
        let db = Database::create(path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(NONCES).unwrap();
            for i in 0..n {
                table.insert(format!("{i:064x}").as_str(), issued_at).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    fn time_refusals(store: &RedbStore, now: u64, calls: u32) -> Duration {
        let start = Instant::now();
        for _ in 0..calls {
            assert!(matches!(store.issue(now), Err(RpError::NonceCapacity { .. })));
        }
        start.elapsed()
    }

    /// A nonce flood that fills the store must not make every later refusal
    /// read every live nonce inside the write transaction `consume` waits
    /// for. Before the fix each refused `issue` walked the whole nonce table
    /// and gathered the expired ones, so on the 20,000-nonce file a refusal
    /// cost hundreds of times what it costs on the 16-nonce one and this
    /// failed. Best of several rounds, so a busy moment does not decide it.
    #[test]
    fn a_flooded_store_refuses_without_reading_every_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let small_path = dir.path().join("small.redb");
        let big_path = dir.path().join("big.redb");
        file_with_nonces(&small_path, 16, 1_000);
        file_with_nonces(&big_path, 20_000, 1_000);
        let small = RedbStore::open_with_limits(&small_path, 600, 16).unwrap();
        let big = RedbStore::open_with_limits(&big_path, 600, 20_000).unwrap();
        let small_best = (0..5).map(|_| time_refusals(&small, 1_010, 100)).min().unwrap();
        assert!(
            (0..3).any(|_| time_refusals(&big, 1_010, 100) < small_best * 10),
            "a refused issue on a full store costs time in proportion to its live nonces"
        );
        // The nonces in the flooded file are still single-use and live.
        let seventh = format!("{:064x}", 7);
        assert!(big.consume(&seventh, 1_010).unwrap());
        assert!(!big.consume(&seventh, 1_010).unwrap());
        big.issue(1_010).expect("a consumed nonce frees its place");
    }

    /// Every live nonce, from the nonce table and from the time index, both
    /// as `(issued_at, nonce)` in the index's order.
    fn rows(store: &RedbStore) -> (Vec<(u64, String)>, Vec<(u64, String)>) {
        let txn = store.db.begin_read().unwrap();
        let nonces = txn.open_table(NONCES).unwrap();
        let by_time = txn.open_table(NONCES_BY_TIME).unwrap();
        let mut table: Vec<(u64, String)> = nonces
            .iter()
            .unwrap()
            .map(|entry| {
                let (nonce, issued_at) = entry.unwrap();
                (issued_at.value(), nonce.value().to_owned())
            })
            .collect();
        table.sort();
        let index: Vec<(u64, String)> = by_time
            .iter()
            .unwrap()
            .map(|entry| {
                let (key, _) = entry.unwrap();
                let (issued_at, nonce) = key.value();
                (issued_at, nonce.to_owned())
            })
            .collect();
        (table, index)
    }

    /// The time index holds exactly the live nonces: built on open from a
    /// file an earlier release wrote, kept through issue, consume and the
    /// sweep, and rebuilt after an earlier release changed the nonces
    /// without it. TTL and capacity behave as before.
    #[test]
    fn the_time_index_holds_exactly_the_live_nonces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.redb");
        file_with_nonces(&path, 16, 1_000);
        let store = RedbStore::open_with_limits(&path, 60, 16).unwrap();
        let (table, index) = rows(&store);
        assert_eq!(table.len(), 16);
        assert_eq!(table, index, "built on open");

        assert!(matches!(store.issue(1_010), Err(RpError::NonceCapacity { max_live: 16 })));
        assert!(store.consume(&format!("{:064x}", 3), 1_010).unwrap());
        let a = store.issue(1_010).expect("a consumed nonce frees its place");
        let (table, index) = rows(&store);
        assert_eq!(table.len(), 16);
        assert_eq!(table, index, "after consume and issue");

        // 1_000 + 60 is still live at 1_059; at 1_060 the fifteen from the
        // file expire and are swept, and `a` (1_010) stays.
        assert!(matches!(store.issue(1_059), Err(RpError::NonceCapacity { .. })));
        let b = store.issue(1_060).expect("the sweep frees capacity");
        let (table, index) = rows(&store);
        assert_eq!(table, vec![(1_010u64, a.clone()), (1_060u64, b.clone())]);
        assert_eq!(table, index, "after the sweep");
        drop(store);

        // An earlier release opens the file, consumes `a` and issues one,
        // touching only the nonce table.
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut nonces = txn.open_table(NONCES).unwrap();
                nonces.remove(a.as_str()).unwrap();
                nonces.insert("c".repeat(64).as_str(), 1_070u64).unwrap();
            }
            txn.commit().unwrap();
        }
        let store = RedbStore::open_with_limits(&path, 60, 16).unwrap();
        let (table, index) = rows(&store);
        assert_eq!(table, vec![(1_060u64, b.clone()), (1_070u64, "c".repeat(64))]);
        assert_eq!(table, index, "rebuilt on open");
        assert!(store.consume(&b, 1_100).unwrap());
        assert!(!store.consume(&"c".repeat(64), 1_130).unwrap(), "expired at 1_070 + 60");
        let (table, index) = rows(&store);
        assert!(table.is_empty() && index.is_empty());
    }
}
