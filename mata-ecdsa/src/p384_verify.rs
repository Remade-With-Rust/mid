//! **ECDSA P-384 verification, variable time, with a fixed table for the
//! generator.** Behind the `p384` feature.
//!
//! `ecdsa` 0.17 verifies a P-384 signature (`hazmat::verify_prehashed`) by
//! forming `u1·G + u2·Q` with `primeorder`'s default
//! `mul_by_generator_and_mul_add_vartime`: a width-5 wNAF over both points
//! with shared doublings (Straus), which rebuilds the odd multiples of `G` and
//! of `Q` on every call. That is about 384 doublings, 128 additions and 16
//! table steps, every one of them `primeorder`'s complete formula over
//! `crypto-bigint` Montgomery arithmetic.
//!
//! Here the generator's term reads a table built once per process: the odd
//! multiples `G, 3G, .., 127G` of each of `G`, `2^96·G`, `2^192·G` and
//! `2^288·G`, in affine form. `u1` is cut into four 96-bit chunks, each
//! written in signed width-8 digits (wNAF-8), so its term costs about 43
//! mixed additions and no table steps. In [`verify_p384_prehash`] the key's
//! term stays a width-5 wNAF over the whole of `u2` (about 384 doublings, 64
//! additions, 8 table steps).
//!
//! A verifier that sees the same key again and again can keep a
//! [`PreparedKey384`]: the same cut for `Q` (odd multiples of `Q`, `2^96·Q`,
//! `2^192·Q`, `2^288·Q`, made affine once). Then every term is a 96-bit chunk
//! and the shared doubling chain is 96 long: about 96 doublings and 107 mixed
//! additions in place of about 528 point operations.
//!
//! [`verify_p384_prehash`] is `ecdsa` 0.17's `VerifyingKey::verify_prehash`
//! for a 48-byte (SHA-384) prehash, step for step: `split_scalars`, no low-s
//! rule (`NistP384::NORMALIZE_S` is false, so high-s is accepted there and
//! here), `bits2scalar` (for 48 bytes: the big-endian integer, reduced mod n),
//! `s⁻¹` in variable time, `u1 = z·s⁻¹`, `u2 = r·s⁻¹`, then `r == x(R) mod n`.
//! Only how `R` is formed differs, and `R` is the same group element, whose
//! affine form is unique, so every verdict is the same. Every point and field
//! operation is `p384`'s own (complete formulas, correct for every pair of
//! points, the identity included).
//!
//! **Variable time. Verification only**: every input is public (key,
//! message hash, signature). Nothing here may ever be used with a secret
//! scalar; there is no signing entry point.

use std::sync::OnceLock;

use ::p384::ecdsa::{Error, Signature, VerifyingKey};
use ::p384::elliptic_curve::ops::{Invert, Reduce};
use ::p384::elliptic_curve::point::AffineCoordinates;
use ::p384::elliptic_curve::{CurveGroup, Group, PrimeField};
use ::p384::{AffinePoint, ProjectivePoint, Scalar, U384};

/// Bits per chunk: a 384-bit scalar is four of them.
const CHUNK: usize = 96;
/// Chunks per scalar.
const CHUNKS: usize = 4;
/// Window of the generator's digits: odd, in `-127..=127`.
const G_W: u32 = 8;
/// Odd multiples kept per generator chunk: `1, 3, .., 127`.
const G_ODD: usize = 1 << (G_W - 2);
/// Window of the key's digits: odd, in `-15..=15`.
const Q_W: u32 = 5;
/// Odd multiples kept per key chunk: `1, 3, .., 15`.
const Q_ODD: usize = 1 << (Q_W - 2);
/// Digit positions of one chunk. A width-w NAF of an n-bit integer has at
/// most n + 1 digits; one more is margin.
const CHUNK_NAF: usize = CHUNK + 2;
/// Digit positions of a whole scalar, likewise.
const FULL_NAF: usize = 384 + 2;

/// `table[j * G_ODD + i] = (2i + 1) · 2^(96j) · G` for chunk `j` in `0..4`
/// and `i` in `0..64`: 256 affine points (about 26 KB), built once per
/// process with about 290 doublings, 256 additions and one batch inversion.
fn g_table() -> &'static [AffinePoint] {
    static TABLE: OnceLock<Vec<AffinePoint>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut points = Vec::with_capacity(CHUNKS * G_ODD);
        let mut base = ProjectivePoint::GENERATOR;
        for j in 0..CHUNKS {
            push_odd_multiples(&mut points, &base, G_ODD);
            if j + 1 < CHUNKS {
                for _ in 0..CHUNK {
                    base = base.double();
                }
            }
        }
        let mut affine = vec![AffinePoint::IDENTITY; points.len()];
        <ProjectivePoint as CurveGroup>::batch_normalize(&points, &mut affine);
        affine
    })
}

/// Pushes `base, 3·base, .., (2·count - 1)·base`.
fn push_odd_multiples(out: &mut Vec<ProjectivePoint>, base: &ProjectivePoint, count: usize) {
    let two = base.double();
    let mut acc = *base;
    out.push(acc);
    for _ in 1..count {
        acc += &two;
        out.push(acc);
    }
}

/// `P, 3P, .., 15P`, projective.
fn odd_multiples(p: &ProjectivePoint) -> [ProjectivePoint; Q_ODD] {
    let two = p.double();
    let mut odd = [*p; Q_ODD];
    for i in 1..Q_ODD {
        odd[i] = odd[i - 1] + two;
    }
    odd
}

/// `limbs >>= n` for `n` in `1..=63` (little-endian 64-bit limbs).
#[inline(always)]
fn shr<const L: usize>(limbs: &mut [u64; L], n: u32) {
    for j in 0..L - 1 {
        limbs[j] = (limbs[j] >> n) | (limbs[j + 1] << (64 - n));
    }
    limbs[L - 1] >>= n;
}

/// The width-`w` NAF of the little-endian integer `limbs` into `naf`:
/// `value = Σ naf[i]·2^i`, every nonzero digit odd with magnitude below
/// `2^(w-1)`, any two nonzero digits at least `w` positions apart. Returns
/// one past the highest nonzero digit (0 for zero). `w` is in `2..=8`, the top
/// limb must leave room for one carry, and `naf` must hold `bits + 1`
/// positions for a `bits`-bit value (it is not cleared: pass zeros).
fn wnaf<const L: usize>(mut limbs: [u64; L], w: u32, naf: &mut [i8]) -> usize {
    let full = 1u64 << w;
    let mask = full - 1;
    let half = full >> 1;
    let mut len = 0;
    // `limbs` holds what is left to recode, shifted down by `bit`.
    let mut bit = 0usize;
    loop {
        if limbs[0] == 0 {
            if limbs.iter().all(|&l| l == 0) {
                break;
            }
            limbs.copy_within(1.., 0);
            limbs[L - 1] = 0;
            bit += 64;
            continue;
        }
        let tz = limbs[0].trailing_zeros();
        if tz > 0 {
            shr(&mut limbs, tz);
            bit += tz as usize;
        }
        // Odd now. Take the low `w` bits as a signed digit and remove it;
        // what is left is a multiple of 2^w.
        let low = limbs[0] & mask;
        limbs[0] &= !mask;
        let d = if low >= half {
            // Removing the negative digit low - 2^w adds 2^w - low: with the
            // low bits already cleared, that is adding 2^w.
            let (v, mut carry) = limbs[0].overflowing_add(full);
            limbs[0] = v;
            for limb in limbs[1..].iter_mut() {
                if !carry {
                    break;
                }
                let (v, c) = limb.overflowing_add(1);
                *limb = v;
                carry = c;
            }
            low as i16 - full as i16
        } else {
            low as i16
        };
        naf[bit] = d as i8;
        len = bit + 1;
        shr(&mut limbs, w);
        bit += w as usize;
    }
    len
}

/// The big-endian bytes of `k`.
fn be_bytes(k: &Scalar) -> [u8; 48] {
    let repr = k.to_repr();
    let mut b = [0u8; 48];
    b.copy_from_slice(&repr);
    b
}

/// The width-`w` NAFs of the four 96-bit chunks of `k` (chunk 0 lowest),
/// and one past the highest nonzero digit of any of them.
fn chunk_nafs(k: &Scalar, w: u32) -> ([[i8; CHUNK_NAF]; CHUNKS], usize) {
    let b = be_bytes(k);
    let mut nafs = [[0i8; CHUNK_NAF]; CHUNKS];
    let mut len = 0;
    for (j, naf) in nafs.iter_mut().enumerate() {
        let at = 48 - 12 * (j + 1);
        let mut v = 0u128;
        for &byte in &b[at..at + 12] {
            v = (v << 8) | byte as u128;
        }
        len = len.max(wnaf([v as u64, (v >> 64) as u64], w, naf));
    }
    (nafs, len)
}

/// The width-`w` NAF of all of `k`, and one past its highest nonzero digit.
fn full_naf(k: &Scalar, w: u32) -> ([i8; FULL_NAF], usize) {
    let b = be_bytes(k);
    // A seventh limb takes the carry a negative digit can push past bit 383.
    let mut limbs = [0u64; 7];
    for (i, limb) in limbs.iter_mut().take(6).enumerate() {
        let at = 48 - 8 * (i + 1);
        let mut word = [0u8; 8];
        word.copy_from_slice(&b[at..at + 8]);
        *limb = u64::from_be_bytes(word);
    }
    let mut naf = [0i8; FULL_NAF];
    let len = wnaf(limbs, w, &mut naf);
    (naf, len)
}

/// `acc ± table[|d| / 2]` for a nonzero odd digit `d`; nothing for zero.
#[inline(always)]
fn add_affine(acc: &mut ProjectivePoint, table: &[AffinePoint], d: i8) {
    if d > 0 {
        *acc += &table[(d as usize) >> 1];
    } else if d < 0 {
        *acc -= &table[(d.unsigned_abs() >> 1) as usize];
    }
}

/// [`add_affine`] for a projective table.
#[inline(always)]
fn add_projective(acc: &mut ProjectivePoint, table: &[ProjectivePoint], d: i8) {
    if d > 0 {
        *acc += &table[(d as usize) >> 1];
    } else if d < 0 {
        *acc -= &table[(d.unsigned_abs() >> 1) as usize];
    }
}

/// `u1·G + u2·Q`: the generator from its chunked table, `Q` by a width-5
/// NAF over all 384 bits, one shared doubling chain.
fn lincomb(u1: &Scalar, u2: &Scalar, q: &ProjectivePoint) -> ProjectivePoint {
    let g = g_table();
    let (gn, glen) = chunk_nafs(u1, G_W);
    let (qn, qlen) = full_naf(u2, Q_W);
    let odd = odd_multiples(q);
    let len = glen.max(qlen);
    let mut acc = ProjectivePoint::IDENTITY;
    for i in (0..len).rev() {
        // The first step would double the identity: skip it.
        if i + 1 < len {
            acc = acc.double();
        }
        if i < CHUNK_NAF {
            for (j, naf) in gn.iter().enumerate() {
                add_affine(&mut acc, &g[j * G_ODD..(j + 1) * G_ODD], naf[i]);
            }
        }
        add_projective(&mut acc, &odd, qn[i]);
    }
    acc
}

/// `u1·G + u2·Q` with `Q`'s chunked table (`q[j * Q_ODD + i] =
/// (2i + 1)·2^(96j)·Q`): every term a 96-bit chunk, one doubling chain of
/// at most 97 steps.
fn lincomb_prepared(u1: &Scalar, u2: &Scalar, q: &[AffinePoint; CHUNKS * Q_ODD]) -> ProjectivePoint {
    let g = g_table();
    let (gn, glen) = chunk_nafs(u1, G_W);
    let (qn, qlen) = chunk_nafs(u2, Q_W);
    let len = glen.max(qlen);
    let mut acc = ProjectivePoint::IDENTITY;
    for i in (0..len).rev() {
        if i + 1 < len {
            acc = acc.double();
        }
        for j in 0..CHUNKS {
            add_affine(&mut acc, &g[j * G_ODD..(j + 1) * G_ODD], gn[j][i]);
            add_affine(&mut acc, &q[j * Q_ODD..(j + 1) * Q_ODD], qn[j][i]);
        }
    }
    acc
}

/// `hazmat::verify_prehashed` for P-384 and a 48-byte prehash, with `R`
/// formed by `mul`.
fn verify_with(
    prehash: &[u8; 48],
    sig: &Signature,
    mul: impl FnOnce(&Scalar, &Scalar) -> ProjectivePoint,
) -> Result<(), Error> {
    let (r, s) = sig.split_scalars();
    // `NistP384::NORMALIZE_S` is false: no low-s rule, as in `ecdsa` 0.17.
    // `bits2scalar` of 48 bytes for a 384-bit order: the whole big-endian
    // integer (no excess bits to drop), reduced mod n.
    let z = <Scalar as Reduce<U384>>::reduce(&U384::from_be_slice(prehash));
    let s_inv = *s.invert_vartime();
    let u1 = z * s_inv;
    let u2 = *r * s_inv;
    let x = mul(&u1, &u2).to_affine().x();
    // `bytes2scalar` of the 48-byte x-coordinate: the same reduction.
    if *r == <Scalar as Reduce<U384>>::reduce(&U384::from_be_slice(&x)) {
        Ok(())
    } else {
        Err(Error::new())
    }
}

/// Verify an ECDSA P-384 signature over a 48-byte prehash (a SHA-384
/// digest).
///
/// Accepts and rejects exactly what `p384::ecdsa::VerifyingKey::verify_prehash`
/// (`ecdsa` 0.17) does for a 48-byte prehash, with the same error value.
/// Like it, does not enforce low-s; callers that require it check it
/// themselves.
pub fn verify_p384_prehash(key: &VerifyingKey, prehash: &[u8; 48], sig: &Signature) -> Result<(), Error> {
    let q = ProjectivePoint::from(*key.as_affine());
    verify_with(prehash, sig, |u1, u2| lincomb(u1, u2, &q))
}

/// A P-384 verifying key with its per-key work done once: the odd multiples
/// `1, 3, .., 15` of `Q`, `2^96·Q`, `2^192·Q` and `2^288·Q`, affine.
///
/// For callers that verify many signatures under the same key and already
/// keep the decoded key, for example in a cache keyed by the key's exact
/// encoded bytes: keep a `PreparedKey384` there and call
/// [`verify_p384_prehash_prepared`]. Building one costs about one
/// verification (288 doublings, 32 table steps, one batch inversion); each
/// verification under it then takes well under half the point operations.
/// It holds only public values: 32 affine points and the key, about 3.4 KB,
/// owned, `Send + Sync`.
#[derive(Clone)]
pub struct PreparedKey384 {
    key: VerifyingKey,
    q: [AffinePoint; CHUNKS * Q_ODD],
}

impl PreparedKey384 {
    /// Prepare `key` for [`verify_p384_prehash_prepared`].
    pub fn new(key: &VerifyingKey) -> Self {
        let mut base = ProjectivePoint::from(*key.as_affine());
        let mut points = Vec::with_capacity(CHUNKS * Q_ODD);
        for j in 0..CHUNKS {
            push_odd_multiples(&mut points, &base, Q_ODD);
            if j + 1 < CHUNKS {
                for _ in 0..CHUNK {
                    base = base.double();
                }
            }
        }
        let mut q = [AffinePoint::IDENTITY; CHUNKS * Q_ODD];
        <ProjectivePoint as CurveGroup>::batch_normalize(&points, &mut q);
        Self { key: *key, q }
    }

    /// Decode a SEC1-encoded key (`VerifyingKey::from_sec1_bytes`, same
    /// accepts and the same error) and prepare it.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        VerifyingKey::from_sec1_bytes(bytes).map(|k| Self::new(&k))
    }

    /// The key this was prepared from.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }
}

impl From<&VerifyingKey> for PreparedKey384 {
    fn from(key: &VerifyingKey) -> Self {
        Self::new(key)
    }
}

/// [`verify_p384_prehash`] under a [`PreparedKey384`]: the same verdict and
/// the same error for every input.
pub fn verify_p384_prehash_prepared(key: &PreparedKey384, prehash: &[u8; 48], sig: &Signature) -> Result<(), Error> {
    verify_with(prehash, sig, |u1, u2| lincomb_prepared(u1, u2, &key.q))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
    use ::p384::ecdsa::SigningKey;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes48(&mut self) -> [u8; 48] {
            let mut b = [0u8; 48];
            for chunk in b.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_le_bytes());
            }
            b
        }
        fn scalar(&mut self) -> Scalar {
            reduce48(&self.bytes48())
        }
        fn signing_key(&mut self) -> SigningKey {
            loop {
                if let Ok(k) = SigningKey::from_slice(&self.bytes48()) {
                    return k;
                }
            }
        }
    }

    fn reduce48(b: &[u8; 48]) -> Scalar {
        <Scalar as Reduce<U384>>::reduce(&U384::from_be_slice(b))
    }

    fn same(a: ProjectivePoint, b: ProjectivePoint) -> bool {
        a.to_affine() == b.to_affine()
    }

    /// 2^e as a scalar.
    fn pow2(e: usize) -> Scalar {
        let mut p = Scalar::ONE;
        for _ in 0..e {
            p = p + p;
        }
        p
    }

    /// Scalars whose digits hit the edges: small values and their negatives
    /// (n - 1, n - 2, ..), powers of two with their neighbours (long
    /// carries), chunk boundaries, and repeating bytes.
    fn edge_scalars() -> Vec<Scalar> {
        let mut out = Vec::new();
        for v in 0..=140u64 {
            out.push(Scalar::from(v));
            out.push(-Scalar::from(v));
        }
        let mut pow = Scalar::ONE;
        for _ in 0..384 {
            out.push(pow);
            out.push(pow - Scalar::ONE);
            out.push(pow + Scalar::ONE);
            out.push(-pow);
            pow = pow + pow;
        }
        for byte in [0x55u8, 0xAA, 0xFF, 0x11, 0x0F, 0xF0, 0x1F, 0x10, 0x8F, 0x7F, 0x80, 0x01, 0xFE] {
            out.push(reduce48(&[byte; 48]));
        }
        // One chunk all ones, the others zero; and every chunk all ones.
        for j in 0..CHUNKS {
            let mut b = [0u8; 48];
            b[48 - 12 * (j + 1)..48 - 12 * j].fill(0xFF);
            out.push(reduce48(&b));
        }
        out
    }

    /// Rebuild a chunk value from its digits and check the digit rules.
    fn check_chunk_naf(v: u128, w: u32) {
        let mut naf = [0i8; CHUNK_NAF];
        let len = wnaf([v as u64, (v >> 64) as u64], w, &mut naf);
        assert!(len <= CHUNK + 1, "{v:#x} w{w}: {len} digits");
        assert!(len == 0 || naf[len - 1] != 0);
        assert!(naf[len..].iter().all(|&d| d == 0));
        let mut back: i128 = 0;
        let mut last: Option<usize> = None;
        for i in (0..len).rev() {
            back *= 2;
            let d = naf[i];
            if d != 0 {
                assert!(d % 2 != 0 && (d.unsigned_abs() as u32) < (1 << (w - 1)), "digit {d} at {i}");
                if let Some(above) = last {
                    assert!(above - i >= w as usize, "digits at {above} and {i} too close");
                }
                last = Some(i);
                back += d as i128;
            }
        }
        assert_eq!(back, v as i128, "w{w}");
    }

    #[test]
    fn chunk_digits_rebuild_the_chunk() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let top = (1u128 << 96) - 1;
        let mut values = vec![0u128, 1, 2, 3, top, top - 1, 1 << 95, (1 << 95) - 1, 0x5555_5555_5555_5555_5555_5555];
        for e in 0..96 {
            values.push(1 << e);
            values.push((1u128 << e).wrapping_sub(1) & top);
        }
        for _ in 0..5_000 {
            values.push(((rng.next() as u128) << 64 | rng.next() as u128) & top);
        }
        for v in values {
            check_chunk_naf(v, Q_W);
            check_chunk_naf(v, G_W);
        }
    }

    #[test]
    fn full_digits_rebuild_the_scalar() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut ks = edge_scalars();
        for _ in 0..1_000 {
            ks.push(rng.scalar());
        }
        let shifts: Vec<Scalar> = (0..CHUNKS).map(|j| pow2(CHUNK * j)).collect();
        for k in ks {
            for w in [Q_W, G_W] {
                let (naf, len) = full_naf(&k, w);
                assert!(len <= 385);
                assert!(len == 0 || naf[len - 1] != 0);
                let mut back = Scalar::ZERO;
                for i in (0..len).rev() {
                    back = back + back;
                    let d = naf[i];
                    let m = Scalar::from(d.unsigned_abs() as u64);
                    back += if d >= 0 { m } else { -m };
                }
                assert_eq!(back, k);
            }
            // The chunks together are the scalar too.
            let (nafs, _) = chunk_nafs(&k, G_W);
            let mut back = Scalar::ZERO;
            for (j, naf) in nafs.iter().enumerate() {
                let mut c = Scalar::ZERO;
                for i in (0..CHUNK_NAF).rev() {
                    c = c + c;
                    let m = Scalar::from(naf[i].unsigned_abs() as u64);
                    c += if naf[i] >= 0 { m } else { -m };
                }
                back += c * shifts[j];
            }
            assert_eq!(back, k);
        }
    }

    #[test]
    fn every_table_entry_is_its_multiple_of_g() {
        let g = ProjectivePoint::GENERATOR;
        let table = g_table();
        assert_eq!(table.len(), CHUNKS * G_ODD);
        for j in 0..CHUNKS {
            for i in 0..G_ODD {
                let k = pow2(CHUNK * j) * Scalar::from(2 * i as u64 + 1);
                assert_eq!(table[j * G_ODD + i], (g * k).to_affine(), "chunk {j} multiple {}", 2 * i + 1);
            }
        }
    }

    #[test]
    fn a_prepared_table_is_its_multiples_of_q() {
        let mut rng = Rng(0x8EBC_6AF0_9C88_C6E3);
        for _ in 0..4 {
            let vk = *rng.signing_key().verifying_key();
            let q = ProjectivePoint::from(*vk.as_affine());
            let prepared = PreparedKey384::new(&vk);
            for j in 0..CHUNKS {
                for i in 0..Q_ODD {
                    let k = pow2(CHUNK * j) * Scalar::from(2 * i as u64 + 1);
                    assert_eq!(prepared.q[j * Q_ODD + i], (q * k).to_affine());
                }
            }
        }
    }

    /// `u1·G + u2·Q` by both multiplications here and by `p384`'s
    /// constant-time ones.
    fn check_lincomb(q: &ProjectivePoint, pk: &PreparedKey384, u1: &Scalar, u2: &Scalar) {
        let want = ProjectivePoint::GENERATOR * u1 + *q * u2;
        assert!(same(lincomb(u1, u2, q), want), "u1 {u1:?} u2 {u2:?}");
        assert!(same(lincomb_prepared(u1, u2, &pk.q), want), "prepared u1 {u1:?} u2 {u2:?}");
    }

    /// Both multiplications are `u1·G + u2·Q` for edge and random scalars:
    /// with the generator itself as `Q` (so the terms can cancel to the
    /// identity, or double each other) and with another point.
    #[test]
    fn both_lincombs_are_the_linear_combination() {
        let g = ProjectivePoint::GENERATOR;
        let mut rng = Rng(0xA076_1D64_78BD_642F);
        let edges = edge_scalars();
        // The generator as a "key", for the prepared path.
        let g_key = VerifyingKey::from_affine(g.to_affine()).unwrap();
        let g_prepared = PreparedKey384::new(&g_key);
        let vk = *rng.signing_key().verifying_key();
        let q = ProjectivePoint::from(*vk.as_affine());
        let q_prepared = PreparedKey384::new(&vk);
        for (i, k) in edges.iter().enumerate() {
            let other = &edges[(i * 7 + 3) % edges.len()];
            check_lincomb(&g, &g_prepared, k, &Scalar::ZERO);
            check_lincomb(&g, &g_prepared, k, &-*k); // the identity
            check_lincomb(&g, &g_prepared, k, k); // a doubling inside the sum
            check_lincomb(&q, &q_prepared, &Scalar::ZERO, k);
            check_lincomb(&q, &q_prepared, k, other);
        }
        for _ in 0..300 {
            let (a, b) = (rng.scalar(), rng.scalar());
            check_lincomb(&g, &g_prepared, &a, &b);
            check_lincomb(&q, &q_prepared, &a, &b);
        }
    }

    #[test]
    fn prepared_keys_are_send_sync_and_decode_like_verifying_keys() {
        fn send_sync<T: Send + Sync + Clone + 'static>() {}
        send_sync::<PreparedKey384>();
        let mut rng = Rng(0xE703_7ED1_A0B4_28DB);
        let vk = *rng.signing_key().verifying_key();
        let good = vk.to_sec1_bytes();
        let mut inputs: Vec<Vec<u8>> = vec![good.to_vec(), Vec::new(), vec![0x04], vec![0u8; 97], vec![0x04; 97]];
        let mut off = good.to_vec();
        off[96] ^= 1; // y no longer on the curve
        inputs.push(off);
        inputs.push(good[..49].to_vec());
        for bytes in &inputs {
            let theirs = VerifyingKey::from_sec1_bytes(bytes);
            let ours = PreparedKey384::from_sec1_bytes(bytes);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{bytes:02x?}");
            if let (Ok(p), Ok(k)) = (ours, theirs) {
                assert!(*p.verifying_key() == k);
            }
        }
    }

    /// Differential: both verifiers here and `p384`'s agree on every input:
    /// valid signatures, high-s twins (accepted by all three), wrong keys,
    /// wrong messages, flipped bits, arbitrary (r, s), a zero hash.
    #[test]
    fn verification_agrees_with_p384_everywhere() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let (mut accepted, mut rejected, mut high) = (0u32, 0u32, 0u32);
        let other = *SigningKey::from_slice(&[7u8; 48]).unwrap().verifying_key();
        let other_prepared = PreparedKey384::new(&other);
        let mut check = |key: &VerifyingKey, prepared: &PreparedKey384, h: &[u8; 48], sig: &Signature| {
            let theirs = key.verify_prehash(h, sig).is_ok();
            let ours = verify_p384_prehash(key, h, sig).is_ok();
            assert_eq!(ours, theirs, "disagreement on {h:02x?}");
            assert_eq!(verify_p384_prehash_prepared(prepared, h, sig).is_ok(), theirs, "prepared disagrees on {h:02x?}");
            if theirs {
                accepted += 1;
            } else {
                rejected += 1;
            }
        };
        for i in 0..200usize {
            let sk = rng.signing_key();
            let vk = *sk.verifying_key();
            let prepared = PreparedKey384::from(&vk);
            let mut h = rng.bytes48();
            if i == 0 {
                h = [0u8; 48];
            }
            if i == 1 {
                h = [0xFF; 48]; // above n: reduced
            }
            let sig: Signature = sk.sign_prehash(&h).unwrap();
            check(&vk, &prepared, &h, &sig);
            // The other-s twin of a valid signature: one of the pair is high-s,
            // and `p384` accepts both; so must we.
            let (r, s) = sig.split_scalars();
            if let Ok(twin) = Signature::from_scalars((*r).to_repr(), (-*s).to_repr()) {
                if twin.normalize_s() != twin || sig.normalize_s() != sig {
                    high += 1;
                }
                check(&vk, &prepared, &h, &twin);
            }
            // Wrong message, wrong key.
            let mut h2 = h;
            h2[i % 48] ^= 1 << (i % 8);
            check(&vk, &prepared, &h2, &sig);
            check(&other, &other_prepared, &h, &sig);
            // One flipped bit in the signature, when it still parses.
            let mut b = sig.to_bytes();
            b[i * 7 % 96] ^= 1 << (i % 8);
            if let Ok(bad) = Signature::from_slice(&b) {
                check(&vk, &prepared, &h, &bad);
            }
            // Arbitrary (r, s).
            let mut raw = [0u8; 96];
            raw[..48].copy_from_slice(&rng.bytes48());
            raw[48..].copy_from_slice(&rng.bytes48());
            if let Ok(any) = Signature::from_slice(&raw) {
                check(&vk, &prepared, &h, &any);
            }
        }
        assert!(accepted >= 400, "valid signatures and twins accepted: {accepted}");
        assert!(rejected >= 500, "corruptions rejected: {rejected}");
        assert!(high >= 150, "high-s twins seen: {high}");
    }
}
