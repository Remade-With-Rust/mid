//! **ECDSA P-256 verification with a precomputed generator table**, and, in
//! the separate [`fixed_base`] module, constant-time multiplication of the
//! generator by a SECRET scalar (signing, key derivation, HPKE ephemeral
//! keys). The verify tables below are for public inputs only; never pass a
//! secret to them.
//!
//! Verifying an ECDSA signature computes `u1·G + u2·Q`, where `G` is the
//! curve's fixed generator and `Q` the signer's public key. `p256` 0.13 forms
//! that as two separate constant-time scalar multiplications (its
//! `LinearCombination` is the trait's default, and its `mul_by_generator`
//! carries a "precomputed basepoint tables" TODO). Since `G` never changes,
//! `u1·G` can instead be read out of a table of multiples of `G` built once:
//! at most 43 point additions (one per signed 6-bit digit) in place of a
//! 256-step double-and-add.
//!
//! The key's term `u2·Q` cannot use a fixed table, since `Q` changes from
//! signer to signer, but it need not be constant-time either. `p256` forms it
//! with a constant-time 4-bit window: it adds a table entry for every window,
//! zero windows included, and reads each entry by scanning all fifteen.
//! [`mul_vartime`] instead writes the scalar in signed width-5 digits (wNAF),
//! keeps only `Q, 3Q, .., 15Q`, skips the zero digits and indexes the table
//! directly: about 43 additions in place of 64, and no scans.
//! A caller that verifies under the same key again and again can keep that
//! small table in a [`PreparedKey`] and call [`verify_prehash_prepared`].
//!
//! [`verify_prehash`] is `ecdsa` 0.16's `VerifyingKey::verify_prehash` for a
//! 32-byte prehash, step for step (`hazmat::verify_prehashed`), with only the
//! two multiplications formed as above. Every point and field operation is
//! `p256`'s. Correctness therefore rests on two facts, tested by pattern and by
//! thousands of random scalars and points: [`mul_by_generator`]`(k) == G·k`
//! and [`mul_vartime`]`(P, k) == P·k`.
//!
//! # Why a variable-time table is safe here, and only here
//!
//! Every input to a verification is public: the key, the message hash and the
//! signature. `u1 = z·s⁻¹` and `u2 = r·s⁻¹` are computed from public values,
//! so the table indexes and the zero-digit skips depend on nothing secret, and
//! timing reveals nothing an observer did not already hold. **Signing is
//! different**: there the generator is multiplied by the secret per-signature
//! nonce, and a table read that varies with the scalar would leak the nonce
//! and, from enough signatures, the key. Neither [`mul_by_generator`] nor
//! [`mul_vartime`] may ever be used with a secret scalar.
//!
//! # Secret scalars: [`fixed_base`]
//!
//! Signing, key derivation and ephemeral keys multiply the generator by a
//! **secret** scalar. They use the separate [`fixed_base`] module: a
//! constant-time fixed-window multiplication ([`fixed_base::mul_generator`])
//! whose table is read in full for every window and accumulated with complete
//! formulas, with no branch, index or early exit that depends on the scalar,
//! and RFC 6979 signing on it ([`fixed_base::sign_prehash_rfc6979`]) that
//! returns exactly p256's signatures. It shares nothing with the verify tables
//! above.

#![forbid(unsafe_code)]

/// Constant-time generator multiplication and ECDSA signing for SECRET scalars.
pub mod fixed_base;

/// ECDSA P-384 verification on the same plan (behind the `p384` feature).
#[cfg(feature = "p384")]
pub mod p384_verify;
#[cfg(feature = "p384")]
pub use p384_verify::{verify_p384_prehash, verify_p384_prehash_prepared, PreparedKey384};

use std::sync::OnceLock;

use p256::ecdsa::{Error, Signature, VerifyingKey};
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::{Invert, Reduce};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::PrimeField;
use p256::{FieldBytes, ProjectivePoint, Scalar, U256};

/// Bits per table row (the digit width).
const W: usize = 6;
/// Rows: one per W-bit digit of a 256-bit scalar.
const ROWS: usize = 256_usize.div_ceil(W);
/// Entries per row: the magnitudes 1..=2^(W-1) of a signed digit. The digits
/// run from -31 to 32; a negative one is its magnitude's entry, negated.
const COLS: usize = 1 << (W - 1);

/// Digit `row` of `k` (bits `row*W ..`), from its big-endian bytes.
#[inline(always)]
fn digit(bytes: &[u8; 32], row: usize) -> usize {
    let bit = row * W;
    // Up to 16 bits starting at `bit`, little-endian across the big-endian bytes.
    let lo = 31 - bit / 8;
    let mut v = bytes[lo] as u32;
    if lo > 0 {
        v |= (bytes[lo - 1] as u32) << 8;
    }
    if lo > 1 {
        v |= (bytes[lo - 2] as u32) << 16;
    }
    ((v >> (bit % 8)) & ((1 << W) - 1)) as usize
}

/// `table[i * COLS + (m - 1)] = m · 64^i · G` for every row `i` and digit
/// magnitude `m` in `1..=32`: 43 × 32 = 1,376 points, built once per process
/// with 31 additions and 6 doublings a row (about 1,590 point operations).
/// Kept projective: `p256` 0.13 offers no batch inversion for its field, and
/// converting each entry to affine would cost an inversion apiece.
fn table() -> &'static [ProjectivePoint] {
    static TABLE: OnceLock<Vec<ProjectivePoint>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut points = Vec::with_capacity(ROWS * COLS);
        let mut base = ProjectivePoint::GENERATOR;
        for _ in 0..ROWS {
            let mut acc = base;
            points.push(acc);
            for _ in 1..COLS {
                acc += base;
                points.push(acc);
            }
            for _ in 0..W {
                base = base.double();
            }
        }
        points
    })
}

/// `k · G` from the table: one point addition or subtraction per nonzero
/// signed 6-bit digit of `k`.
///
/// The unsigned digits `0..=63` are rewritten from the bottom with a carry:
/// a digit (plus the carry in) above 32 becomes that value minus 64, and
/// carries one into the next row. The top row holds bits 252..=255 only, so
/// its digit is at most 15, or 16 with the carry, and never carries out.
///
/// **Variable time in `k`. For public scalars only** (see the module docs).
/// Every step is `p256`'s complete addition formula (subtraction is addition
/// of the negated point), which is correct for any pair of points, the
/// identity included.
pub fn mul_by_generator(k: &Scalar) -> ProjectivePoint {
    let table = table();
    let bytes: [u8; 32] = k.to_repr().into(); // big-endian
    let mut acc = ProjectivePoint::IDENTITY;
    let mut carry = 0;
    for row in 0..ROWS {
        let v = digit(&bytes, row) + carry; // 0..=64
        if v > COLS {
            // The signed digit is v - 64, in -31..=0.
            carry = 1;
            let m = (1 << W) - v;
            if m != 0 {
                acc -= table[row * COLS + m - 1];
            }
        } else {
            carry = 0;
            if v != 0 {
                acc += table[row * COLS + v - 1];
            }
        }
    }
    debug_assert_eq!(carry, 0, "the top row never carries out");
    acc
}

/// Signed digits of a 256-bit scalar in width 5: one more position than bits,
/// for the final carry.
const NAF_LEN: usize = 257;

/// `limbs >>= n` for `n` in `1..=63` (little-endian 64-bit limbs).
#[inline(always)]
fn shr(limbs: &mut [u64; 5], n: u32) {
    for j in 0..4 {
        limbs[j] = (limbs[j] >> n) | (limbs[j + 1] << (64 - n));
    }
    limbs[4] >>= n;
}

/// The width-5 non-adjacent form of `k`: `k = Σ naf[i]·2^i`, where every
/// nonzero digit is odd and in `-15..=15` and any two nonzero digits are at
/// least five positions apart. Also returns one past the highest nonzero
/// digit (0 when `k` is zero), so the top digit is always nonzero.
fn wnaf5(k: &Scalar) -> ([i8; NAF_LEN], usize) {
    wnaf5_limbs(scalar_limbs(k))
}

/// `k` as little-endian 64-bit limbs, with a fifth, zero limb to take the
/// carry a negative digit can push past bit 255.
fn scalar_limbs(k: &Scalar) -> [u64; 5] {
    let bytes: [u8; 32] = k.to_repr().into(); // big-endian
    let mut limbs = [0u64; 5];
    for (i, limb) in limbs.iter_mut().take(4).enumerate() {
        let at = 32 - 8 * (i + 1);
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[at..at + 8]);
        *limb = u64::from_be_bytes(word);
    }
    limbs
}

/// [`wnaf5`] of the integer in `limbs` (little-endian, below 2^256 so the
/// fifth limb has room for the final carry).
fn wnaf5_limbs(mut limbs: [u64; 5]) -> ([i8; NAF_LEN], usize) {
    let mut naf = [0i8; NAF_LEN];
    let mut len = 0;
    // `limbs` holds what is left to recode, shifted down by `bit`.
    let mut bit = 0usize;
    loop {
        if limbs[0] == 0 {
            if limbs == [0; 5] {
                break;
            }
            limbs = [limbs[1], limbs[2], limbs[3], limbs[4], 0];
            bit += 64;
            continue;
        }
        let tz = limbs[0].trailing_zeros();
        if tz > 0 {
            shr(&mut limbs, tz);
            bit += tz as usize;
        }
        // Odd now. Take the low five bits as a signed digit, remove it, and
        // the remainder is a multiple of 32.
        let low = (limbs[0] & 0x1f) as i8;
        limbs[0] &= !0x1f;
        let d = if low >= 16 {
            // Subtracting a negative digit adds 32 - low: with the low bits
            // already cleared, that is adding 32.
            let (v, mut carry) = limbs[0].overflowing_add(32);
            limbs[0] = v;
            for limb in limbs[1..].iter_mut() {
                if !carry {
                    break;
                }
                let (v, c) = limb.overflowing_add(1);
                *limb = v;
                carry = c;
            }
            low - 32
        } else {
            low
        };
        naf[bit] = d;
        len = bit + 1;
        shr(&mut limbs, 5);
        bit += 5;
    }
    (naf, len)
}

/// `P, 3P, 5P, .., 15P`: the table [`mul_vartime`] reads (one doubling and
/// seven additions).
fn odd_multiples(p: &ProjectivePoint) -> [ProjectivePoint; 8] {
    let two = p.double();
    let mut odd = [*p; 8];
    for i in 1..8 {
        odd[i] = odd[i - 1] + two;
    }
    odd
}

/// `k · P` from the odd multiples of `P`, walking the width-5 digits of `k`
/// from the top: one doubling per position, one addition or subtraction per
/// nonzero digit.
fn mul_odd_vartime(odd: &[ProjectivePoint; 8], k: &Scalar) -> ProjectivePoint {
    let (naf, len) = wnaf5(k);
    if len == 0 {
        return ProjectivePoint::IDENTITY;
    }
    // Start from the top digit rather than doubling the identity up to it.
    let top = naf[len - 1];
    let mut acc = if top > 0 {
        odd[(top >> 1) as usize]
    } else {
        -odd[((-top) >> 1) as usize]
    };
    for i in (0..len - 1).rev() {
        acc = acc.double();
        let d = naf[i];
        if d > 0 {
            acc += odd[(d >> 1) as usize];
        } else if d < 0 {
            acc -= odd[((-d) >> 1) as usize];
        }
    }
    acc
}

/// `k · P` for any point `P`: a signed width-5 window (wNAF) over `p256`'s
/// complete addition, doubling and negation, so it is correct for every point
/// and scalar, the identity and zero included.
///
/// **Variable time in `k`. For public scalars only** (see the module docs).
pub fn mul_vartime(p: &ProjectivePoint, k: &Scalar) -> ProjectivePoint {
    mul_odd_vartime(&odd_multiples(p), k)
}

/// Bits in the low half of a split scalar (see [`mul_split_vartime`]).
const SPLIT: u32 = 128;

/// `2^128 · P`: 128 doublings.
fn shift_split(p: &ProjectivePoint) -> ProjectivePoint {
    let mut q = *p;
    for _ in 0..SPLIT {
        q = q.double();
    }
    q
}

/// `k · P`, given the odd multiples of `P` (`lo`) and of `2^128 · P` (`hi`).
///
/// `k = a + 2^128 · b` with `a, b < 2^128`, so `k · P = a · P + b · (2^128 · P)`.
/// The two halves are written in width-5 digits each (at most 129 positions)
/// and walked from the top together, sharing one doubling per position: about
/// 128 doublings in place of the 256 [`mul_odd_vartime`] makes, and the same
/// number of additions. The sum is the same point, so the verdict built on it
/// is the same.
///
/// **Variable time in `k`. For public scalars only** (see the module docs).
fn mul_split_vartime(lo: &[ProjectivePoint; 8], hi: &[ProjectivePoint; 8], k: &Scalar) -> ProjectivePoint {
    let limbs = scalar_limbs(k);
    let (na, la) = wnaf5_limbs([limbs[0], limbs[1], 0, 0, 0]);
    let (nb, lb) = wnaf5_limbs([limbs[2], limbs[3], 0, 0, 0]);
    let mut acc = ProjectivePoint::IDENTITY;
    // Until the first digit is added `acc` is the identity: skip doubling it.
    let mut started = false;
    for i in (0..la.max(lb)).rev() {
        if started {
            acc = acc.double();
        }
        for (naf, odd) in [(&na, lo), (&nb, hi)] {
            let d = naf[i];
            if d > 0 {
                acc += odd[(d >> 1) as usize];
                started = true;
            } else if d < 0 {
                acc -= odd[((-d) >> 1) as usize];
                started = true;
            }
        }
    }
    acc
}

/// A verifying key with its per-key work done once: the odd multiples
/// `Q, 3Q, .., 15Q` that [`verify_prehash`] would otherwise build on every
/// call (one doubling and seven additions), and, from its first verification
/// on, the odd multiples of `2^128 · Q`, which halve the doublings of every
/// verification after that (see [`verify_prehash_prepared`]).
///
/// For callers that verify many signatures under the same key and already
/// keep the decoded key, for example in a cache keyed by the key's exact
/// encoded bytes: keep a `PreparedKey` there instead (made with [`Self::new`]
/// or, straight from the bytes, [`Self::from_sec1_bytes`]) and call
/// [`verify_prehash_prepared`]. It holds only public values and owns them
/// all: about 850 bytes (the 72-byte key and eight 96-byte projective
/// points), plus 768 bytes on the heap once it has verified a signature;
/// `Send + Sync`, and a clone copies those bytes (put it in an `Arc` to share
/// one without copying).
#[derive(Clone)]
pub struct PreparedKey {
    key: VerifyingKey,
    odd: [ProjectivePoint; 8],
    /// The odd multiples of `2^128 · Q`, made on the first verification.
    /// Boxed so a key that is only decoded, never verified under, stays small.
    odd_hi: OnceLock<Box<[ProjectivePoint; 8]>>,
}

impl PreparedKey {
    /// Prepare `key` for [`verify_prehash_prepared`].
    pub fn new(key: &VerifyingKey) -> Self {
        let q = ProjectivePoint::from(*key.as_affine());
        Self { key: *key, odd: odd_multiples(&q), odd_hi: OnceLock::new() }
    }

    /// The odd multiples of `2^128 · Q`, made once (128 doublings, one more
    /// and seven additions): about what one verification saves, so the first
    /// verification costs what it did and every later one about half less.
    fn odd_hi(&self) -> &[ProjectivePoint; 8] {
        self.odd_hi.get_or_init(|| Box::new(odd_multiples(&shift_split(&self.odd[0]))))
    }

    /// Decode a SEC1-encoded key and prepare it: exactly the keys
    /// `VerifyingKey::from_sec1_bytes` accepts, and its error otherwise.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
        VerifyingKey::from_sec1_bytes(bytes).map(|k| Self::new(&k))
    }

    /// The key this was prepared from.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }
}

impl From<&VerifyingKey> for PreparedKey {
    fn from(key: &VerifyingKey) -> Self {
        Self::new(key)
    }
}

/// The verification itself, given how to form the key's term `u2 · Q`.
#[inline(always)]
fn verify_with(
    key_term: impl FnOnce(&Scalar) -> ProjectivePoint,
    prehash: &[u8; 32],
    sig: &Signature,
) -> Result<(), Error> {
    let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*prehash));
    let (r, s) = sig.split_scalars();
    let s_inv = *s.invert_vartime();
    let u1 = z * s_inv;
    let u2 = *r * s_inv;
    let x = (mul_by_generator(&u1) + key_term(&u2)).to_affine().x();
    if *r == <Scalar as Reduce<U256>>::reduce_bytes(&x) {
        Ok(())
    } else {
        Err(Error::new())
    }
}

/// Verify an ECDSA P-256 signature over a 32-byte prehash.
///
/// Accepts and rejects exactly what `p256::ecdsa::VerifyingKey::verify_prehash`
/// does for a 32-byte prehash (for that length `bits2field` is the identity).
/// Low-`s` is not enforced, as there; callers that require it check it
/// themselves.
pub fn verify_prehash(key: &VerifyingKey, prehash: &[u8; 32], sig: &Signature) -> Result<(), Error> {
    let q = ProjectivePoint::from(*key.as_affine());
    let odd = odd_multiples(&q);
    verify_with(|u2| mul_odd_vartime(&odd, u2), prehash, sig)
}

/// [`verify_prehash`] under a [`PreparedKey`]: the same verdict and the same
/// error for every input, without rebuilding the key's odd multiples, and with
/// `u2 · Q` formed from the two 128-bit halves of `u2` (half the doublings;
/// the tables for the upper half are made on the key's first verification).
pub fn verify_prehash_prepared(key: &PreparedKey, prehash: &[u8; 32], sig: &Signature) -> Result<(), Error> {
    let hi = key.odd_hi();
    verify_with(|u2| mul_split_vartime(&key.odd, hi, u2), prehash, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
    use p256::ecdsa::SigningKey;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes32(&mut self) -> [u8; 32] {
            let mut b = [0u8; 32];
            for chunk in b.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_le_bytes());
            }
            b
        }
        fn scalar(&mut self) -> Scalar {
            <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(self.bytes32()))
        }
    }

    fn same(a: ProjectivePoint, b: ProjectivePoint) -> bool {
        a.to_affine() == b.to_affine()
    }

    /// ORs `d << (row * W)` into a 256-bit big-endian integer, dropping any
    /// bits past bit 255.
    fn put_digit(b: &mut [u8; 32], row: usize, d: usize) {
        let bit = row * W;
        let v = (d as u32) << (bit % 8);
        for (i, byte) in v.to_le_bytes().iter().enumerate() {
            if let Some(at) = (31 - bit / 8).checked_sub(i) {
                b[at] |= byte;
            }
        }
    }

    #[test]
    fn every_table_entry_is_its_multiple_of_g() {
        let g = ProjectivePoint::GENERATOR;
        let table = table();
        assert_eq!(table.len(), ROWS * COLS);
        let mut row_base = Scalar::ONE; // 64^row
        for row in 0..ROWS {
            for m in 1..=COLS {
                let k = row_base * Scalar::from(m as u64);
                assert!(same(table[row * COLS + m - 1], g * k), "row {row} magnitude {m}");
            }
            row_base *= Scalar::from(1u64 << W);
        }
    }

    #[test]
    fn the_table_is_g_times_the_scalar_for_every_digit_pattern() {
        let g = ProjectivePoint::GENERATOR;
        // Every unsigned digit 0..=63 in every row, alone and with the row
        // below holding 33 (signed -31, which carries one in). Between them
        // they reach every signed digit -31..=32 in every row, the carry into
        // a row of 63 (which leaves a zero digit and carries on), and the
        // carry out of a negative digit into a zero row above.
        for row in 0..ROWS {
            for d in 0..(1 << W) {
                for below in [0usize, 33] {
                    if (d == 0 && below == 0) || (row == 0 && below != 0) {
                        continue;
                    }
                    let mut b = [0u8; 32];
                    put_digit(&mut b, row, d);
                    if below != 0 {
                        put_digit(&mut b, row - 1, below);
                    }
                    let k = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b));
                    assert!(same(mul_by_generator(&k), g * k), "row {row} digit {d} below {below}");
                }
            }
        }
        // The edges.
        for k in edge_scalars() {
            assert!(same(mul_by_generator(&k), g * k), "k = {k:?}");
        }
        assert_eq!(mul_by_generator(&Scalar::ZERO), ProjectivePoint::IDENTITY);
    }

    #[test]
    fn the_table_is_g_times_the_scalar_for_random_scalars() {
        let g = ProjectivePoint::GENERATOR;
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2_000 {
            let k = rng.scalar();
            assert!(same(mul_by_generator(&k), g * k));
        }
        // Dense patterns: every digit nonzero, every digit 63 (a carry through
        // every row), and every digit 32 or 33 (the edge of the signed range).
        let all_f = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from([0xFFu8; 32]));
        let all_1 = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from([0x11u8; 32]));
        let (mut b32, mut b33) = ([0u8; 32], [0u8; 32]);
        for row in 0..ROWS {
            put_digit(&mut b32, row, 32);
            put_digit(&mut b33, row, 33);
        }
        let all_32 = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b32));
        let all_33 = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b33));
        for k in [all_f, all_1, all_32, all_33] {
            assert!(same(mul_by_generator(&k), g * k));
        }
    }

    /// Rebuild `k` from its width-5 digits and check the digit rules.
    fn check_wnaf(k: &Scalar) {
        let (naf, len) = wnaf5(k);
        assert!(len == 0 || naf[len - 1] != 0, "top digit of {k:?} is zero");
        assert!(naf[len..].iter().all(|&d| d == 0));
        let mut last: Option<usize> = None;
        let mut back = Scalar::ZERO;
        for i in (0..len).rev() {
            let d = naf[i];
            back = back + back;
            if d != 0 {
                assert!(d % 2 != 0 && (-15..=15).contains(&d), "digit {d} at {i}");
                if let Some(above) = last {
                    assert!(above - i >= 5, "digits at {above} and {i} too close");
                }
                last = Some(i);
                let m = Scalar::from(d.unsigned_abs() as u64);
                back += if d > 0 { m } else { -m };
            }
        }
        assert_eq!(back, *k);
    }

    /// Scalars whose digits hit the edges: powers of two, one less than a
    /// power of two (long carries), the top of the range, and repeating bytes.
    fn edge_scalars() -> Vec<Scalar> {
        let mut out = Vec::new();
        for v in 0..=70u64 {
            out.push(Scalar::from(v));
            out.push(-Scalar::from(v));
        }
        let mut pow = Scalar::ONE;
        for _ in 0..256 {
            out.push(pow);
            out.push(pow - Scalar::ONE);
            out.push(pow + Scalar::ONE);
            pow = pow + pow;
        }
        for byte in [0x55u8, 0xAA, 0xFF, 0x11, 0x0F, 0xF0, 0x1F, 0x10, 0x8F, 0x7F, 0x80] {
            out.push(<Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from([byte; 32])));
        }
        out
    }

    #[test]
    fn wnaf_digits_rebuild_the_scalar() {
        for k in edge_scalars() {
            check_wnaf(&k);
        }
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for _ in 0..5_000 {
            check_wnaf(&rng.scalar());
        }
    }

    #[test]
    fn mul_vartime_is_the_point_times_the_scalar_for_digit_patterns() {
        let mut rng = Rng(0xA076_1D64_78BD_642F);
        let other = ProjectivePoint::GENERATOR * rng.scalar();
        for p in [ProjectivePoint::GENERATOR, other] {
            for k in edge_scalars() {
                assert!(same(mul_vartime(&p, &k), p * k), "k = {k:?}");
            }
        }
        // The identity times anything is the identity.
        for k in edge_scalars().into_iter().take(20) {
            assert_eq!(mul_vartime(&ProjectivePoint::IDENTITY, &k), ProjectivePoint::IDENTITY);
        }
        assert_eq!(mul_vartime(&other, &Scalar::ZERO), ProjectivePoint::IDENTITY);
    }

    #[test]
    fn mul_vartime_is_the_point_times_the_scalar_for_random_points() {
        let mut rng = Rng(0xE703_7ED1_A0B4_28DB);
        for _ in 0..1_500 {
            let p = mul_by_generator(&rng.scalar());
            for _ in 0..2 {
                let k = rng.scalar();
                assert!(same(mul_vartime(&p, &k), p * k));
            }
        }
    }

    /// The split multiply is the point times the scalar: for every edge
    /// scalar (powers of two around bit 128 included, where the two halves
    /// meet), for scalars with an empty half, and for random ones.
    #[test]
    fn the_split_multiply_is_the_point_times_the_scalar() {
        let mut rng = Rng(0x94D0_49BB_1331_11EB);
        let two128 = {
            let mut t = Scalar::ONE;
            for _ in 0..SPLIT {
                t = t + t;
            }
            t
        };
        let mut scalars = edge_scalars();
        for _ in 0..200 {
            let a = rng.scalar();
            // Only the low half, only the high half, and both.
            let lo = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from({
                let mut b = a.to_repr();
                b[..16].fill(0);
                b
            }));
            let hi = a - lo;
            scalars.extend([a, lo, hi, lo + two128, hi - Scalar::ONE, two128 * Scalar::from(rng.next())]);
        }
        let points = [
            ProjectivePoint::GENERATOR,
            ProjectivePoint::GENERATOR * rng.scalar(),
            mul_by_generator(&rng.scalar()),
            ProjectivePoint::IDENTITY,
        ];
        for p in points {
            let lo = odd_multiples(&p);
            let hi = odd_multiples(&shift_split(&p));
            assert!(same(shift_split(&p), p * two128));
            for k in &scalars {
                assert!(same(mul_split_vartime(&lo, &hi, k), p * *k), "k = {k:?}");
                assert!(same(mul_split_vartime(&lo, &hi, k), mul_odd_vartime(&lo, k)));
            }
        }
        for _ in 0..500 {
            let p = mul_by_generator(&rng.scalar());
            let k = rng.scalar();
            let (lo, hi) = (odd_multiples(&p), odd_multiples(&shift_split(&p)));
            assert!(same(mul_split_vartime(&lo, &hi, &k), p * k));
        }
        // A prepared key's upper table is the odd multiples of 2^128 Q.
        let sk = SigningKey::from_bytes(&FieldBytes::from([9u8; 32])).unwrap();
        let prepared = PreparedKey::new(sk.verifying_key());
        let q = ProjectivePoint::from(*sk.verifying_key().as_affine());
        for (i, p) in prepared.odd_hi().iter().enumerate() {
            assert!(same(*p, q * (two128 * Scalar::from(2 * i as u64 + 1))), "entry {i}");
        }
    }

    /// The prepared verify, before and after its upper table exists, on a
    /// clone made before and one made after, agrees with the plain verify and
    /// with `p256` on the high-s twin, edge-valued and arbitrary signatures.
    #[test]
    fn the_split_prepared_verify_agrees_with_p256() {
        let mut rng = Rng(0xBF58_476D_1CE4_E5B9);
        let (mut accepted, mut refused) = (0u32, 0u32);
        for _ in 0..60 {
            let sk = loop {
                if let Ok(k) = SigningKey::from_bytes(&FieldBytes::from(rng.bytes32())) {
                    break k;
                }
            };
            let vk = *sk.verifying_key();
            let fresh = PreparedKey::new(&vk);
            let early_clone = fresh.clone();
            let mut cases = Vec::new();
            for j in 0..8 {
                let h = rng.bytes32();
                let sig: Signature = sk.sign_prehash(&h).unwrap();
                let (r, s) = sig.split_scalars();
                cases.push((h, sig));
                if let Ok(high) = Signature::from_scalars(*r, -*s) {
                    cases.push((h, high));
                }
                let mut h2 = h;
                h2[j] ^= 1;
                cases.push((h2, sig));
                // r and s at the edges of their range.
                for (er, es) in [(-Scalar::ONE, *s), (*r, -Scalar::ONE), (Scalar::ONE, Scalar::ONE)] {
                    if let Ok(e) = Signature::from_scalars(er, es) {
                        cases.push((h, e));
                    }
                }
                let mut raw = [0u8; 64];
                raw[..32].copy_from_slice(&rng.bytes32());
                raw[32..].copy_from_slice(&rng.bytes32());
                if let Ok(any) = Signature::from_slice(&raw) {
                    cases.push((h, any));
                }
            }
            for (h, sig) in &cases {
                let want = vk.verify_prehash(h, sig).is_ok();
                assert_eq!(verify_prehash(&vk, h, sig).is_ok(), want);
                assert_eq!(verify_prehash_prepared(&fresh, h, sig).is_ok(), want);
                assert_eq!(verify_prehash_prepared(&early_clone, h, sig).is_ok(), want);
                assert_eq!(verify_prehash_prepared(&fresh.clone(), h, sig).is_ok(), want);
                if want {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        assert!(accepted >= 900, "accepted {accepted}");
        assert!(refused >= 1_000, "refused {refused}");
    }

    /// One prepared key reused for many signatures, good and bad, gives the
    /// same verdict as preparing nothing, and as `p256`.
    #[test]
    fn a_reused_prepared_key_agrees_with_verify_prehash() {
        let mut rng = Rng(0x8EBC_6AF0_9C88_C6E3);
        for _ in 0..20 {
            let sk = loop {
                if let Ok(k) = SigningKey::from_bytes(&FieldBytes::from(rng.bytes32())) {
                    break k;
                }
            };
            let vk = *sk.verifying_key();
            let prepared = PreparedKey::new(&vk);
            for j in 0..10 {
                let h = rng.bytes32();
                let sig: Signature = sk.sign_prehash(&h).unwrap();
                let mut bad = h;
                bad[j] ^= 0x80;
                for (msg, want) in [(h, true), (bad, false)] {
                    assert_eq!(verify_prehash_prepared(&prepared, &msg, &sig).is_ok(), want);
                    assert_eq!(verify_prehash(&vk, &msg, &sig).is_ok(), want);
                    assert_eq!(vk.verify_prehash(&msg, &sig).is_ok(), want);
                }
            }
        }
    }

    /// `PreparedKey::from_sec1_bytes` accepts exactly the keys
    /// `VerifyingKey::from_sec1_bytes` does, and under each accepted key the
    /// prepared verify, the plain one and `p256`'s give one verdict on a
    /// low-s signature, its high-s twin, and a signature over another hash.
    #[test]
    fn prepared_keys_decode_and_verify_like_verifying_keys() {
        fn send_sync<T: Send + Sync + Clone + 'static>() {}
        send_sync::<PreparedKey>();
        let mut rng = Rng(0x5851_F42D_4C95_7F2D);
        let (mut accepted, mut refused) = (0u32, 0u32);
        for _ in 0..40 {
            let sk = loop {
                if let Ok(k) = SigningKey::from_bytes(&FieldBytes::from(rng.bytes32())) {
                    break k;
                }
            };
            let vk = *sk.verifying_key();
            let full = vk.to_encoded_point(false).as_bytes().to_vec();
            let short = vk.to_encoded_point(true).as_bytes().to_vec();
            let mut off = full.clone();
            off[10] ^= 1; // (almost always) off the curve
            let mut negated = short.clone();
            negated[0] ^= 1; // the other parity: the negated point
            let inputs = [full, short, off, negated, Vec::new(), vec![0u8], vec![4u8; 65], vec![2u8; 33]];
            let h = rng.bytes32();
            let sig: Signature = sk.sign_prehash(&h).unwrap();
            let low = sig.normalize_s().unwrap_or(sig);
            let (r, s) = low.split_scalars();
            let high = Signature::from_scalars(*r, -*s).unwrap();
            let mut h2 = h;
            h2[0] ^= 1;
            for bytes in &inputs {
                let theirs = VerifyingKey::from_sec1_bytes(bytes);
                let ours = PreparedKey::from_sec1_bytes(bytes);
                assert_eq!(ours.is_ok(), theirs.is_ok(), "{bytes:02x?}");
                let (Ok(prepared), Ok(key)) = (ours, theirs) else {
                    continue;
                };
                assert!(*prepared.verifying_key() == key);
                for (msg, sig) in [(&h, &low), (&h, &high), (&h2, &low)] {
                    let want = key.verify_prehash(msg, sig).is_ok();
                    assert_eq!(verify_prehash(&key, msg, sig).is_ok(), want);
                    assert_eq!(verify_prehash_prepared(&prepared, msg, sig).is_ok(), want);
                    if want {
                        accepted += 1;
                    } else {
                        refused += 1;
                    }
                }
            }
        }
        // Each key accepts its low-s signature and the high-s twin, in both
        // encodings; the negated key and the other hash are refused.
        assert!(accepted >= 160, "accepted {accepted}");
        assert!(refused >= 160, "refused {refused}");
    }

    /// Differential: this verifier and `p256`'s agree on every input --
    /// valid signatures, high-s twins, wrong keys, wrong messages, flipped
    /// bits, arbitrary (r, s), and a zero hash.
    #[test]
    fn verification_agrees_with_p256_everywhere() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let (mut accepted, mut rejected) = (0u32, 0u32);
        let mut check = |key: &VerifyingKey, h: &[u8; 32], sig: &Signature| {
            let theirs = key.verify_prehash(h, sig).is_ok();
            let ours = verify_prehash(key, h, sig).is_ok();
            assert_eq!(ours, theirs, "disagreement on {h:02x?}");
            // The prepared path, freshly built and through `From`, agrees too.
            let prepared = PreparedKey::new(key);
            assert!(prepared.verifying_key() == key);
            assert_eq!(verify_prehash_prepared(&prepared, h, sig).is_ok(), ours, "prepared disagrees on {h:02x?}");
            assert_eq!(verify_prehash_prepared(&PreparedKey::from(key), h, sig).is_ok(), ours);
            if ours {
                accepted += 1;
            } else {
                rejected += 1;
            }
        };
        for i in 0..400 {
            let sk = loop {
                if let Ok(k) = SigningKey::from_bytes(&FieldBytes::from(rng.bytes32())) {
                    break k;
                }
            };
            let vk = *sk.verifying_key();
            let mut h = rng.bytes32();
            if i == 0 {
                h = [0u8; 32];
            }
            let sig: Signature = sk.sign_prehash(&h).unwrap();
            check(&vk, &h, &sig);
            // The high-s twin of a valid signature: p256 accepts it; so must we.
            let (r, s) = sig.split_scalars();
            if let Ok(high) = Signature::from_scalars(*r, -*s) {
                check(&vk, &h, &high);
            }
            // Wrong message, wrong key.
            let mut h2 = h;
            h2[(i % 32) as usize] ^= 1 << (i % 8);
            check(&vk, &h2, &sig);
            let other = *SigningKey::from_bytes(&FieldBytes::from([7u8; 32])).unwrap().verifying_key();
            check(&other, &h, &sig);
            // One flipped bit in the signature, when it still parses.
            let mut b = sig.to_bytes();
            b[(i * 7 % 64) as usize] ^= 1 << (i % 8);
            if let Ok(bad) = Signature::from_slice(&b) {
                check(&vk, &h, &bad);
            }
            // Arbitrary (r, s).
            let mut raw = [0u8; 64];
            raw[..32].copy_from_slice(&rng.bytes32());
            raw[32..].copy_from_slice(&rng.bytes32());
            if let Ok(any) = Signature::from_slice(&raw) {
                check(&vk, &h, &any);
            }
        }
        assert!(accepted >= 800, "valid and high-s signatures accepted: {accepted}");
        assert!(rejected >= 1_000, "corruptions rejected: {rejected}");
    }
}
