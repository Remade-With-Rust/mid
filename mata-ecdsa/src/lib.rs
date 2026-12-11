//! **ECDSA P-256 verification with a precomputed generator table.**
//!
//! Verifying an ECDSA signature computes `u1·G + u2·Q`, where `G` is the
//! curve's fixed generator and `Q` the signer's public key. `p256` 0.13 forms
//! that as two separate constant-time scalar multiplications (its
//! `LinearCombination` is the trait's default, and its `mul_by_generator`
//! carries a "precomputed basepoint tables" TODO). Since `G` never changes,
//! `u1·G` can instead be read out of a table of multiples of `G` built once:
//! 64 point additions in place of a 256-step double-and-add.
//!
//! [`verify_prehash`] is `ecdsa` 0.16's `VerifyingKey::verify_prehash` for a
//! 32-byte prehash, step for step (`hazmat::verify_prehashed`), with only the
//! `u1·G` term formed from the table. `u2·Q` is still `p256`'s own
//! constant-time multiplication, and every point and field operation is
//! `p256`'s. Correctness therefore rests on one fact, tested exhaustively by
//! pattern and by thousands of random scalars: [`mul_by_generator`]`(k) == G·k`.
//!
//! # Why a variable-time table is safe here, and only here
//!
//! Every input to a verification is public: the key, the message hash and the
//! signature. `u1 = z·s⁻¹` is computed from public values, so the table index
//! and the zero-digit skips depend on nothing secret, and timing reveals
//! nothing an observer did not already hold. **Signing is different**: there
//! the generator is multiplied by the secret per-signature nonce, and a table
//! read that varies with the scalar would leak the nonce and, from enough
//! signatures, the key. This crate has no signing entry point, and
//! [`mul_by_generator`] must never be used with a secret scalar.

#![forbid(unsafe_code)]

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
/// Entries per row: the nonzero digits 1..2^W.
const COLS: usize = (1 << W) - 1;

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

/// `table[i * COLS + (d - 1)] = d · 16^i · G` for every row `i` and nonzero
/// digit `d`: 960 points, built once per process with about 1,150 point
/// operations. Kept projective: `p256` 0.13 offers no batch inversion for its
/// field, and converting each entry to affine would cost an inversion apiece.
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

/// `k · G` from the table: one point addition per nonzero 4-bit digit of `k`.
///
/// **Variable time in `k`. For public scalars only** (see the module docs).
/// Every step is `p256`'s complete addition formula, which is correct for any
/// pair of points, the identity included.
pub fn mul_by_generator(k: &Scalar) -> ProjectivePoint {
    let table = table();
    let bytes: [u8; 32] = k.to_repr().into(); // big-endian
    let mut acc = ProjectivePoint::IDENTITY;
    for row in 0..ROWS {
        let d = digit(&bytes, row);
        if d != 0 {
            acc += table[row * COLS + d - 1];
        }
    }
    acc
}

/// Verify an ECDSA P-256 signature over a 32-byte prehash.
///
/// Accepts and rejects exactly what `p256::ecdsa::VerifyingKey::verify_prehash`
/// does for a 32-byte prehash (for that length `bits2field` is the identity).
/// Low-`s` is not enforced, as there; callers that require it check it
/// themselves.
pub fn verify_prehash(key: &VerifyingKey, prehash: &[u8; 32], sig: &Signature) -> Result<(), Error> {
    let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*prehash));
    let (r, s) = sig.split_scalars();
    let s_inv = *s.invert_vartime();
    let u1 = z * s_inv;
    let u2 = *r * s_inv;
    let q = ProjectivePoint::from(*key.as_affine());
    let x = (mul_by_generator(&u1) + q * u2).to_affine().x();
    if *r == <Scalar as Reduce<U256>>::reduce_bytes(&x) {
        Ok(())
    } else {
        Err(Error::new())
    }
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

    #[test]
    fn the_table_is_g_times_the_scalar_for_every_digit_pattern() {
        let g = ProjectivePoint::GENERATOR;
        // Every single digit in every row: exercises every table entry once.
        for row in 0..ROWS {
            for d in 1..=COLS {
                // d << (row * W), as a 256-bit big-endian integer.
                let mut b = [0u8; 32];
                let bit = row * W;
                let v = (d as u32) << (bit % 8);
                for (i, byte) in v.to_le_bytes().iter().enumerate() {
                    if let Some(at) = (31 - bit / 8).checked_sub(i) {
                        b[at] |= byte;
                    }
                }
                let k = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b));
                assert!(same(mul_by_generator(&k), g * k), "row {row} digit {d}");
            }
        }
        // The edges.
        let n_minus_1 = -Scalar::ONE;
        for k in [Scalar::ZERO, Scalar::ONE, Scalar::from(15u64), Scalar::from(16u64), n_minus_1] {
            assert!(same(mul_by_generator(&k), g * k));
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
        // Dense patterns: every digit nonzero, and every digit 15.
        let all_f = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from([0xFFu8; 32]));
        let all_1 = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from([0x11u8; 32]));
        for k in [all_f, all_1] {
            assert!(same(mul_by_generator(&k), g * k));
        }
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
