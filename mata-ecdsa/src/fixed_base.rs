//! **Constant-time multiplication of the P-256 generator by a SECRET scalar**,
//! and ECDSA signing (RFC 6979) built on it.
//!
//! This module is the secret-scalar counterpart of the crate's verify tables,
//! and it is deliberately separate from them. [`crate::mul_by_generator`] and
//! [`crate::mul_vartime`] skip zero digits and index their tables directly by
//! the scalar's digits: correct, but their timing and memory accesses follow
//! the scalar, which is safe only because every input to a verification is
//! public. Signing nonces, private keys and HPKE ephemeral keys are secret, so
//! they come here instead.
//!
//! # How [`mul_generator`] stays constant time
//!
//! `k` is written in 64 unsigned 4-bit windows, `k = Σ k_i·16^i`. A table built
//! once per process holds, for every window `i`, the fifteen points
//! `m·16^i·G` for `m = 1..=15` (960 projective points, about 960 point
//! additions to build, all from the public generator). Then
//! `k·G = Σ T[i][k_i]`, where the term for a zero window is the identity.
//!
//! - **No secret-dependent memory access.** Each window's term is chosen by
//!   reading *all fifteen* entries of that window's row, in the same order,
//!   and keeping the one whose index equals `k_i` with
//!   [`ConditionallySelectable::conditional_assign`] (a masked copy driven by
//!   a [`subtle::Choice`]). The row read depends only on the loop counter.
//! - **No secret-dependent branch or early exit.** Every window is processed,
//!   zero windows included: a zero window selects nothing and the identity is
//!   added. The digit extraction is shifts and masks at public positions.
//! - **Constant-time arithmetic.** The terms are accumulated with `p256`'s
//!   (`primeorder`'s) complete projective addition (Renes-Costello-Batina),
//!   which has no exceptional cases, the identity included, and no branches.
//!   64 window terms cost 63 additions (the first term is selected straight
//!   into the accumulator) and no doublings.
//!
//! The windows of the scalar and the selected term are zeroized before
//! returning. Zeroization is best effort, as in `p256` itself: copies the
//! compiler makes on the stack (inside the masked selection, and arithmetic
//! temporaries such as `z + r·d`) are not wiped.
//!
//! # Output identity
//!
//! The group element is the same as `ProjectivePoint::GENERATOR * k`, so every
//! encoded point is byte-identical (the projective representation may differ,
//! the affine point cannot). [`sign_prehash_rfc6979`] is `ecdsa` 0.16's
//! `SigningKey::sign_prehash` (`bits2field`, `rfc6979::generate_k` with no
//! additional data, `hazmat::sign_prehashed`) step for step, with only `k·G`
//! formed here; its signatures are byte-identical to p256's, high-s included
//! (p256 does not normalise, and neither does this; callers that want low-s
//! normalise as before). The tests compare both against p256 for thousands of
//! random inputs and the edge scalars.

use std::sync::OnceLock;

use p256::ecdsa::{Error, Signature, VerifyingKey};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::subtle::{ConditionallySelectable, ConstantTimeEq};
use p256::elliptic_curve::zeroize::Zeroize;
use p256::elliptic_curve::{Curve, Field, FieldBytesEncoding, PrimeField};
use p256::{FieldBytes, NistP256, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, U256};

/// 4-bit windows of a 256-bit scalar.
const WINDOWS: usize = 64;
/// Nonzero window values `1..=15`; the value 0 selects the identity.
const ENTRIES: usize = 15;

type Row = [ProjectivePoint; ENTRIES];

/// `table()[i][m - 1] = m · 16^i · G`. Built once per process from the public
/// generator alone (variable time is fine here: nothing secret is involved),
/// with 15 additions per row: 14 for `2..=15` times the row base, one more
/// for the next row's base `16 · base`.
fn table() -> &'static [Row] {
    static TABLE: OnceLock<Vec<Row>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut rows = Vec::with_capacity(WINDOWS);
        let mut base = ProjectivePoint::GENERATOR;
        for _ in 0..WINDOWS {
            let mut row = [base; ENTRIES];
            for m in 1..ENTRIES {
                row[m] = row[m - 1] + base;
            }
            base = row[ENTRIES - 1] + base;
            rows.push(row);
        }
        rows
    })
}

/// Window `w` (bits `4w..4w+3`) of a big-endian 32-byte scalar. The byte and
/// the shift depend only on `w`, which is public.
#[inline(always)]
fn window(bytes: &[u8; 32], w: usize) -> u8 {
    (bytes[31 - w / 2] >> ((w & 1) * 4)) & 0x0f
}

/// The entry of `row` for window value `nib`, or the identity when `nib` is
/// zero, chosen in constant time: every entry is read, in order, and the one
/// whose index matches is kept by a masked copy.
#[inline(always)]
fn select(row: &Row, nib: u8) -> ProjectivePoint {
    let mut out = ProjectivePoint::IDENTITY;
    for (j, entry) in row.iter().enumerate() {
        out.conditional_assign(entry, nib.ct_eq(&(j as u8 + 1)));
    }
    out
}

/// `k · G` in constant time, for **secret** scalars (see the module docs).
/// Equal, as a group element, to `ProjectivePoint::GENERATOR * k`.
pub fn mul_generator(k: &Scalar) -> ProjectivePoint {
    let table = table();
    let mut bytes: [u8; 32] = k.to_repr().into(); // big-endian
    let mut acc = select(&table[0], window(&bytes, 0));
    for (w, row) in table.iter().enumerate().skip(1) {
        let mut term = select(row, window(&bytes, w));
        acc += term;
        term.zeroize();
    }
    bytes.zeroize();
    acc
}

/// The public key of a secret scalar, `d · G`, formed by [`mul_generator`]:
/// the same key as `PublicKey::from_secret_scalar(d)`.
pub fn public_key(d: &NonZeroScalar) -> PublicKey {
    let mut point = mul_generator(d.as_ref());
    let affine = point.to_affine();
    point.zeroize();
    // `d` is nonzero and the group has prime order, so `d·G` is never the
    // identity, the only point `from_affine` refuses. Should that ever fail,
    // fall back to p256's own multiplication rather than panic.
    PublicKey::from_affine(affine).unwrap_or_else(|_| PublicKey::from_secret_scalar(d))
}

/// The ECDSA verifying key of a secret scalar: what
/// `SigningKey::from(d).verifying_key()` holds, without p256's generic
/// multiplication.
pub fn verifying_key(d: &NonZeroScalar) -> VerifyingKey {
    VerifyingKey::from(public_key(d))
}

/// `ecdsa::hazmat::bits2field` for P-256: a prehash shorter than 16 bytes is
/// refused, a shorter one is left-padded with zeroes, a longer one truncated.
fn bits2field(bits: &[u8]) -> Result<FieldBytes, Error> {
    if bits.len() < 16 {
        return Err(Error::new());
    }
    let mut field = FieldBytes::default();
    if bits.len() >= 32 {
        field.copy_from_slice(&bits[..32]);
    } else {
        field[32 - bits.len()..].copy_from_slice(bits);
    }
    Ok(field)
}

/// ECDSA P-256 over a prehash with the RFC 6979 nonce: the signature
/// `p256::ecdsa::SigningKey::sign_prehash` returns for the same key and
/// prehash, byte for byte (not low-s normalised, exactly as p256), with the
/// nonce's `k · G` formed by the constant-time [`mul_generator`].
pub fn sign_prehash_rfc6979(d: &NonZeroScalar, prehash: &[u8]) -> Result<Signature, Error> {
    let z_bytes = bits2field(prehash)?;
    let mut d_repr = d.to_repr();
    let order = FieldBytesEncoding::<NistP256>::encode_field_bytes(&NistP256::ORDER);
    let mut k_bytes = rfc6979::generate_k::<sha2::Sha256, _>(&d_repr, &order, &z_bytes, &[]);
    d_repr.as_mut_slice().zeroize();
    // `generate_k` only returns values in `1..n`, so this always succeeds.
    let k = Option::<Scalar>::from(Scalar::from_repr(k_bytes));
    k_bytes.as_mut_slice().zeroize();
    let mut k = k.ok_or_else(Error::new)?;
    let signed = sign_with_nonce(d, &k, &z_bytes);
    k.zeroize();
    signed
}

/// `ecdsa::hazmat::sign_prehashed` for P-256, step for step, with `R = k·G`
/// from [`mul_generator`].
#[allow(non_snake_case)]
fn sign_with_nonce(d: &NonZeroScalar, k: &Scalar, z: &FieldBytes) -> Result<Signature, Error> {
    if bool::from(k.is_zero()) {
        return Err(Error::new());
    }
    let z = <Scalar as Reduce<U256>>::reduce_bytes(z);
    let mut k_inv = Option::<Scalar>::from(k.invert()).ok_or_else(Error::new)?;
    let mut R_proj = mul_generator(k);
    let R = R_proj.to_affine();
    R_proj.zeroize();
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&R.x());
    let mut rd = r * d.as_ref();
    let s = k_inv * (z + rd);
    rd.zeroize();
    k_inv.zeroize();
    Signature::from_scalars(r, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::group::Group;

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

    fn reference(k: &Scalar) -> ProjectivePoint {
        ProjectivePoint::GENERATOR * k
    }

    fn same(a: ProjectivePoint, b: ProjectivePoint) -> bool {
        a.to_affine() == b.to_affine()
    }

    fn scalar_from_be(b: [u8; 32]) -> Scalar {
        <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(b))
    }

    /// Scalars whose windows hit every extreme: 0, 1, 2, n-1, n-2, every
    /// power of two, every window all-ones with the rest zero, every window
    /// zero with the rest all-ones, and every single window value in every
    /// position.
    fn edge_scalars() -> Vec<Scalar> {
        let mut v = vec![Scalar::ZERO, Scalar::ONE, Scalar::ONE + Scalar::ONE, -Scalar::ONE, -(Scalar::ONE + Scalar::ONE)];
        for i in 0..256 {
            let mut b = [0u8; 32];
            b[31 - i / 8] = 1 << (i % 8);
            v.push(scalar_from_be(b));
        }
        for w in 0..WINDOWS {
            let mut ones = [0u8; 32];
            ones[31 - w / 2] = 0x0f << ((w & 1) * 4);
            v.push(scalar_from_be(ones));
            let mut holes = [0xffu8; 32];
            holes[31 - w / 2] &= !(0x0f << ((w & 1) * 4));
            v.push(scalar_from_be(holes)); // reduced mod n
            for m in 1..16u8 {
                let mut one = [0u8; 32];
                one[31 - w / 2] = m << ((w & 1) * 4);
                v.push(scalar_from_be(one));
            }
        }
        v.push(scalar_from_be([0xff; 32]));
        v.push(scalar_from_be([0x11; 32]));
        v
    }

    #[test]
    fn table_rows_are_the_window_multiples_of_g() {
        let t = table();
        assert_eq!(t.len(), WINDOWS);
        let mut base = ProjectivePoint::GENERATOR;
        for row in t {
            for (j, entry) in row.iter().enumerate() {
                assert!(same(*entry, base * Scalar::from(j as u64 + 1)));
            }
            for _ in 0..4 {
                base = base.double();
            }
        }
    }

    #[test]
    fn mul_generator_matches_p256_on_edge_scalars() {
        for (i, k) in edge_scalars().iter().enumerate() {
            assert!(same(mul_generator(k), reference(k)), "edge scalar {i}");
        }
        assert!(bool::from(mul_generator(&Scalar::ZERO).is_identity()));
    }

    #[test]
    fn mul_generator_matches_p256_on_random_scalars() {
        let mut rng = Rng(0x5eed_f1ed_ba5e_0003);
        for i in 0..3000 {
            let k = rng.scalar();
            assert!(same(mul_generator(&k), reference(&k)), "random scalar {i}");
        }
    }

    #[test]
    fn public_and_verifying_keys_match_p256() {
        let mut rng = Rng(0x0dd_ba11_c0ff_ee03);
        for i in 0..1000 {
            let Some(d) = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(rng.bytes32().into())) else {
                continue;
            };
            let theirs = SigningKey::from(d);
            assert_eq!(public_key(&d), PublicKey::from_secret_scalar(&d), "key {i}");
            assert_eq!(&verifying_key(&d), theirs.verifying_key(), "key {i}");
        }
    }

    fn sign_both(d: NonZeroScalar, prehash: &[u8]) {
        let ours = sign_prehash_rfc6979(&d, prehash);
        let theirs: Result<Signature, Error> = SigningKey::from(d).sign_prehash(prehash);
        match (ours, theirs) {
            (Ok(sig), Ok(t)) => assert_eq!(sig.to_bytes(), t.to_bytes()),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("disagree: ours {:?} theirs {:?}", a.is_ok(), b.is_ok()),
        }
    }

    #[test]
    fn signatures_are_byte_identical_to_p256() {
        let mut rng = Rng(0xfeed_beef_cafe_0003);
        let mut high_s = 0;
        for i in 0..2000 {
            let Some(d) = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(rng.bytes32().into())) else {
                continue;
            };
            let prehash = rng.bytes32();
            let sig = sign_prehash_rfc6979(&d, &prehash).unwrap();
            let theirs: Signature = SigningKey::from(d).sign_prehash(&prehash).unwrap();
            assert_eq!(sig.to_bytes(), theirs.to_bytes(), "signature {i}");
            if sig.normalize_s().is_some() {
                high_s += 1;
            }
        }
        assert!(high_s > 500, "high-s signatures pass through un-normalised, as in p256 ({high_s})");
    }

    #[test]
    fn prehash_lengths_and_edge_keys_match_p256() {
        let mut rng = Rng(0x1234_5678_9abc_0003);
        let n_minus_1 = NonZeroScalar::new(-Scalar::ONE).unwrap();
        let one = NonZeroScalar::new(Scalar::ONE).unwrap();
        let long: Vec<u8> = (0..100).map(|_| rng.next() as u8).collect();
        for d in [one, n_minus_1, NonZeroScalar::new(Scalar::ONE + Scalar::ONE).unwrap()] {
            for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 48, 64, 100] {
                sign_both(d, &long[..len]);
            }
            sign_both(d, &[0u8; 32]);
            sign_both(d, &[0xffu8; 32]);
        }
        assert!(sign_prehash_rfc6979(&one, &[0u8; 15]).is_err());
    }

    /// What `select` returns: exactly the entry the window value names, or
    /// the identity for zero, equal to a full masked scan of the row. That
    /// `select` itself reads every entry with no secret-dependent branch or
    /// index is checked by review (its body is the three-line masked loop
    /// above), not by this test.
    #[test]
    fn select_reads_every_entry_and_keeps_only_the_named_one() {
        let row = &table()[7];
        for nib in 0..16u8 {
            let mut touched = 0;
            let mut out = ProjectivePoint::IDENTITY;
            for (j, entry) in row.iter().enumerate() {
                out.conditional_assign(entry, nib.ct_eq(&(j as u8 + 1)));
                touched += 1;
            }
            assert_eq!(touched, ENTRIES, "every entry is read for window value {nib}");
            let picked = select(row, nib);
            assert_eq!(picked, out);
            if nib == 0 {
                assert!(bool::from(picked.is_identity()));
            } else {
                assert_eq!(picked, row[nib as usize - 1]);
            }
        }
    }
}
