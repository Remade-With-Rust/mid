//! RFC 8785 JSON Canonicalization Scheme (JCS) wrappers for DID documents.
//!
//! Critical Implementation Detail #2: ECDSA signs bytes, not JSON. The same
//! document must produce the same byte stream regardless of object-key
//! ordering or whitespace, on every platform that signs or verifies it.
//!
//! We use the [`serde_jcs`] crate for the actual JCS step (don't roll our
//! own — RFC 8785's number-formatting rules are subtle and easy to get
//! wrong) and add a domain-specific helper that strips the signing
//! envelope before canonicalizing, so the document can self-sign without
//! signing its own signature.
//!
//! ## Used by
//!
//! - [`crate::self_sign_did_document`] — produces the bytes that go into
//!   [`crate::did::DidProof::signature`].
//! - [`crate::verify_did_document_self_signature`] — recomputes the same
//!   bytes from the received document for verification.
//! - M7: `issue-did-attestation` edge function — recomputes the bytes
//!   server-side before calling KMS. The user-signed bytes and the
//!   MATA-signed bytes are identical so a single canonicalization is
//!   used for both signatures.

use crate::did::DidDocument;

/// Errors specific to canonicalization. Wraps the underlying `serde_jcs`
/// failure modes (which are vanishingly rare for well-typed input).
#[derive(Debug)]
pub enum CanonicalizeError {
    Serialize(String),
}

impl std::fmt::Display for CanonicalizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize(s) => write!(f, "JCS canonicalization failed: {s}"),
        }
    }
}

impl std::error::Error for CanonicalizeError {}

/// Canonicalize a DID document with `proof` and `mata_attestation` stripped.
///
/// This is the byte stream that BOTH the user (via `#root`) and MATA (via
/// the corporate root key in M7) sign. Stripping the signing envelopes
/// means the document carries its own signatures without circular
/// "signing the signature" semantics.
///
/// # Use
///
/// Prefer this over [`canonicalize_full`] for any signing or verification
/// flow. `canonicalize_full` exists only for diagnostic / audit purposes.
pub fn canonicalize_for_signing_unsigned(doc: &DidDocument) -> Result<Vec<u8>, CanonicalizeError> {
    // The document without `proof` and `mataAttestation`, serialized from a
    // borrowed view of its fields (both are skipped when `None`, so this is
    // exactly the clone-and-strip form, without copying every key and string
    // of the document first). `unsigned_view_covers_every_field` fails if a
    // field is added to `DidDocument` and not here.
    //
    // Written straight out (see `write_unsigned`); serde_jcs, which buffers
    // every object entry and sorts them at run time, stays as the general
    // path should the direct writer ever report an error.
    let mut out = Vec::with_capacity(1024);
    if write_unsigned(doc, &mut out).is_ok() {
        return Ok(out);
    }
    jcs_unsigned(doc)
}

/// The signing form through serde_jcs: the reference [`write_unsigned`] is
/// pinned against, and its fallback.
fn jcs_unsigned(doc: &DidDocument) -> Result<Vec<u8>, CanonicalizeError> {
    serde_jcs::to_string(&UnsignedView::of(doc))
        .map(String::into_bytes)
        .map_err(|e| CanonicalizeError::Serialize(e.to_string()))
}

/// The RFC 8785 form of [`UnsignedView`], written directly.
///
/// Every key is a fixed ASCII name, so the order JCS sorts them into (by
/// UTF-16 code units, here plain byte order) is fixed and is written here by
/// hand:
///
/// - document: `controller < id < pkiVersion < service < updated <
///   verificationMethod < version` (`service` only when non-empty, as the view
///   skips it);
/// - method: `expires < id < publicKeyJwk < purpose < scope < type`
///   (`expires` and `scope` only when present);
/// - key: `crv < kty < x < y`; service: `id < serviceEndpoint < type`.
///
/// Strings, and the two timestamps (chrono's own `Serialize`, a string), go
/// through serde_json's serializer with its default escaper, the one serde_jcs
/// also uses: only `"`, `\` and the C0 controls are escaped (the named
/// escapes, otherwise `\u00xx` in lower case), every other character is
/// written as itself. The integers are `u32`, written in decimal by both.
/// Byte-identical to [`jcs_unsigned`] for every document; pinned by
/// `the_direct_writer_is_byte_identical_to_serde_jcs`. Every struct is
/// destructured, so a new field is a compile error here.
fn write_unsigned(doc: &DidDocument, out: &mut Vec<u8>) -> Result<(), serde_json::Error> {
    use crate::did::{ServiceEndpoint, VerificationMethod};
    use crate::JwkPublicKey;
    use std::io::Write as _;

    let DidDocument {
        id,
        controller,
        version,
        updated,
        pki_version,
        verification_method,
        service,
        proof: _,
        mata_attestation: _,
    } = doc;
    out.extend_from_slice(b"{\"controller\":");
    serde_json::to_writer(&mut *out, controller)?;
    out.extend_from_slice(b",\"id\":");
    serde_json::to_writer(&mut *out, id)?;
    let _ = write!(out, ",\"pkiVersion\":{pki_version}");
    if !service.is_empty() {
        out.extend_from_slice(b",\"service\":[");
        for (i, s) in service.iter().enumerate() {
            let ServiceEndpoint { id, type_, service_endpoint } = s;
            if i > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"id\":");
            serde_json::to_writer(&mut *out, id)?;
            out.extend_from_slice(b",\"serviceEndpoint\":");
            serde_json::to_writer(&mut *out, service_endpoint)?;
            out.extend_from_slice(b",\"type\":");
            serde_json::to_writer(&mut *out, type_)?;
            out.push(b'}');
        }
        out.push(b']');
    }
    out.extend_from_slice(b",\"updated\":");
    serde_json::to_writer(&mut *out, updated)?;
    out.extend_from_slice(b",\"verificationMethod\":[");
    for (i, vm) in verification_method.iter().enumerate() {
        let VerificationMethod { id, type_, public_key_jwk, purpose, scope, expires } = vm;
        let JwkPublicKey { kty, crv, x, y } = public_key_jwk;
        if i > 0 {
            out.push(b',');
        }
        out.push(b'{');
        if let Some(expires) = expires {
            out.extend_from_slice(b"\"expires\":");
            serde_json::to_writer(&mut *out, expires)?;
            out.push(b',');
        }
        out.extend_from_slice(b"\"id\":");
        serde_json::to_writer(&mut *out, id)?;
        out.extend_from_slice(b",\"publicKeyJwk\":{\"crv\":");
        serde_json::to_writer(&mut *out, crv)?;
        out.extend_from_slice(b",\"kty\":");
        serde_json::to_writer(&mut *out, kty)?;
        out.extend_from_slice(b",\"x\":");
        serde_json::to_writer(&mut *out, x)?;
        out.extend_from_slice(b",\"y\":");
        serde_json::to_writer(&mut *out, y)?;
        out.extend_from_slice(b"},\"purpose\":[");
        for (j, p) in purpose.iter().enumerate() {
            if j > 0 {
                out.push(b',');
            }
            serde_json::to_writer(&mut *out, p)?;
        }
        out.push(b']');
        if let Some(scope) = scope {
            out.extend_from_slice(b",\"scope\":");
            serde_json::to_writer(&mut *out, scope)?;
        }
        out.extend_from_slice(b",\"type\":");
        serde_json::to_writer(&mut *out, type_)?;
        out.push(b'}');
    }
    let _ = write!(out, "],\"version\":{version}}}");
    Ok(())
}

/// [`DidDocument`] minus its two signature fields, by reference.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedView<'a> {
    id: &'a str,
    controller: &'a str,
    version: u32,
    updated: &'a chrono::DateTime<chrono::Utc>,
    pki_version: u32,
    verification_method: &'a [crate::did::VerificationMethod],
    #[serde(skip_serializing_if = "no_services")]
    service: &'a [crate::did::ServiceEndpoint],
}

/// `skip_serializing_if` for the view's `service` (as `Vec::is_empty` on the document).
fn no_services(s: &&[crate::did::ServiceEndpoint]) -> bool {
    s.is_empty()
}

impl<'a> UnsignedView<'a> {
    fn of(doc: &'a DidDocument) -> Self {
        // Destructured, so a new field on `DidDocument` is a compile error here.
        let DidDocument {
            id,
            controller,
            version,
            updated,
            pki_version,
            verification_method,
            service,
            proof: _,
            mata_attestation: _,
        } = doc;
        Self {
            id,
            controller,
            version: *version,
            updated,
            pki_version: *pki_version,
            verification_method,
            service,
        }
    }
}

/// Canonicalize the full DID document, including any `proof` /
/// `mata_attestation`. Used when caching the exact byte form a verifier
/// will hash, or for audit logs. **Not for signing** — use
/// [`canonicalize_for_signing_unsigned`] instead.
pub fn canonicalize_full(doc: &DidDocument) -> Result<Vec<u8>, CanonicalizeError> {
    serde_jcs::to_string(doc)
        .map(String::into_bytes)
        .map_err(|e| CanonicalizeError::Serialize(e.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unsigned_view_covers_every_field() {
        use crate::did::{DidProof, MataAttestation, ServiceEndpoint};
        for (with_service, with_extras) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut doc = fixture_doc(with_extras);
            if with_service {
                doc.service.push(ServiceEndpoint {
                    id: "#messaging".into(),
                    type_: "MataInbox".into(),
                    service_endpoint: "https://inbox.example/\u{e9}\"q".into(),
                });
            }
            if with_extras {
                doc.proof = Some(DidProof { type_: "t".into(), verification_method: "#root".into(), signature: "s".into() });
                doc.mata_attestation = Some(MataAttestation {
                    issuer: "mata".into(),
                    issued: doc.updated,
                    expires: doc.updated,
                    kid: "k".into(),
                    signature: "sig".into(),
                });
            }
            let mut stripped = doc.clone();
            stripped.proof = None;
            stripped.mata_attestation = None;
            assert_eq!(
                canonicalize_for_signing_unsigned(&doc).unwrap(),
                canonicalize_full(&stripped).unwrap(),
                "service {with_service} extras {with_extras}"
            );
        }
    }

    use super::*;
    use crate::did::{DidDocument, DidProof, VerificationMethod};
    use crate::JwkPublicKey;
    use chrono::{DateTime, Utc};

    fn fixture_doc(with_proof: bool) -> DidDocument {
        let updated = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let jwk = JwkPublicKey {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            y: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".into(),
        };
        DidDocument {
            id: "did:mata:11111111-1111-1111-1111-111111111111".into(),
            controller: "did:mata:11111111-1111-1111-1111-111111111111".into(),
            version: 1,
            updated,
            pki_version: 1,
            verification_method: vec![VerificationMethod {
                id: "#root".into(),
                type_: "EcdsaSecp256r1VerificationKey2019".into(),
                public_key_jwk: jwk,
                purpose: vec!["authentication".into(), "capabilityInvocation".into()],
                scope: None,
                expires: None,
            }],
            service: vec![],
            proof: if with_proof {
                Some(DidProof {
                    type_: "EcdsaSecp256r1Signature2019".into(),
                    verification_method: "#root".into(),
                    signature: "test-signature-base64url".into(),
                })
            } else {
                None
            },
            mata_attestation: None,
        }
    }

    /// Strings that exercise every escaping rule: each C0 control, `"`, `\\`,
    /// DEL, `/`, U+2028/9, non-ASCII and astral characters, and the empty
    /// string.
    fn awkward_strings() -> Vec<String> {
        let mut v: Vec<String> = (0u32..0x80).map(|c| format!("a{}b", char::from_u32(c).unwrap())).collect();
        v.extend(
            [
                "",
                "#root",
                "quote\"back\\slash/",
                "\u{e9} \u{fc} \u{df} \u{4e2d}\u{6587} \u{1f980} \u{10ffff}",
                "\u{2028}\u{2029}\u{7f}\u{80}\u{ff}\u{fffd}\u{feff}",
                "did:mata:11111111-1111-1111-1111-111111111111",
                "EcdsaSecp256r1VerificationKey2019",
            ]
            .map(String::from),
        );
        v
    }

    /// A document built from `seed`: 0 to 3 methods with `expires` and
    /// `scope` each present or absent, 0 to 2 services, every string drawn
    /// from [`awkward_strings`], timestamps with and without fractional
    /// seconds (a leap second among them), and edge versions.
    fn generated_doc(seed: u64, texts: &[String]) -> DidDocument {
        use crate::did::{MataAttestation, ServiceEndpoint};
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let text = |n: u64| texts[(n % texts.len() as u64) as usize].clone();
        let times = [
            DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            DateTime::<Utc>::from_timestamp(1_700_000_000, 123_000_000).unwrap(),
            DateTime::<Utc>::from_timestamp(1_700_000_001, 456_789).unwrap(),
            DateTime::<Utc>::from_timestamp(1_700_000_002, 1).unwrap(),
            // A leap second (nanoseconds past one billion).
            DateTime::<Utc>::from_timestamp(1_483_228_799, 1_500_000_000).unwrap(),
            DateTime::<Utc>::from_timestamp(-62_135_596_800, 0).unwrap(),
            DateTime::<Utc>::from_timestamp(253_402_300_799, 999_999_999).unwrap(),
        ];
        let versions = [0u32, 1, 2, 9, 10, 99, 1_000_000, u32::MAX - 1, u32::MAX];
        let n_vm = (next() % 4) as usize;
        let verification_method = (0..n_vm)
            .map(|_| {
                let r = next();
                VerificationMethod {
                    id: text(next()),
                    type_: text(next()),
                    public_key_jwk: JwkPublicKey { kty: text(next()), crv: text(next()), x: text(next()), y: text(next()) },
                    purpose: (0..(r % 4)).map(|_| text(next())).collect(),
                    scope: if r & 0x10 != 0 { Some(text(next())) } else { None },
                    expires: if r & 0x20 != 0 { Some(times[(next() % times.len() as u64) as usize]) } else { None },
                }
            })
            .collect();
        let service = (0..(next() % 3))
            .map(|_| ServiceEndpoint { id: text(next()), type_: text(next()), service_endpoint: text(next()) })
            .collect();
        let updated = times[(next() % times.len() as u64) as usize];
        let with_extras = next() & 1 == 1;
        DidDocument {
            id: text(next()),
            controller: text(next()),
            version: versions[(next() % versions.len() as u64) as usize],
            updated,
            pki_version: versions[(next() % versions.len() as u64) as usize],
            verification_method,
            service,
            proof: with_extras.then(|| DidProof { type_: text(1), verification_method: text(2), signature: text(3) }),
            mata_attestation: with_extras.then(|| MataAttestation {
                issuer: text(4),
                issued: updated,
                expires: updated,
                kid: text(5),
                signature: text(6),
            }),
        }
    }

    #[test]
    fn the_direct_writer_is_byte_identical_to_serde_jcs() {
        let texts = awkward_strings();
        let mut shapes = std::collections::HashSet::new();
        for seed in 0..6_000u64 {
            let doc = generated_doc(seed, &texts);
            shapes.insert((doc.verification_method.len(), doc.service.len()));
            let want = jcs_unsigned(&doc).unwrap();
            let mut got = Vec::new();
            write_unsigned(&doc, &mut got).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(&want),
                "seed {seed}"
            );
            assert_eq!(got, want, "seed {seed}");
            assert_eq!(canonicalize_for_signing_unsigned(&doc).unwrap(), want);
        }
        // Every method count 0..=3 and service count 0..=2 was generated.
        assert_eq!(shapes.len(), 12, "{shapes:?}");
        // The fixtures, too.
        for with_proof in [false, true] {
            let doc = fixture_doc(with_proof);
            let mut got = Vec::new();
            write_unsigned(&doc, &mut got).unwrap();
            assert_eq!(got, jcs_unsigned(&doc).unwrap());
        }
    }

    #[test]
    fn signing_form_strips_proof() {
        let signed = canonicalize_for_signing_unsigned(&fixture_doc(true)).unwrap();
        let unsigned = canonicalize_for_signing_unsigned(&fixture_doc(false)).unwrap();
        assert_eq!(
            signed, unsigned,
            "presence/absence of proof must not change signing bytes"
        );
    }

    #[test]
    fn signing_form_omits_proof_field() {
        let bytes = canonicalize_for_signing_unsigned(&fixture_doc(true)).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(!s.contains("proof"), "proof must be stripped: {}", s);
        assert!(
            !s.contains("mataAttestation"),
            "mataAttestation must be stripped: {}",
            s
        );
    }

    #[test]
    fn canonical_output_has_sorted_keys() {
        let bytes = canonicalize_for_signing_unsigned(&fixture_doc(false)).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        // RFC 8785 sorts object keys lexicographically (UTF-16 code-unit
        // order). For our top-level fields the alphabetical order is:
        // controller, id, pkiVersion, updated, verificationMethod, version.
        // Find positions and confirm ordering.
        let pos = |needle: &str| s.find(&format!("\"{needle}\"")).expect("field present");
        let p_controller = pos("controller");
        let p_id = pos("id");
        let p_pki = pos("pkiVersion");
        let p_updated = pos("updated");
        let p_vm = pos("verificationMethod");
        let p_version = pos("version");
        assert!(
            p_controller < p_id
                && p_id < p_pki
                && p_pki < p_updated
                && p_updated < p_vm
                && p_vm < p_version,
            "JCS keys not sorted lexicographically: {}",
            s
        );
    }

    #[test]
    fn full_form_includes_proof_when_present() {
        let bytes = canonicalize_full(&fixture_doc(true)).unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("proof"));
        assert!(s.contains("test-signature-base64url"));
    }

    #[test]
    fn deterministic_across_calls() {
        let a = canonicalize_for_signing_unsigned(&fixture_doc(false)).unwrap();
        let b = canonicalize_for_signing_unsigned(&fixture_doc(false)).unwrap();
        assert_eq!(a, b);
    }
}
