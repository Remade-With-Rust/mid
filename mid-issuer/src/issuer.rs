//! The main `build_mid_jwt` orchestrator.
//!
//! Per ADR 0005 Decision 1, this function:
//!
//! 1. Validates the [`IdentitySnapshot`] is internally consistent (signer's
//!    VM is in head roster, DIDs match).
//! 2. Validates all `required` claims in the request are present in the
//!    approved-claims map.
//! 3. Assembles the [`crate::MidJwtPayload`] from the snapshot + request.
//! 4. JSON-serializes the payload.
//! 5. Hands off to [`crate::jws::build_jws_compact`] for ES256 signing.
//!
//! ## Determinism
//!
//! Given the same inputs (including `iat` — which is the only
//! caller-supplied wall-clock value), this function produces a
//! byte-identical JWT. `BTreeMap` for the claims map and `serde_json`'s
//! stable struct ordering give us deterministic JSON. Round-trip tests in
//! `tests/` lean on this.

use crate::error::MidIssuerError;
use crate::jws::build_jws_compact;
use crate::types::{IdentitySnapshot, MidJwtPayloadRef, RpRequest, VerificationMethod};
use kms_client::DeviceSigner;

/// Default token lifetime — 1 hour. RPs that want longer-lived sessions
/// handle their own session-cookie issuance after first verify; mID
/// short-lifetime is the v1 stance.
const DEFAULT_TOKEN_LIFETIME_SECS: u64 = 3600;

/// Build a signed mID JWT.
///
/// `iat` is supplied by the caller (the wallet reads the wall clock once,
/// passes it in) so this function stays pure-functional and testable. `exp`
/// is computed as `iat + DEFAULT_TOKEN_LIFETIME_SECS`.
///
/// The caller is responsible for:
///
/// - Filtering [`IdentitySnapshot::approved_claims`] to only the keys the
///   user actually consented to disclose (no over-disclosure).
/// - Confirming `request.rp_origin` matches the actual calling page's
///   origin (the extension does this via `sender.tab.url`; the native app
///   does this via the verified Universal Link / App Link payload).
/// - Providing a `signer` whose `device_id` corresponds to
///   `snapshot.current_verification_method`.
///
/// Returns the JWS compact-form token string ready to deliver to the RP
/// page (via `postMessage` for the extension, OS callback URL for the
/// native app).
pub fn build_mid_jwt(
    request: &RpRequest,
    snapshot: &IdentitySnapshot,
    signer: &dyn DeviceSigner,
    iat: u64,
) -> Result<String, MidIssuerError> {
    // ─── Validate the snapshot is internally consistent ───────────────────

    if snapshot.current_verification_method.controller != snapshot.did {
        return Err(MidIssuerError::DidVmMismatch {
            snapshot_did: snapshot.did.clone(),
            vm_controller: snapshot.current_verification_method.controller.clone(),
        });
    }

    // The whole method, key included, as mid-verify checks it: a rostered id
    // with another key, type or controller is refused by every relying party.
    if !head_roster_verification_methods(snapshot)
        .iter()
        .any(|vm| snapshot.current_verification_method.is_method(vm))
    {
        return Err(MidIssuerError::SignerNotInHeadRoster(
            snapshot.current_verification_method.id.clone(),
        ));
    }

    // ─── Validate required claims are present ────────────────────────────

    for required in &request.claims.required {
        if !snapshot.approved_claims.contains_key(required) {
            return Err(MidIssuerError::RequiredClaimMissing(required.clone()));
        }
    }

    // ─── Compute exp ─────────────────────────────────────────────────────

    let exp = iat
        .checked_add(DEFAULT_TOKEN_LIFETIME_SECS)
        .ok_or(MidIssuerError::InvalidTokenLifetime {
            iat,
            exp: u64::MAX,
        })?;
    if exp <= iat {
        // Unreachable given the checked_add above, but defense in depth.
        return Err(MidIssuerError::InvalidTokenLifetime { iat, exp });
    }

    // ─── Assemble the payload ────────────────────────────────────────────

    let payload_json = serialize_payload(request, snapshot, iat, exp)?;

    // ─── Sign and return ─────────────────────────────────────────────────

    build_jws_compact(&payload_json, signer)
}

/// Serialise the payload for `request` and `snapshot`.
///
/// Writes a borrowed view of the snapshot rather than an owned
/// [`crate::MidJwtPayload`], which would deep-clone the claims, the genesis roster
/// and every chain entry only to drop them after serialising. The bytes are
/// the same: see the `borrowed_payload_bytes_equal_owned_payload_bytes` test.
fn serialize_payload(
    request: &RpRequest,
    snapshot: &IdentitySnapshot,
    iat: u64,
    exp: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let payload = MidJwtPayloadRef {
        iss: &snapshot.did,
        sub: &snapshot.did,
        aud: &request.rp_origin,
        iat,
        exp,
        nonce: &request.nonce,
        claims: &snapshot.approved_claims,
        embedded_genesis_roster: &snapshot.genesis_roster,
        embedded_roster_chain: &snapshot.roster_chain,
        embedded_verification_method: &snapshot.current_verification_method,
    };
    serde_json::to_vec(&payload)
}

/// Return the verification methods in the head roster of the chain.
/// If the chain is empty, the head is the genesis roster.
///
/// Borrowed rather than collected into cloned ids: the only caller asks a
/// yes/no membership question, so copying every id would be thrown away.
fn head_roster_verification_methods(snapshot: &IdentitySnapshot) -> &[VerificationMethod] {
    match snapshot.roster_chain.last() {
        Some(head) => &head.verification_methods,
        None => &snapshot.genesis_roster.verification_methods,
    }
}

// ─── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AttestedBy, ClaimRequest, ClaimValue, EmbeddedGenesisRoster, EmbeddedRosterChainEntry,
        EmbeddedVerificationMethod, MidJwtPayload, VerificationMethod,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use kms_client::InMemoryDeviceSigner;
    use p256::ecdsa::SigningKey;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    /// Deterministic test signer (see jws::tests::make_test_signer).
    fn make_test_signer(device_id: &str) -> InMemoryDeviceSigner {
        let mut hasher = Sha256::new();
        hasher.update(device_id.as_bytes());
        hasher.update(b"-mid-issuer-test-seed");
        let seed: [u8; 32] = hasher.finalize().into();
        let signing_key = SigningKey::from_bytes(&seed.into()).expect("non-zero test seed");
        InMemoryDeviceSigner::new(device_id, signing_key)
    }

    fn fixture_snapshot(device_id: &str) -> IdentitySnapshot {
        let did = "did:mata:abc123".to_string();
        let vm_id = format!("{did}#{device_id}");
        let vm = EmbeddedVerificationMethod {
            id: vm_id.clone(),
            vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
            controller: did.clone(),
            public_key_multibase: "z6MkFake".into(),
        };
        IdentitySnapshot {
            did: did.clone(),
            genesis_roster: EmbeddedGenesisRoster {
                version: 1,
                did: did.clone(),
                verification_methods: vec![VerificationMethod {
                    id: vm_id.clone(),
                    vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
                    controller: did,
                    public_key_multibase: "z6MkFake".into(),
                }],
                signed_at: 1_700_000_000,
                self_signed_by_genesis_key: "AAAA".into(),
            },
            roster_chain: vec![],
            current_verification_method: vm,
            approved_claims: BTreeMap::new(),
        }
    }

    fn fixture_request(required: Vec<&str>) -> RpRequest {
        RpRequest {
            rp_origin: "https://acme.com".into(),
            nonce: "nonce-abc".into(),
            claims: ClaimRequest {
                required: required.into_iter().map(String::from).collect(),
                optional: vec![],
                custom: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn happy_path_produces_three_segment_jws() {
        let signer = make_test_signer("dev-laptop");
        let mut snapshot = fixture_snapshot("dev-laptop");
        snapshot.approved_claims.insert(
            "did".into(),
            ClaimValue {
                value: serde_json::Value::String(snapshot.did.clone()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: None,
                formula_version: None,
            },
        );
        let request = fixture_request(vec!["did"]);

        let jwt = build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).unwrap();
        assert_eq!(jwt.matches('.').count(), 2);
    }

    #[test]
    fn missing_required_claim_errors() {
        let signer = make_test_signer("dev-laptop");
        let snapshot = fixture_snapshot("dev-laptop");
        let request = fixture_request(vec!["did"]); // required but approved_claims is empty

        match build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000) {
            Err(MidIssuerError::RequiredClaimMissing(c)) => assert_eq!(c, "did"),
            other => panic!("expected RequiredClaimMissing, got {other:?}"),
        }
    }

    #[test]
    fn signer_not_in_head_roster_errors() {
        let signer = make_test_signer("dev-laptop");
        // Snapshot's VM is "dev-laptop" — but we'll mutate it to claim a
        // different device that isn't in the genesis roster.
        let mut snapshot = fixture_snapshot("dev-laptop");
        snapshot.current_verification_method.id = "did:mata:abc123#some-revoked-device".into();
        let mut request = fixture_request(vec!["did"]);
        request.claims.required = vec![]; // skip required-claim check to isolate this failure

        match build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000) {
            Err(MidIssuerError::SignerNotInHeadRoster(id)) => {
                assert_eq!(id, "did:mata:abc123#some-revoked-device")
            }
            other => panic!("expected SignerNotInHeadRoster, got {other:?}"),
        }
    }

    /// mid-verify accepts a token only when its whole signing method (id,
    /// type, controller, key) is in the head roster. A rostered id with
    /// another key (a rekeyed device, a stale vault), another type, or a head
    /// method of another controller must not be minted: every RP refuses it.
    #[test]
    fn a_rostered_id_with_another_method_is_not_minted() {
        let signer = make_test_signer("dev-laptop");
        let request = fixture_request(vec![]);
        assert!(build_mid_jwt(&request, &fixture_snapshot("dev-laptop"), &signer, 1_716_700_000).is_ok());
        let changes: [fn(&mut IdentitySnapshot); 3] = [
            |s| s.current_verification_method.public_key_multibase = "z6MkOther".into(),
            |s| s.current_verification_method.vm_type = "JsonWebKey2020".into(),
            |s| s.genesis_roster.verification_methods[0].controller = "did:mata:other".into(),
        ];
        for change in changes {
            let mut snapshot = fixture_snapshot("dev-laptop");
            change(&mut snapshot);
            match build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000) {
                Err(MidIssuerError::SignerNotInHeadRoster(id)) => {
                    assert_eq!(id, "did:mata:abc123#dev-laptop")
                }
                other => panic!("expected SignerNotInHeadRoster, got {other:?}"),
            }
        }
    }

    #[test]
    fn did_vm_mismatch_errors() {
        let signer = make_test_signer("dev-laptop");
        let mut snapshot = fixture_snapshot("dev-laptop");
        snapshot.current_verification_method.controller = "did:mata:different".into();
        let request = fixture_request(vec![]);

        match build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000) {
            Err(MidIssuerError::DidVmMismatch { .. }) => {}
            other => panic!("expected DidVmMismatch, got {other:?}"),
        }
    }

    #[test]
    fn jwt_payload_segment_decodes_to_expected_claims() {
        let signer = make_test_signer("dev-laptop");
        let mut snapshot = fixture_snapshot("dev-laptop");
        snapshot.approved_claims.insert(
            "did".into(),
            ClaimValue {
                value: serde_json::Value::String(snapshot.did.clone()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: None,
                formula_version: None,
            },
        );
        let request = fixture_request(vec!["did"]);

        let jwt = build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).unwrap();
        let payload_segment = jwt.split('.').nth(1).unwrap();
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_segment).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();

        assert_eq!(payload["iss"], "did:mata:abc123");
        assert_eq!(payload["sub"], "did:mata:abc123");
        assert_eq!(payload["aud"], "https://acme.com");
        assert_eq!(payload["iat"], 1_716_700_000);
        assert_eq!(payload["exp"], 1_716_700_000 + DEFAULT_TOKEN_LIFETIME_SECS);
        assert_eq!(payload["nonce"], "nonce-abc");
        assert_eq!(payload["claims"]["did"]["attested_by"], "self");
    }

    #[test]
    fn determinism_same_iat_produces_byte_identical_jwt() {
        // ECDSA is non-deterministic by default (random k), so signatures
        // CAN differ across calls — but the unsigned segments (header,
        // payload) MUST be byte-identical for the same inputs. This is the
        // property we lean on for snapshot tests.
        let signer = make_test_signer("dev-laptop");
        let mut snapshot = fixture_snapshot("dev-laptop");
        snapshot.approved_claims.insert(
            "did".into(),
            ClaimValue {
                value: serde_json::Value::String(snapshot.did.clone()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: None,
                formula_version: None,
            },
        );
        let request = fixture_request(vec!["did"]);

        let jwt_a = build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).unwrap();
        let jwt_b = build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).unwrap();

        // First two segments (header and payload) MUST match — they're pure
        // functions of the inputs.
        let (head_a, _sig_a): (Vec<&str>, &str) = {
            let mut parts: Vec<&str> = jwt_a.split('.').collect();
            let sig = parts.pop().unwrap();
            (parts, sig)
        };
        let (head_b, _sig_b): (Vec<&str>, &str) = {
            let mut parts: Vec<&str> = jwt_b.split('.').collect();
            let sig = parts.pop().unwrap();
            (parts, sig)
        };
        assert_eq!(head_a, head_b, "header + payload segments must be byte-identical");
    }
    /// The payload as minting built it before the borrowed view: an owned
    /// [`MidJwtPayload`] cloned out of the snapshot. Kept as the oracle.
    fn owned_payload_json(
        request: &RpRequest,
        snapshot: &IdentitySnapshot,
        iat: u64,
        exp: u64,
    ) -> Vec<u8> {
        let payload = MidJwtPayload {
            iss: snapshot.did.clone(),
            sub: snapshot.did.clone(),
            aud: request.rp_origin.clone(),
            iat,
            exp,
            nonce: request.nonce.clone(),
            claims: snapshot.approved_claims.clone(),
            embedded_genesis_roster: snapshot.genesis_roster.clone(),
            embedded_roster_chain: snapshot.roster_chain.clone(),
            embedded_verification_method: snapshot.current_verification_method.clone(),
        };
        serde_json::to_vec(&payload).unwrap()
    }

    fn chain_vm(did: &str, device_id: &str, key: &str) -> VerificationMethod {
        VerificationMethod {
            id: format!("{did}#{device_id}"),
            vm_type: "EcdsaSecp256r1VerificationKey2019".into(),
            controller: did.into(),
            public_key_multibase: key.into(),
        }
    }

    /// Snapshots covering every field shape: no claims, claims with and
    /// without the optional provenance fields and with nested JSON values,
    /// an empty chain, a chain of several entries, and strings that need
    /// JSON escaping.
    fn oracle_snapshots() -> Vec<IdentitySnapshot> {
        let mut out = Vec::new();

        out.push(fixture_snapshot("dev-laptop"));

        let mut with_claims = fixture_snapshot("dev-phone");
        with_claims.approved_claims.insert(
            "did".into(),
            ClaimValue {
                value: serde_json::Value::String(with_claims.did.clone()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: None,
                formula_version: None,
            },
        );
        with_claims.approved_claims.insert(
            "email".into(),
            ClaimValue {
                value: serde_json::Value::String("tim\"quoted\"@example.com\n".into()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: Some(true),
                computed_at: None,
                formula_version: None,
            },
        );
        with_claims.approved_claims.insert(
            "level".into(),
            ClaimValue {
                value: serde_json::json!({"score": 7, "tiers": [1, 2.5, null, true], "z": {"a": "b"}}),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: Some(false),
                computed_at: Some(1_716_000_000),
                formula_version: Some("v3".into()),
            },
        );
        out.push(with_claims);

        let did = "did:mata:abc123";
        let mut chained = fixture_snapshot("dev-tablet");
        chained.roster_chain = vec![
            EmbeddedRosterChainEntry {
                version: 2,
                did: did.into(),
                verification_methods: vec![
                    chain_vm(did, "dev-laptop", "z6MkA"),
                    chain_vm(did, "dev-tablet", "z6MkFake"),
                ],
                signed_at: 1_700_000_100,
                signed_by_signer_in_prior_roster: "c2lnLTI".into(),
                signer_kid: format!("{did}#dev-laptop"),
            },
            EmbeddedRosterChainEntry {
                version: 3,
                did: did.into(),
                verification_methods: vec![chain_vm(did, "dev-tablet", "z6MkFake")],
                signed_at: 1_700_000_200,
                signed_by_signer_in_prior_roster: "c2lnLTM".into(),
                signer_kid: format!("{did}#dev-tablet"),
            },
        ];
        chained.approved_claims.insert(
            "name \u{e9}\u{1F600}".into(),
            ClaimValue {
                value: serde_json::Value::String("\u{0}\u{1f}\t</script>".into()),
                attested_by: AttestedBy::SelfAttested,
                verified_at_signup: None,
                computed_at: Some(0),
                formula_version: None,
            },
        );
        out.push(chained);

        out
    }

    #[test]
    fn borrowed_payload_bytes_equal_owned_payload_bytes() {
        let requests = [
            fixture_request(vec![]),
            RpRequest {
                rp_origin: "https://rp.example:8443".into(),
                nonce: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                claims: ClaimRequest {
                    required: vec![],
                    optional: vec![],
                    custom: BTreeMap::new(),
                },
            },
        ];
        for snapshot in oracle_snapshots() {
            for request in &requests {
                for (iat, exp) in [(0, 3600), (1_716_700_000, 1_716_703_600), (u64::MAX - 1, u64::MAX)] {
                    assert_eq!(
                        serialize_payload(request, &snapshot, iat, exp).unwrap(),
                        owned_payload_json(request, &snapshot, iat, exp),
                        "borrowed and owned payloads must serialise to the same bytes"
                    );
                }
            }
        }
    }

    #[test]
    fn minted_payload_segment_equals_owned_payload_encoding() {
        let request = fixture_request(vec![]);
        for snapshot in oracle_snapshots() {
            let device_id = snapshot
                .current_verification_method
                .id
                .rsplit('#')
                .next()
                .unwrap()
                .to_string();
            let signer = make_test_signer(&device_id);
            let iat = 1_716_700_000;
            let jwt = match build_mid_jwt(&request, &snapshot, &signer, iat) {
                Ok(jwt) => jwt,
                // The chained snapshot's head roster lists dev-tablet only,
                // and its current method is dev-tablet, so every snapshot
                // here mints; a refusal would be a fixture bug.
                Err(e) => panic!("fixture snapshot must mint: {e:?}"),
            };
            let payload_segment = jwt.split('.').nth(1).unwrap();
            let expected = URL_SAFE_NO_PAD.encode(owned_payload_json(
                &request,
                &snapshot,
                iat,
                iat + DEFAULT_TOKEN_LIFETIME_SECS,
            ));
            assert_eq!(payload_segment, expected);
        }
    }
    #[test]
    fn head_roster_check_uses_the_chain_head_not_earlier_rosters() {
        let signer = make_test_signer("dev-laptop");
        let request = fixture_request(vec![]);
        // The chained snapshot: genesis lists dev-tablet, entry 2 lists
        // dev-laptop and dev-tablet, the head (entry 3) lists dev-tablet.
        let mut snapshot = oracle_snapshots().remove(2);
        assert!(build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).is_ok());

        // dev-laptop was rostered in entry 2 but dropped from the head. Its whole method
        // (key included) is the one entry 2 lists, so only the head rule can refuse it.
        snapshot.current_verification_method.id = "did:mata:abc123#dev-laptop".into();
        snapshot.current_verification_method.public_key_multibase = "z6MkA".into();
        match build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000) {
            Err(MidIssuerError::SignerNotInHeadRoster(id)) => {
                assert_eq!(id, "did:mata:abc123#dev-laptop")
            }
            other => panic!("expected SignerNotInHeadRoster, got {other:?}"),
        }

        // With the chain gone, the genesis roster is the head again.
        snapshot.roster_chain.clear();
        snapshot.current_verification_method.id = "did:mata:abc123#dev-tablet".into();
        snapshot.current_verification_method.public_key_multibase = "z6MkFake".into();
        assert!(build_mid_jwt(&request, &snapshot, &signer, 1_716_700_000).is_ok());
    }
}
