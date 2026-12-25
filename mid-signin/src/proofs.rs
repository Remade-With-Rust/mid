//! ADR 0017, the relying party's side of roster proofs: the wallet sends only
//! the token proof (it must fit a URL fragment); the RP fetches the roster
//! proofs it lacks from the registry's proof store and verifies everything
//! itself. The store is not trusted: a wrong or missing proof simply fails.

use std::future::Future;
use std::pin::Pin;

use mid_verify::{PqRosterProof, PqRosterProofs};

use crate::anchor::AnchorStore;
use crate::error::RpError;

/// Where an RP fetches published roster proofs from (the registry's
/// `POST /v1/mid-proofs/get`, or a test double).
pub trait PqProofSource: Send + Sync {
    /// The published proofs for `did` above `after_version`, ascending.
    fn proofs_above<'a>(
        &'a self,
        did: &'a str,
        after_version: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PqRosterProof>, String>> + Send + 'a>>;
}

/// Complete the wallet's side-car before verification.
///
/// - No side-car, or one that already carries roster proofs: returned as is.
/// - A token-only side-car: the roster proofs above this RP's mark are fetched
///   and merged in (above 0 for a DID it has not recorded as bound).
/// - The fetch fails: for a DID this RP recorded as bound, the sign-in fails
///   closed (the proofs are required); for any other DID the side-car is
///   dropped and the sign-in proceeds unproven, as before the binding, with
///   nothing recorded.
pub async fn complete_pq_proofs(
    source: Option<&dyn PqProofSource>,
    anchors: &dyn AnchorStore,
    jwt: &str,
    sent: Option<PqRosterProofs>,
) -> Result<Option<PqRosterProofs>, RpError> {
    let Some(mut sent) = sent else {
        return Ok(None);
    };
    if !sent.proofs.is_empty() {
        return Ok(Some(sent));
    }
    let did = crate::auth::peek_issuer(jwt)?;
    if sent.did != did {
        // The verifier refuses a side-car for another DID; let it say so.
        return Ok(Some(sent));
    }
    let anchor = anchors.pq_anchor(&did)?;
    let after = match (anchor.bound_at, anchor.verified_through) {
        (Some(bound_at), Some(through)) if through >= bound_at => through,
        _ => 0,
    };
    let Some(source) = source else {
        return Ok(anchor.bound_at.is_some().then_some(sent));
    };
    match source.proofs_above(&did, after).await {
        Ok(proofs) => {
            sent.proofs = proofs;
            Ok(Some(sent))
        }
        Err(e) if anchor.bound_at.is_some() => Err(RpError::Store(format!("post-quantum proof store: {e}"))),
        Err(_) => Ok(None),
    }
}

/// [`PqProofSource`] over the MATA registry's proof store. The caller supplies
/// the HTTP client, so the RP's own TLS setup (the post-quantum provider)
/// applies.
#[cfg(feature = "registry-proofs")]
pub struct RegistryProofSource {
    base_url: String,
    client: reqwest::Client,
}

#[cfg(feature = "registry-proofs")]
impl RegistryProofSource {
    /// `base_url` is the registry's origin, e.g. `https://registry.mata.network`.
    pub fn new(base_url: impl Into<String>, client: reqwest::Client) -> Self {
        Self { base_url: base_url.into().trim_end_matches('/').to_string(), client }
    }
}

#[cfg(feature = "registry-proofs")]
impl PqProofSource for RegistryProofSource {
    fn proofs_above<'a>(
        &'a self,
        did: &'a str,
        after_version: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PqRosterProof>, String>> + Send + 'a>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(format!("{}/v1/mid-proofs/get", self.base_url))
                .json(&serde_json::json!({ "did": did, "after_version": after_version }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            let doc: PqRosterProofs = resp.json().await.map_err(|e| e.to_string())?;
            if doc.did != did {
                return Err("the store answered for another DID".into());
            }
            Ok(doc.proofs)
        })
    }
}
