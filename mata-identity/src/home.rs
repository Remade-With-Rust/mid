//! The Home key — what a paired Home Computer holds instead of the vault key
//! (ADR 0012).
//!
//! Since ADR 0011 the vault key is the seed of the owner's identity: `#root`,
//! the DID, `#encryption` and every company key derive from it. A box that held
//! it could sign as its owner. The box is therefore sent a key derived one way
//! from the vault key, and derives everything it reads from that, one purpose
//! per use.
//!
//! ## Contract — frozen; the vectors below are the test of record
//!
//! - `home = HKDF-SHA256(salt = "MATA-PKI-v1", ikm = vault_key,
//!   info = "MATA-PKI-v1/home/v1")` via [`derive_subordinate_key`].
//! - Each box key is `derive_subordinate_key(home, purpose)` with the purposes
//!   [`PURPOSE_HOME_FILES`], [`PURPOSE_HOME_INDEX`] and
//!   [`PURPOSE_HOME_BUSINESS`].
//!
//! Devices derive the Home key on demand and never store it. Nothing here can
//! reach an identity key: HKDF is one-way, and no identity purpose is ever
//! derived from the Home key.

use zeroize::Zeroizing;

use crate::{derive_subordinate_key, IdentityError};

/// HKDF purpose of the Home key itself, applied to the vault key.
pub const PURPOSE_HOME: &str = "home/v1";

/// Purpose, under the Home key, of the key that wraps every stored file's DEK.
pub const PURPOSE_HOME_FILES: &str = "home/files/v1";

/// Purpose, under the Home key, of the key that seals the `HomeFiles`
/// manifests and `FolderShares` grants the box publishes to sync.
pub const PURPOSE_HOME_INDEX: &str = "home/index/v1";

/// Purpose, under the Home key, of the key that wraps every business row's
/// DEK. Derived by the owner's devices too, since they write those rows.
pub const PURPOSE_HOME_BUSINESS: &str = "home/business/v1";

/// A 32-byte key that is wiped when dropped.
pub type SecretKey32 = Zeroizing<[u8; 32]>;

/// Derive the Home key from the vault key. Errors only on an empty vault key.
pub fn derive_home_key(vault_key: &[u8]) -> Result<SecretKey32, IdentityError> {
    if vault_key.is_empty() {
        return Err(IdentityError::KeyGenFailed(
            "cannot derive a Home key from an empty vault key".to_string(),
        ));
    }
    Ok(Zeroizing::new(derive_subordinate_key(vault_key, PURPOSE_HOME)))
}

/// The keys a box derives from its Home key.
pub struct HomeKeys {
    /// Wraps file DEKs.
    pub files: SecretKey32,
    /// Seals `HomeFiles` manifests and `FolderShares` grants.
    pub index: SecretKey32,
    /// Wraps business row DEKs.
    pub business: SecretKey32,
}

impl HomeKeys {
    /// Derive every box key from the Home key.
    pub fn from_home_key(home_key: &[u8; 32]) -> Self {
        // One Extract for the three purposes (each was a full HKDF under the
        // same key); the vectors below pin the outputs.
        let hk = crate::hkdf::extract(home_key);
        Self {
            files: Zeroizing::new(crate::hkdf::expand(&hk, PURPOSE_HOME_FILES)),
            index: Zeroizing::new(crate::hkdf::expand(&hk, PURPOSE_HOME_INDEX)),
            business: Zeroizing::new(crate::hkdf::expand(&hk, PURPOSE_HOME_BUSINESS)),
        }
    }
}

/// The business key, straight from the vault key: what an owner's device seals
/// business rows under so that its box can read them.
pub fn derive_business_key(vault_key: &[u8]) -> Result<SecretKey32, IdentityError> {
    let home = derive_home_key(vault_key)?;
    Ok(Zeroizing::new(derive_subordinate_key(&*home, PURPOSE_HOME_BUSINESS)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::PURPOSE_ROOT_SIGNING;
    use crate::PURPOSE_ENCRYPTION;

    const VAULT: [u8; 32] = [0x42; 32];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Computed by an independent HKDF-SHA256 (Python `hmac`), not by this code.
    #[test]
    fn vectors_match_an_independent_hkdf() {
        let home = derive_home_key(&VAULT).unwrap();
        assert_eq!(hex(&*home), "e962bd178d8201f141f1c2e0008c3b5392a91bc9f700fb80c4ab52c74da96a18");
        let keys = HomeKeys::from_home_key(&home);
        assert_eq!(hex(&*keys.files), "8a79b2382d086d23c3e0bcecb60aa39d321689d7bc7fbdd2453f1f5f97c05161");
        assert_eq!(hex(&*keys.index), "42d23431f08d4673ecd58fbdb1ce8ff38ca622ead59fa3020f86870377ff14a2");
        assert_eq!(hex(&*keys.business), "73d8ff1071273f7b6c078e8974d0e00c764a0f69452f475e083872cfe9ead7c1");
        assert_eq!(*derive_business_key(&VAULT).unwrap(), *keys.business);
    }

    #[test]
    fn home_keys_are_distinct_from_each_other_and_from_identity_keys() {
        let home = derive_home_key(&VAULT).unwrap();
        let keys = HomeKeys::from_home_key(&home);
        let all = [
            *home,
            *keys.files,
            *keys.index,
            *keys.business,
            derive_subordinate_key(&VAULT, PURPOSE_ROOT_SIGNING),
            derive_subordinate_key(&VAULT, PURPOSE_ENCRYPTION),
            VAULT,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "keys {i} and {j} collide");
            }
        }
    }

    #[test]
    fn empty_vault_key_is_refused() {
        assert!(derive_home_key(&[]).is_err());
        assert!(derive_business_key(&[]).is_err());
    }
}
