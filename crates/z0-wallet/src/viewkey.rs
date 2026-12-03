//! View keys and watch-only wallets.
//!
//! A view key lets a wallet see funds without being able to spend them. It never contains the
//! ML-DSA-87 signing key, so nothing derived from it can authorize a payment: every spend needs
//! a signature by the owner key whose binding is inside each note's commitment.
//!
//! Two levels (`level` in the file):
//!
//! 1. `incoming`: the ML-KEM-1024 decapsulation seed and the list of the wallet's addresses
//!    (primary and subaddresses, public capabilities). It trial-decrypts payment outputs and
//!    finds reward notes, so it shows every incoming payment (amount, address, height) and the
//!    wallet's own change outputs. It cannot compute nullifiers, so it does not see when a note
//!    is spent, and its balance is an upper bound. It cannot derive new subaddresses.
//! 2. `full`: additionally the primary nullifier secret and the ML-DSA-87 public key. It also
//!    derives every note's nullifier (spends become visible, the balance is exact) and can
//!    derive new subaddresses, so an exchange's deposit server can hand out addresses while the
//!    signing key stays offline.
//!
//! File (`z0-view-key` JSON, written mode 0600; it is a secret, treat it like a backup):
//!
//! ```text
//! { "format": "z0-view-key", "version": 1, "network", "level": "incoming" | "full",
//!   "kem_seed": hex64, "nullifier_secret": hex32 (full only), "owner_public_key": hex (full only),
//!   "primary": hex capability, "addresses": [{index, label, capability}] }
//! ```

use serde::{Deserialize, Serialize};
use z0_crypto::{RecipientKey, RECIPIENT_SEED_BYTES};
use z0_relation::{NullifierSecret, RecipientCapability, WalletKeys};
use zeroize::{Zeroize, Zeroizing};

use crate::subaddress::{self, AddressEntry, Ident, ViewSet};
use crate::{chain_id_for_network, Wallet, WalletError};

const FORMAT: &str = "z0-view-key";
const VERSION: u32 = 1;

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::Format(m.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViewLevel {
    Incoming,
    Full,
}

/// The secret part of a watch-only wallet, kept in its encrypted payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchKeys {
    pub level: ViewLevel,
    kem_seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nullifier_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_public_key: Option<String>,
}

impl std::fmt::Debug for WatchKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchKeys").field("level", &self.level).finish_non_exhaustive()
    }
}

impl Drop for WatchKeys {
    fn drop(&mut self) {
        self.kem_seed.zeroize();
        if let Some(n) = &mut self.nullifier_secret {
            n.zeroize();
        }
    }
}

impl WatchKeys {
    fn kem(&self) -> Result<RecipientKey, WalletError> {
        let mut seed = Zeroizing::new([0u8; RECIPIENT_SEED_BYTES]);
        hex::decode_to_slice(&self.kem_seed, seed.as_mut_slice()).map_err(|_| bad("view key: kem_seed"))?;
        RecipientKey::from_backup_seed(seed).map_err(|e| WalletError::Keys(format!("view key: {e:?}")))
    }

    fn nullifier(&self) -> Result<Option<NullifierSecret>, WalletError> {
        match &self.nullifier_secret {
            None => Ok(None),
            Some(h) => {
                let mut b = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(h, b.as_mut_slice()).map_err(|_| bad("view key: nullifier_secret"))?;
                Ok(Some(NullifierSecret::from_backup(b)))
            }
        }
    }

    /// The subaddress tag key of a note version 3 wallet (either level: it comes from the KEM
    /// seed).
    pub fn tag_key(&self) -> Result<subaddress::TagKey, WalletError> {
        let mut seed = Zeroizing::new([0u8; RECIPIENT_SEED_BYTES]);
        hex::decode_to_slice(&self.kem_seed, seed.as_mut_slice()).map_err(|_| bad("view key: kem_seed"))?;
        Ok(subaddress::TagKey::from_kem_seed(seed.as_slice()))
    }

    /// Derive subaddress `index` (full view keys only).
    pub fn derive_capability(&self, chain: [u8; 32], index: u32) -> Result<RecipientCapability, WalletError> {
        let (Some(nf), Some(owner)) = (self.nullifier()?, &self.owner_public_key) else {
            return Err(WalletError::Keys("an incoming-only view key cannot derive new addresses".into()));
        };
        let owner = hex::decode(owner).map_err(|_| bad("view key: owner_public_key"))?;
        subaddress::capability(chain, &owner, &self.kem()?.public_key(), &nf, index)
    }
}

/// A view key file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewKey {
    pub format: String,
    pub version: u32,
    pub network: String,
    pub level: ViewLevel,
    kem_seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nullifier_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_public_key: Option<String>,
    primary: String,
    #[serde(default)]
    pub addresses: Vec<AddressEntry>,
}

impl Drop for ViewKey {
    fn drop(&mut self) {
        self.kem_seed.zeroize();
        if let Some(n) = &mut self.nullifier_secret {
            n.zeroize();
        }
    }
}

impl ViewKey {
    /// Export from the unsealed spending keys of a full wallet.
    pub fn from_wallet(wallet: &Wallet, keys: &WalletKeys, level: ViewLevel) -> Result<Self, WalletError> {
        if !wallet.owns(keys)? {
            return Err(WalletError::Keys("keys do not belong to this wallet".into()));
        }
        let full = level == ViewLevel::Full;
        Ok(Self {
            format: FORMAT.into(),
            version: VERSION,
            network: wallet.network().into(),
            level,
            kem_seed: hex::encode(*keys.recipient_key().export_backup_seed()),
            nullifier_secret: full.then(|| hex::encode(*keys.nullifier_secret().export_backup())),
            owner_public_key: full.then(|| hex::encode(keys.authorization_key().public_key())),
            primary: wallet.capability_hex().into(),
            addresses: wallet.addresses().to_vec(),
        })
    }

    /// Re-export from a watch-only wallet, at its level or lower.
    pub fn from_watch_wallet(wallet: &Wallet, level: ViewLevel) -> Result<Self, WalletError> {
        let w = wallet.watch_keys().ok_or_else(|| bad("not a watch-only wallet"))?;
        if w.level == ViewLevel::Incoming && level == ViewLevel::Full {
            return Err(WalletError::Keys("an incoming-only view key cannot be raised to a full one".into()));
        }
        let full = level == ViewLevel::Full;
        Ok(Self {
            format: FORMAT.into(),
            version: VERSION,
            network: wallet.network().into(),
            level,
            kem_seed: w.kem_seed.clone(),
            nullifier_secret: if full { w.nullifier_secret.clone() } else { None },
            owner_public_key: if full { w.owner_public_key.clone() } else { None },
            primary: wallet.capability_hex().into(),
            addresses: wallet.addresses().to_vec(),
        })
    }

    pub fn to_json(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec_pretty(self).expect("view key serializes"))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, WalletError> {
        let v: Self = serde_json::from_slice(bytes).map_err(|e| bad(format!("view key file: {e}")))?;
        if v.format != FORMAT || v.version != VERSION {
            return Err(bad("not a z0 view key (format/version)"));
        }
        if (v.level == ViewLevel::Full) != (v.nullifier_secret.is_some() && v.owner_public_key.is_some()) {
            return Err(bad("view key: level does not match its contents"));
        }
        Ok(v)
    }

    pub(crate) fn primary(&self) -> Result<RecipientCapability, WalletError> {
        let chain = chain_id_for_network(&self.network);
        let raw = hex::decode(&self.primary).map_err(|_| bad("view key: primary"))?;
        RecipientCapability::from_bytes(&raw, chain).map_err(|e| bad(format!("view key: primary capability: {e:?}")))
    }

    pub(crate) fn watch_keys(&self) -> WatchKeys {
        WatchKeys {
            level: self.level,
            kem_seed: self.kem_seed.clone(),
            nullifier_secret: self.nullifier_secret.clone(),
            owner_public_key: self.owner_public_key.clone(),
        }
    }
}

/// The scan set of a watch-only wallet. Checks that the KEM key, owner key and nullifier
/// secret (when present) really belong to the primary capability and every subaddress.
pub fn view_set(wallet: &Wallet) -> Result<ViewSet, WalletError> {
    let w = wallet.watch_keys().ok_or_else(|| bad("not a watch-only wallet"))?;
    let chain = wallet.chain_id();
    let kem = w.kem()?;
    let primary = RecipientCapability::from_bytes(wallet.capability(), chain).map_err(|e| bad(format!("{e:?}")))?;
    if primary.recipient_public_key() != kem.public_key().as_slice() {
        return Err(WalletError::Keys("view key: the KEM key does not belong to this address".into()));
    }
    let nf0 = w.nullifier()?;
    if wallet.is_tagged() {
        // Note version 3: one capability, subaddresses by tag. A full view key's nullifier
        // secret must be the capability's.
        if let Some(nf) = &nf0 {
            let again = RecipientCapability::new_v3(chain, primary.owner_key_binding(), &kem.public_key(), nf).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
            if again != primary {
                return Err(WalletError::Keys("view key: the nullifier secret does not belong to this address".into()));
            }
        }
        let top = wallet.addresses().iter().map(|a| a.index).max().unwrap_or(0).saturating_add(subaddress::LOOKAHEAD).min(subaddress::MAX_INDEX - 1);
        let mut idents = std::collections::BTreeMap::new();
        idents.insert(primary.nullifier_secret_binding(), Ident { index: 0, capability: primary, nullifier: nf0 });
        return Ok(ViewSet { kem, idents, tags: Some(subaddress::TagView { key: w.tag_key()?, top }) });
    }
    let mut idents = std::collections::BTreeMap::new();
    let mut add = |index: u32, cap: RecipientCapability| -> Result<(), WalletError> {
        if cap.recipient_public_key() != primary.recipient_public_key() || cap.owner_key_binding() != primary.owner_key_binding() {
            return Err(WalletError::Keys(format!("view key: address {index} does not belong to this wallet")));
        }
        let nullifier = match &nf0 {
            Some(nf) => {
                if w.derive_capability(chain, index)? != cap {
                    return Err(WalletError::Keys(format!("view key: address {index} does not match the nullifier secret")));
                }
                Some(subaddress::nullifier_secret(nf, index))
            }
            None => None,
        };
        idents.insert(cap.nullifier_secret_binding(), Ident { index, capability: cap, nullifier });
        Ok(())
    };
    add(0, primary.clone())?;
    for a in wallet.addresses() {
        let raw = hex::decode(&a.capability).map_err(|_| bad("subaddress capability"))?;
        add(a.index, RecipientCapability::from_bytes(&raw, chain).map_err(|e| bad(format!("{e:?}")))?)?;
    }
    // A full view key also watches the lookahead window (see `subaddress::LOOKAHEAD`).
    if nf0.is_some() {
        let top = wallet.addresses().iter().map(|a| a.index).max().unwrap_or(0);
        for index in top + 1..=top.saturating_add(subaddress::LOOKAHEAD).min(subaddress::MAX_INDEX - 1) {
            add(index, w.derive_capability(chain, index)?)?;
        }
    }
    Ok(ViewSet { kem, idents, tags: None })
}
