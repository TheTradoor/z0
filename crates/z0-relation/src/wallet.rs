//! Spending and recovery keys with an authenticated encrypted backup.

use z0_crypto::{
    AuthorizationKey, BackupRecoveryKey, Context, EncryptedBackup, RecipientKey,
    AUTHORIZATION_SEED_BYTES, BACKUP_PLAINTEXT_BYTES, RECIPIENT_SEED_BYTES,
};
use zeroize::Zeroizing;

use crate::{key_binding, ChainId, Digest64, NullifierSecret, RecipientCapability, RelationError, TAGGED_CAPABILITY_VERSION};

/// Actual local authorities. Secret values have no Debug, Clone or serde export.
pub struct WalletKeys {
    authorization: AuthorizationKey,
    recipient: RecipientKey,
    nullifier: NullifierSecret,
}

impl WalletKeys {
    pub fn generate() -> Result<Self, RelationError> {
        Ok(Self {
            authorization: AuthorizationKey::generate()?,
            recipient: RecipientKey::generate()?,
            nullifier: NullifierSecret::generate()?,
        })
    }

    /// Adopt existing typed authorities without a plaintext serialization step.
    pub fn from_parts(
        authorization: AuthorizationKey,
        recipient: RecipientKey,
        nullifier: NullifierSecret,
    ) -> Self {
        Self { authorization, recipient, nullifier }
    }

    pub fn authorization_key(&self) -> &AuthorizationKey {
        &self.authorization
    }

    pub fn recipient_key(&self) -> &RecipientKey {
        &self.recipient
    }

    pub fn nullifier_secret(&self) -> &NullifierSecret {
        &self.nullifier
    }

    pub fn recipient_capability(&self, chain: ChainId) -> Result<RecipientCapability, RelationError> {
        RecipientCapability::new(
            chain,
            &self.authorization.public_key(),
            &self.recipient.public_key(),
            &self.nullifier,
        )
    }

    /// The version 3 capability of these keys. `owner_key_binding` is the value the chain's
    /// payment suite proves for the owner key (the d2 binding); `None` is `SHA3-512(pk)`, what
    /// the v1-binding suites prove.
    pub fn recipient_capability_v3(&self, chain: ChainId, owner_key_binding: Option<Digest64>) -> Result<RecipientCapability, RelationError> {
        let binding = match owner_key_binding {
            Some(b) => b,
            None => key_binding(&self.authorization.public_key())?,
        };
        RecipientCapability::new_v3(chain, binding, &self.recipient.public_key(), &self.nullifier)
    }

    /// The capability these keys must have to be the keys of `expected`: the same version, and
    /// for version 3 the owner key binding `expected` names (this crate cannot recompute a d2
    /// binding; the KEM key and the nullifier secret binding are recomputed).
    pub fn capability_like(&self, expected: &RecipientCapability) -> Result<RecipientCapability, RelationError> {
        if expected.version() == TAGGED_CAPABILITY_VERSION {
            self.recipient_capability_v3(expected.chain_id(), Some(expected.owner_key_binding()))
        } else {
            self.recipient_capability(expected.chain_id())
        }
    }

    /// Return the ciphertext and a new recovery key, which must be stored separately.
    pub fn encrypted_backup(
        &self,
        context: &Context,
    ) -> Result<(EncryptedBackup, BackupRecoveryKey), RelationError> {
        let mut payload = Zeroizing::new([0_u8; BACKUP_PLAINTEXT_BYTES]);
        let authorization = self.authorization.export_backup_seed();
        let recipient = self.recipient.export_backup_seed();
        let nullifier = self.nullifier.export_backup();
        let recipient_end = AUTHORIZATION_SEED_BYTES + RECIPIENT_SEED_BYTES;
        payload[..AUTHORIZATION_SEED_BYTES].copy_from_slice(authorization.as_slice());
        payload[AUTHORIZATION_SEED_BYTES..recipient_end].copy_from_slice(recipient.as_slice());
        payload[recipient_end..].copy_from_slice(nullifier.as_slice());
        Ok(EncryptedBackup::seal(context, &payload)?)
    }

    /// Recover after AEAD authentication and a capability match.
    pub fn recover_backup(
        context: &Context,
        encrypted: &EncryptedBackup,
        recovery: &BackupRecoveryKey,
        expected: &RecipientCapability,
    ) -> Result<Self, RelationError> {
        if context.chain_id != expected.chain_id() {
            return Err(RelationError::ChainMismatch);
        }
        let payload = encrypted.open(context, recovery)?;
        let recipient_end = AUTHORIZATION_SEED_BYTES + RECIPIENT_SEED_BYTES;
        let mut authorization = Zeroizing::new([0_u8; AUTHORIZATION_SEED_BYTES]);
        let mut recipient = Zeroizing::new([0_u8; RECIPIENT_SEED_BYTES]);
        let mut nullifier = Zeroizing::new([0_u8; 32]);
        authorization.copy_from_slice(&payload[..AUTHORIZATION_SEED_BYTES]);
        recipient.copy_from_slice(&payload[AUTHORIZATION_SEED_BYTES..recipient_end]);
        nullifier.copy_from_slice(&payload[recipient_end..]);
        let keys = Self {
            authorization: AuthorizationKey::from_backup_seed(authorization)?,
            recipient: RecipientKey::from_backup_seed(recipient)?,
            nullifier: NullifierSecret::from_backup(nullifier),
        };
        if keys.capability_like(expected)? != *expected {
            return Err(RelationError::CapabilityMismatch);
        }
        Ok(keys)
    }
}
