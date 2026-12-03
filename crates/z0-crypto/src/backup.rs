//! Encrypted seed backups. The recovery key is a random secret, not a password: store it apart
//! from the ciphertext and never log it or the decrypted payload.

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm, Nonce,
};
use zeroize::Zeroizing;

use crate::{frame, Context, Error, AUTHORIZATION_SEED_BYTES, RECIPIENT_SEED_BYTES, SUITE_VERSION, TAG_BYTES};

pub const BACKUP_VERSION: u16 = 1;
/// One authorization seed, one recipient seed and one nullifier secret.
pub const BACKUP_PLAINTEXT_BYTES: usize = AUTHORIZATION_SEED_BYTES + RECIPIENT_SEED_BYTES + 32;
const CIPHERTEXT_BYTES: usize = BACKUP_PLAINTEXT_BYTES + TAG_BYTES;
const MAGIC: &[u8; 8] = b"Z0BKUP01";
const DOMAIN: &[u8] = b"z0.wallet-key-backup.v1";
const HEADER_BYTES: usize = 8 + 2 + 12;
pub const BACKUP_BYTES: usize = HEADER_BYTES + CIPHERTEXT_BYTES;

/// A separately held recovery secret with no Debug or Clone implementation.
pub struct BackupRecoveryKey(Zeroizing<[u8; 32]>);

impl BackupRecoveryKey {
    /// Import a uniformly random recovery key (not a password).
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// Deliberately export recovery authority for secure offline custody.
    pub fn export_backup(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.0)
    }
}

/// A fixed public ciphertext. Successful decoding does not authenticate it.
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedBackup {
    nonce: [u8; 12],
    ciphertext: [u8; CIPHERTEXT_BYTES],
}

impl EncryptedBackup {
    /// Generate a fresh recovery key and nonce and encrypt once with them. A key and nonce pair
    /// must never be reused: that breaks GCM confidentiality.
    pub fn seal(
        context: &Context,
        plaintext: &Zeroizing<[u8; BACKUP_PLAINTEXT_BYTES]>,
    ) -> Result<(Self, BackupRecoveryKey), Error> {
        let mut randomness = Zeroizing::new([0_u8; 44]);
        getrandom::fill(randomness.as_mut_slice()).map_err(|_| Error::EntropyUnavailable)?;
        let mut key = Zeroizing::new([0_u8; 32]);
        key.copy_from_slice(&randomness[..32]);
        let mut nonce = [0_u8; 12];
        nonce.copy_from_slice(&randomness[32..]);
        let aad = backup_aad(context, &nonce);
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::InvalidKey)?;
        // The sole encryption work buffer is protected before plaintext enters it.
        let mut buffer = Zeroizing::new(Vec::with_capacity(CIPHERTEXT_BYTES));
        buffer.extend_from_slice(plaintext.as_slice());
        cipher
            .encrypt_in_place(&Nonce::from(nonce), &aad, &mut *buffer)
            .map_err(|_| Error::AuthenticationFailed)?;
        if buffer.len() != CIPHERTEXT_BYTES {
            return Err(Error::InvalidEncoding);
        }
        let mut ciphertext = [0_u8; CIPHERTEXT_BYTES];
        ciphertext.copy_from_slice(&buffer);
        Ok((Self { nonce, ciphertext }, BackupRecoveryKey(key)))
    }

    /// Authenticate the whole backup and context before returning the plaintext.
    pub fn open(
        &self,
        context: &Context,
        recovery: &BackupRecoveryKey,
    ) -> Result<Zeroizing<[u8; BACKUP_PLAINTEXT_BYTES]>, Error> {
        let aad = backup_aad(context, &self.nonce);
        let cipher = Aes256Gcm::new_from_slice(recovery.0.as_ref()).map_err(|_| Error::InvalidKey)?;
        let mut buffer = Zeroizing::new(Vec::with_capacity(CIPHERTEXT_BYTES));
        buffer.extend_from_slice(&self.ciphertext);
        cipher
            .decrypt_in_place(&Nonce::from(self.nonce), &aad, &mut *buffer)
            .map_err(|_| Error::AuthenticationFailed)?;
        if buffer.len() != BACKUP_PLAINTEXT_BYTES {
            return Err(Error::InvalidEncoding);
        }
        let mut plaintext = Zeroizing::new([0_u8; BACKUP_PLAINTEXT_BYTES]);
        plaintext.copy_from_slice(&buffer);
        Ok(plaintext)
    }

    /// Fixed widths leave no caller supplied length, padding or optional field.
    pub fn to_bytes(&self) -> [u8; BACKUP_BYTES] {
        let mut bytes = [0_u8; BACKUP_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..10].copy_from_slice(&BACKUP_VERSION.to_be_bytes());
        bytes[10..HEADER_BYTES].copy_from_slice(&self.nonce);
        bytes[HEADER_BYTES..].copy_from_slice(&self.ciphertext);
        bytes
    }

    /// Reject unknown versions, every truncation and every suffix before crypto.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > BACKUP_BYTES {
            return Err(Error::LimitExceeded);
        }
        if bytes.len() != BACKUP_BYTES || &bytes[..8] != MAGIC {
            return Err(Error::InvalidEncoding);
        }
        if bytes[8..10] != BACKUP_VERSION.to_be_bytes() {
            return Err(Error::UnsupportedBackupVersion);
        }
        let mut nonce = [0_u8; 12];
        nonce.copy_from_slice(&bytes[10..HEADER_BYTES]);
        let mut ciphertext = [0_u8; CIPHERTEXT_BYTES];
        ciphertext.copy_from_slice(&bytes[HEADER_BYTES..]);
        Ok(Self { nonce, ciphertext })
    }
}

fn backup_aad(context: &Context, nonce: &[u8; 12]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(160);
    frame(&mut aad, DOMAIN);
    frame(&mut aad, &BACKUP_VERSION.to_be_bytes());
    frame(&mut aad, &SUITE_VERSION.to_be_bytes());
    frame(&mut aad, &context.encode());
    frame(&mut aad, nonce);
    aad
}
