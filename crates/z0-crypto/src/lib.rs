//! Post-quantum primitives for z0 wallets and relations.
//!
//! * Authorization: ML-DSA-87 (FIPS 204) keys derived from a 32-byte seed ([`AuthorizationKey`]).
//!   Signatures use the fixed context `z0 authorization v2`; [`verify_authorization`] checks one.
//! * Note delivery: ML-KEM-1024 (FIPS 203) recipient keys derived from a 64-byte seed
//!   ([`RecipientKey`]). [`seal`] encapsulates to a recipient key and encrypts a bounded payload
//!   with AES-256-GCM under a key derived with SHA3-512 from the KEM secret, a framed domain and
//!   the envelope [`Context`] (chain id, protocol version, output tag), returning a [`SealedNote`].
//! * Backups: the seeds and the nullifier secret encrypted under a separately held recovery
//!   secret.
//!
//! Every key, ciphertext and signature has a fixed length that is checked before use. Secrets are
//! zeroized on drop. The crate forbids unsafe code and implements no primitive itself: ML-DSA,
//! ML-KEM, AES-GCM and SHA3 come from the RustCrypto crates pinned in `Cargo.lock`.

#![forbid(unsafe_code)]

mod backup;
mod envelope;

pub use backup::{
    BackupRecoveryKey, EncryptedBackup, BACKUP_BYTES, BACKUP_PLAINTEXT_BYTES, BACKUP_VERSION,
};
pub use envelope::SealedNote;

use aes_gcm::{
    aead::{AeadInOut, KeyInit},
    Aes256Gcm, Nonce,
};
use ml_dsa::{Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport, TryKeyInit};
use sha3::{Digest, Sha3_512};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Suite version. This is not a consensus or address format version.
pub const SUITE_VERSION: u16 = 1;
/// Maximum plaintext payload accepted by the envelope.
pub const MAX_NOTE_BYTES: usize = 16 * 1024;
/// Maximum synthetic authorization payload.
pub const MAX_AUTHORIZATION_BYTES: usize = 64 * 1024;
/// Encoded ML-KEM-1024 encapsulation key size.
pub const RECIPIENT_KEY_BYTES: usize = 1568;
/// Encoded ML-KEM-1024 ciphertext size.
pub const KEM_CIPHERTEXT_BYTES: usize = 1568;
/// Encoded ML-DSA-87 verification key size.
pub const AUTHORIZATION_KEY_BYTES: usize = 2592;
/// Encoded ML-DSA-87 signature size.
pub const AUTHORIZATION_SIGNATURE_BYTES: usize = 4627;
/// Canonical generation seed sizes used by the selected key mechanisms.
pub const AUTHORIZATION_SEED_BYTES: usize = 32;
pub const RECIPIENT_SEED_BYTES: usize = 64;
/// AES GCM authentication tag size for this suite.
pub const TAG_BYTES: usize = 16;

const SIGNATURE_CONTEXT: &[u8] = b"z0 authorization v2";
const AUTHORIZATION_DOMAIN: &[u8] = b"z0.crypto.authorization.v1";
const ENCRYPTION_DOMAIN: &[u8] = b"z0.crypto.recipient-envelope.v1";
const RECIPIENT_DOMAIN: &[u8] = b"z0.crypto.recipient-key.v1";
const KDF_DOMAIN: &[u8] = b"z0.crypto.sha3-kdf.v1";

/// Context bound into an envelope. The caller must authenticate it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub chain_id: [u8; 32],
    pub protocol_version: u32,
    pub output_tag: [u8; 32],
}

impl Context {
    /// Canonical bytes use fixed width integers in network byte order and an
    /// unsigned 32 bit length before every field, including fixed width fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(80);
        frame(&mut bytes, &self.chain_id);
        frame(&mut bytes, &self.protocol_version.to_be_bytes());
        frame(&mut bytes, &self.output_tag);
        bytes
    }
}

/// Errors identify public structural failures and one opaque authentication
/// failure. They must not be exposed as a remote decryption oracle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    EntropyUnavailable,
    InvalidEncoding,
    InvalidKey,
    UnsupportedSuite,
    UnsupportedBackupVersion,
    LimitExceeded,
    AuthenticationFailed,
    SignatureFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EntropyUnavailable => "operating system entropy unavailable",
            Self::InvalidEncoding => "invalid canonical encoding",
            Self::InvalidKey => "invalid public key encoding",
            Self::UnsupportedSuite => "unsupported suite version",
            Self::UnsupportedBackupVersion => "unsupported encrypted backup version",
            Self::LimitExceeded => "input limit exceeded",
            Self::AuthenticationFailed => "envelope authentication failed",
            Self::SignatureFailed => "authorization verification failed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for Error {}

/// ML-DSA-87 signing key, kept with its zeroizing seed for backups.
pub struct AuthorizationKey(SigningKey<MlDsa87>, Zeroizing<[u8; AUTHORIZATION_SEED_BYTES]>);

impl AuthorizationKey {
    /// Generate an independent key from fallible operating system entropy.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; AUTHORIZATION_SEED_BYTES]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::EntropyUnavailable)?;
        Self::from_backup_seed(seed)
    }

    /// Import a canonical secret seed without exposing it through Debug or logs.
    pub fn from_backup_seed(seed: Zeroizing<[u8; AUTHORIZATION_SEED_BYTES]>) -> Result<Self, Error> {
        let mut typed = Zeroizing::new(ml_dsa::Seed::default());
        if typed.as_slice().len() != AUTHORIZATION_SEED_BYTES {
            return Err(Error::InvalidKey);
        }
        typed.as_mut_slice().copy_from_slice(seed.as_slice());
        Ok(Self(SigningKey::from_seed(&typed), seed))
    }

    /// Export secret authority only for a separately encrypted local backup.
    pub fn export_backup_seed(&self) -> Zeroizing<[u8; AUTHORIZATION_SEED_BYTES]> {
        Zeroizing::new(*self.1)
    }

    /// Return the public key. Public signatures do not provide private ownership.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }

    /// Sign bounded framed bytes using hedged ML-DSA and a nonempty FIPS context.
    pub fn sign(&self, context: &Context, message: &[u8]) -> Result<Vec<u8>, Error> {
        let bytes = authorization_bytes(context, message)?;
        let signature = self
            .0
            .expanded_key()
            .sign_randomized(&bytes, SIGNATURE_CONTEXT, &mut getrandom::SysRng)
            .map_err(|_| Error::EntropyUnavailable)?;
        Ok(signature.encode().to_vec())
    }
}

/// Verify the same context, bytes, parameter set and nonempty FIPS context.
pub fn verify_authorization(
    public_key: &[u8],
    context: &Context,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if public_key.len() != AUTHORIZATION_KEY_BYTES {
        return Err(Error::InvalidKey);
    }
    if signature.len() != AUTHORIZATION_SIGNATURE_BYTES {
        return Err(Error::InvalidEncoding);
    }
    let bytes = authorization_bytes(context, message)?;
    let encoded_key = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key)
        .map_err(|_| Error::InvalidKey)?;
    let key = VerifyingKey::<MlDsa87>::decode(&encoded_key);
    let signature =
        Signature::<MlDsa87>::try_from(signature).map_err(|_| Error::SignatureFailed)?;
    if key.verify_with_context(&bytes, SIGNATURE_CONTEXT, &signature) {
        Ok(())
    } else {
        Err(Error::SignatureFailed)
    }
}

/// Independent recipient secret key. A recipient key does not authorize spending.
pub struct RecipientKey(DecapsulationKey1024, Zeroizing<[u8; RECIPIENT_SEED_BYTES]>);

/// The sender's encapsulation randomness for one envelope. It reveals the shared secret and the
/// payload, so it stays inside the local prover: no Debug, Clone or serialization.
pub struct EncryptionWitness(Zeroizing<ml_kem::B32>);

impl EncryptionWitness {
    /// Copy the sender randomness for the local prover. Keep the result private and drop it
    /// promptly; zeroizing covers this buffer only.
    pub fn private_prover_randomness(&self) -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes[..].copy_from_slice(self.0.as_slice());
        bytes
    }

    /// Rebuild the witness from [`Self::private_prover_randomness`]. No validation is done here:
    /// `verify_encryption_witness` re-encapsulates and compares the whole envelope.
    pub fn from_private_prover_randomness(bytes: &Zeroizing<[u8; 32]>) -> Self {
        let mut randomness = Zeroizing::new(ml_kem::B32::default());
        randomness.as_mut_slice().copy_from_slice(bytes.as_ref());
        Self(randomness)
    }
}

impl RecipientKey {
    /// Generate a recipient key from a fresh uniformly random 64 byte seed.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; RECIPIENT_SEED_BYTES]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::EntropyUnavailable)?;
        Self::from_backup_seed(seed)
    }

    /// Import the same 64 byte generation seed used by this key mechanism.
    pub fn from_backup_seed(seed: Zeroizing<[u8; RECIPIENT_SEED_BYTES]>) -> Result<Self, Error> {
        let mut typed = Zeroizing::new(ml_kem::Seed::default());
        if typed.as_slice().len() != RECIPIENT_SEED_BYTES {
            return Err(Error::InvalidKey);
        }
        typed.as_mut_slice().copy_from_slice(seed.as_slice());
        Ok(Self(DecapsulationKey1024::from_seed(*typed), seed))
    }

    /// Export secret decryption authority only for an encrypted local backup.
    pub fn export_backup_seed(&self) -> Zeroizing<[u8; RECIPIENT_SEED_BYTES]> {
        Zeroizing::new(*self.1)
    }

    /// Return the public recipient key for this parameter set.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// Return the payload after authenticated decryption. Replay protection is up to the ledger.
    pub fn open(
        &self,
        context: &Context,
        sealed: &SealedNote,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        sealed.validate()?;
        let kem_ciphertext =
            ml_kem::Ciphertext::<ml_kem::MlKem1024>::try_from(sealed.kem_ciphertext.as_slice())
                .map_err(|_| Error::InvalidEncoding)?;
        let shared = Zeroizing::new(self.0.decapsulate(&kem_ciphertext));
        let recipient_key = self.public_key();
        let aad = envelope_aad(
            context,
            &recipient_key,
            &sealed.kem_ciphertext,
            &sealed.nonce,
        );
        let key = derive_key(shared.as_slice(), &aad);
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::InvalidKey)?;
        // Protect the work allocation before authenticated decryption can write.
        let mut buffer = Zeroizing::new(Vec::new());
        buffer.try_reserve_exact(sealed.ciphertext.len()).map_err(|_| Error::LimitExceeded)?;
        buffer.extend_from_slice(&sealed.ciphertext);
        cipher
            .decrypt_in_place(&Nonce::from(sealed.nonce), &aad, &mut *buffer)
            .map_err(|_| Error::AuthenticationFailed)?;
        Ok(buffer)
    }
}

/// Check that a public key is a canonical ML-KEM-1024 encoding (length and coefficients). It
/// does not prove possession of the secret key.
pub fn validate_recipient_key(public_key: &[u8]) -> Result<(), Error> {
    if public_key.len() != RECIPIENT_KEY_BYTES {
        return Err(Error::InvalidKey);
    }
    EncapsulationKey1024::new_from_slice(public_key).map_err(|_| Error::InvalidKey)?;
    Ok(())
}

/// Seal one bounded payload with fresh OS randomness. The AEAD key is the first 32 bytes of
/// SHA3-512 over the framed domain, the KEM secret and the associated data.
pub fn seal(
    recipient_key: &[u8],
    context: &Context,
    plaintext: &[u8],
) -> Result<SealedNote, Error> {
    if plaintext.len() > MAX_NOTE_BYTES {
        return Err(Error::LimitExceeded);
    }
    if recipient_key.len() != RECIPIENT_KEY_BYTES {
        return Err(Error::InvalidKey);
    }
    let recipient =
        EncapsulationKey1024::new_from_slice(recipient_key).map_err(|_| Error::InvalidKey)?;
    let mut randomness = Zeroizing::new(ml_kem::B32::default());
    getrandom::fill(randomness.as_mut_slice()).map_err(|_| Error::EntropyUnavailable)?;
    // FIPS 203 internal encapsulation consumes exactly these 32 fresh uniform
    // bytes. Deterministic constants must never enter this path.
    let (kem_ciphertext, shared) = recipient.encapsulate_deterministic(&randomness);
    let shared = Zeroizing::new(shared);
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| Error::EntropyUnavailable)?;
    encrypt_encapsulation(
        recipient_key,
        context,
        plaintext,
        kem_ciphertext.as_slice(),
        shared.as_slice(),
        nonce,
    )
}

/// [`seal`], also returning the secret sender witness for local relation work. Never put the
/// witness in a transaction, proof transport or log.
pub fn seal_for_relation(
    recipient_key: &[u8],
    context: &Context,
    plaintext: &[u8],
) -> Result<(SealedNote, EncryptionWitness), Error> {
    if plaintext.len() > MAX_NOTE_BYTES {
        return Err(Error::LimitExceeded);
    }
    if recipient_key.len() != RECIPIENT_KEY_BYTES {
        return Err(Error::InvalidKey);
    }
    let recipient =
        EncapsulationKey1024::new_from_slice(recipient_key).map_err(|_| Error::InvalidKey)?;
    let mut randomness = Zeroizing::new(ml_kem::B32::default());
    getrandom::fill(randomness.as_mut_slice()).map_err(|_| Error::EntropyUnavailable)?;
    let (kem_ciphertext, shared) = recipient.encapsulate_deterministic(&randomness);
    let shared = Zeroizing::new(shared);
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| Error::EntropyUnavailable)?;
    let sealed = encrypt_encapsulation(
        recipient_key,
        context,
        plaintext,
        kem_ciphertext.as_slice(),
        shared.as_slice(),
        nonce,
    )?;
    Ok((sealed, EncryptionWitness(randomness)))
}

/// Check a sender's encryption without the recipient's secret key: recompute encapsulation,
/// key derivation and AEAD from the plaintext and randomness and compare every byte. Local
/// only; never expose it as a remote service.
pub fn verify_encryption_witness(
    recipient_key: &[u8],
    context: &Context,
    plaintext: &[u8],
    witness: &EncryptionWitness,
    sealed: &SealedNote,
) -> Result<(), Error> {
    if plaintext.len() > MAX_NOTE_BYTES {
        return Err(Error::LimitExceeded);
    }
    sealed.validate()?;
    if recipient_key.len() != RECIPIENT_KEY_BYTES {
        return Err(Error::InvalidKey);
    }
    let recipient =
        EncapsulationKey1024::new_from_slice(recipient_key).map_err(|_| Error::InvalidKey)?;
    let (kem_ciphertext, shared) = recipient.encapsulate_deterministic(&witness.0);
    let shared = Zeroizing::new(shared);
    let reproduced = encrypt_encapsulation(
        recipient_key,
        context,
        plaintext,
        kem_ciphertext.as_slice(),
        shared.as_slice(),
        sealed.nonce,
    )?;
    if reproduced.kem_ciphertext == sealed.kem_ciphertext
        && reproduced.ciphertext == sealed.ciphertext
    {
        Ok(())
    } else {
        Err(Error::AuthenticationFailed)
    }
}

fn encrypt_encapsulation(
    recipient_key: &[u8],
    context: &Context,
    plaintext: &[u8],
    kem_ciphertext: &[u8],
    shared: &[u8],
    nonce: [u8; 12],
) -> Result<SealedNote, Error> {
    let aad = envelope_aad(context, recipient_key, kem_ciphertext, &nonce);
    let key = derive_key(shared, &aad);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::InvalidKey)?;
    let capacity = plaintext.len().checked_add(TAG_BYTES).ok_or(Error::LimitExceeded)?;
    // The sole plaintext copy stays protected across allocation, errors and unwind.
    let mut buffer = Zeroizing::new(Vec::new());
    buffer.try_reserve_exact(capacity).map_err(|_| Error::LimitExceeded)?;
    buffer.extend_from_slice(plaintext);
    cipher
        .encrypt_in_place(&Nonce::from(nonce), &aad, &mut *buffer)
        .map_err(|_| Error::AuthenticationFailed)?;
    // Only the completed public ciphertext leaves the zeroizing owner.
    let ciphertext = core::mem::take(&mut *buffer);
    Ok(SealedNote {
        kem_ciphertext: kem_ciphertext.to_vec(),
        nonce,
        ciphertext,
    })
}

fn authorization_bytes(context: &Context, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if message.len() > MAX_AUTHORIZATION_BYTES {
        return Err(Error::LimitExceeded);
    }
    // Guard caller message bytes before the first framed copy.
    let mut bytes = Zeroizing::new(Vec::with_capacity(message.len() + 160));
    frame(&mut bytes, AUTHORIZATION_DOMAIN);
    frame(&mut bytes, &SUITE_VERSION.to_be_bytes());
    frame(&mut bytes, &context.encode());
    frame(&mut bytes, message);
    Ok(bytes)
}

fn envelope_aad(
    context: &Context,
    recipient_key: &[u8],
    kem_ciphertext: &[u8],
    nonce: &[u8],
) -> Vec<u8> {
    let mut recipient = Sha3_512::new();
    hash_frame(&mut recipient, RECIPIENT_DOMAIN);
    hash_frame(&mut recipient, recipient_key);
    let binding = recipient.finalize();
    let mut bytes = Vec::with_capacity(kem_ciphertext.len() + 256);
    frame(&mut bytes, ENCRYPTION_DOMAIN);
    frame(&mut bytes, &SUITE_VERSION.to_be_bytes());
    frame(&mut bytes, &context.encode());
    frame(&mut bytes, &binding);
    frame(&mut bytes, kem_ciphertext);
    frame(&mut bytes, nonce);
    bytes
}

fn derive_key(shared: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha3_512::new();
    hash_frame(&mut hash, KDF_DOMAIN);
    hash_frame(&mut hash, shared);
    hash_frame(&mut hash, aad);
    let mut digest = Zeroizing::new(hash.finalize());
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&digest[..32]);
    digest.as_mut_slice().zeroize();
    key
}

fn hash_frame(hash: &mut Sha3_512, field: &[u8]) {
    // All callers use fixed or explicitly bounded fields well below u32::MAX.
    hash.update((field.len() as u32).to_be_bytes());
    hash.update(field);
}

pub(crate) fn frame(bytes: &mut Vec<u8>, field: &[u8]) {
    bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
    bytes.extend_from_slice(field);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_requires_the_nonempty_fips_context() {
        let key = AuthorizationKey::generate().unwrap();
        let context = Context {
            chain_id: [1; 32],
            protocol_version: 1,
            output_tag: [2; 32],
        };
        let message = b"synthetic transition";
        let signature = key.sign(&context, message).unwrap();
        let signature = Signature::<MlDsa87>::try_from(signature.as_slice()).unwrap();
        let bytes = authorization_bytes(&context, message).unwrap();
        let public = key.0.verifying_key();
        assert!(public.verify_with_context(&bytes, SIGNATURE_CONTEXT, &signature));
        assert!(!public.verify_with_context(&bytes, b"", &signature));
        assert!(!public.verify_with_context(&bytes, ENCRYPTION_DOMAIN, &signature));
    }
}
