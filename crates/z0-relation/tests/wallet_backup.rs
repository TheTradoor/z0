use z0_core::Amount;
use z0_crypto::{
    seal, verify_authorization, BackupRecoveryKey, Context, EncryptedBackup, Error,
    BACKUP_BYTES, BACKUP_PLAINTEXT_BYTES,
};
use z0_relation::{
    output_encryption_context, NoteOpening, NoteParameters, NotePolicy, NullifierSecret,
    PaymentOutput, PaymentStatement, RecipientCapability, RecoveryContext, RelationError,
    WalletKeys, NATIVE_ASSET_ID,
};

fn backup_context() -> Context {
    Context { chain_id: [41; 32], protocol_version: 7, output_tag: [42; 32] }
}

#[test]
fn wallet_backup_restores_authority_and_existing_recipient_output() {
    let context = backup_context();
    let keys = WalletKeys::generate().unwrap();
    let capability = keys.recipient_capability(context.chain_id).unwrap();
    let authorization_public = keys.authorization_key().public_key();
    let recipient_public = keys.recipient_key().public_key();
    let opening = NoteOpening::new_recipient(
        NoteParameters {
            chain_id: context.chain_id,
            creation_version: 1,
            asset_id: NATIVE_ASSET_ID,
            amount: Amount::from_atomic(42),
            serial: [43; 32],
            policy: NotePolicy::Payment,
        },
        &capability,
        [44; 32],
    ).unwrap();
    let commitment = opening.commitment();
    let expected_nullifier = opening.nullifier(keys.nullifier_secret()).unwrap();
    let validation_tag = [45; 32];
    let encryption = output_encryption_context(
        context.chain_id, 1, validation_tag, 0, &commitment,
    ).unwrap();
    let envelope = seal(&recipient_public, &encryption, &opening.private_opening_bytes()).unwrap();
    // This fixture exercises recovery, not proof or ledger acceptance.
    let statement = PaymentStatement {
        chain_id: context.chain_id,
        protocol_version: 1,
        validation_tag,
        anchor: [46; 64],
        input_nullifiers: vec![[47; 64]],
        outputs: vec![PaymentOutput { commitment, envelope }],
        native_fee: Amount::from_atomic(0),
        attachment: None,
    };
    let (encrypted, recovery) = keys.encrypted_backup(&context).unwrap();
    let recovery_bytes = recovery.export_backup();
    drop(recovery);
    drop(keys);
    let recovery = BackupRecoveryKey::from_bytes(recovery_bytes);
    let decoded = EncryptedBackup::from_bytes(&encrypted.to_bytes()).unwrap();
    let restored = WalletKeys::recover_backup(&context, &decoded, &recovery, &capability).unwrap();
    assert!(restored.recipient_capability(context.chain_id).unwrap() == capability);
    assert_eq!(restored.authorization_key().public_key(), authorization_public);
    assert_eq!(restored.recipient_key().public_key(), recipient_public);
    let message = b"synthetic restored spending authority";
    let signature = restored.authorization_key().sign(&context, message).unwrap();
    verify_authorization(&authorization_public, &context, message, &signature).unwrap();
    let recovered = statement.recover_recipient_output(
        0,
        validation_tag,
        &RecoveryContext { chain_id: context.chain_id, creation_version: 1, expected_commitment: commitment },
        restored.recipient_key(),
        &capability,
        restored.nullifier_secret(),
    ).unwrap();
    assert_eq!(recovered.commitment(), commitment);
    assert_eq!(recovered.nullifier(restored.nullifier_secret()).unwrap(), expected_nullifier);
}

#[test]
fn wallet_backup_authenticates_recovery_key_and_all_context_fields() {
    let context = backup_context();
    let keys = WalletKeys::generate().unwrap();
    let (encrypted, recovery) = keys.encrypted_backup(&context).unwrap();
    let mut wrong_bytes = recovery.export_backup();
    wrong_bytes[0] ^= 1;
    let wrong = BackupRecoveryKey::from_bytes(wrong_bytes);
    assert!(matches!(encrypted.open(&context, &wrong), Err(Error::AuthenticationFailed)));
    let mut changed = context;
    changed.chain_id[0] ^= 1;
    assert!(matches!(encrypted.open(&changed, &recovery), Err(Error::AuthenticationFailed)));
    changed = context;
    changed.protocol_version += 1;
    assert!(matches!(encrypted.open(&changed, &recovery), Err(Error::AuthenticationFailed)));
    changed = context;
    changed.output_tag[31] ^= 1;
    assert!(matches!(encrypted.open(&changed, &recovery), Err(Error::AuthenticationFailed)));
}

#[test]
fn wallet_backup_rejects_every_nonce_ciphertext_and_tag_byte_corruption() {
    let context = backup_context();
    let keys = WalletKeys::generate().unwrap();
    let (encrypted, recovery) = keys.encrypted_backup(&context).unwrap();
    let original = encrypted.to_bytes();
    for at in 10..BACKUP_BYTES {
        let mut changed = original;
        changed[at] ^= 1;
        let decoded = EncryptedBackup::from_bytes(&changed).unwrap();
        assert!(matches!(decoded.open(&context, &recovery), Err(Error::AuthenticationFailed)));
    }
}

#[test]
fn wallet_backup_codec_rejects_truncations_suffixes_and_unknown_versions() {
    let context = backup_context();
    let keys = WalletKeys::generate().unwrap();
    let (encrypted, _) = keys.encrypted_backup(&context).unwrap();
    let bytes = encrypted.to_bytes();
    assert_eq!(BACKUP_PLAINTEXT_BYTES, 128);
    assert_eq!(BACKUP_BYTES, 166);
    assert!(EncryptedBackup::from_bytes(&bytes).unwrap() == encrypted);
    for len in 0..bytes.len() {
        assert!(EncryptedBackup::from_bytes(&bytes[..len]).is_err());
    }
    let mut suffix = bytes.to_vec();
    suffix.push(0);
    assert!(matches!(EncryptedBackup::from_bytes(&suffix), Err(Error::LimitExceeded)));
    let mut changed = bytes;
    changed[0] ^= 1;
    assert!(matches!(EncryptedBackup::from_bytes(&changed), Err(Error::InvalidEncoding)));
    changed = bytes;
    changed[8..10].copy_from_slice(&2_u16.to_be_bytes());
    assert!(matches!(EncryptedBackup::from_bytes(&changed), Err(Error::UnsupportedBackupVersion)));
}

#[test]
fn wallet_backup_requires_an_independent_matching_recipient_capability() {
    let context = backup_context();
    let keys = WalletKeys::generate().unwrap();
    let (encrypted, recovery) = keys.encrypted_backup(&context).unwrap();
    let mut different_bytes = keys.nullifier_secret().export_backup();
    different_bytes[0] ^= 1;
    let different_secret = NullifierSecret::from_backup(different_bytes);
    let different = RecipientCapability::new(
        context.chain_id,
        &keys.authorization_key().public_key(),
        &keys.recipient_key().public_key(),
        &different_secret,
    ).unwrap();
    assert!(matches!(
        WalletKeys::recover_backup(&context, &encrypted, &recovery, &different),
        Err(RelationError::CapabilityMismatch)
    ));
    let other_chain = keys.recipient_capability([0x62; 32]).unwrap();
    assert!(matches!(
        WalletKeys::recover_backup(&context, &encrypted, &recovery, &other_chain),
        Err(RelationError::ChainMismatch)
    ));
}
