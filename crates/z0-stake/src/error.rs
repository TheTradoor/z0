use std::fmt;

use z0_relation::RelationError;

/// Refusal categories. None of them carries a secret value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakeError {
    InvalidEncoding,
    UnsupportedEncoding,
    LimitExceeded,
    ChainMismatch,
    VersionMismatch,
    ContextMismatch,
    UntrustedAnchor,
    WrongEpoch,
    WrongDuty,
    WrongDenomination,
    TermNotInMenu,
    ActivationMismatch,
    InvalidBondPolicy,
    RestrictedKeyNotDistinct,
    NotOrdinaryInput,
    NonNativeInput,
    DuplicateNullifier,
    AlreadySpent,
    NullifierSecretMismatch,
    StakeSecretMismatch,
    NullifierMismatch,
    MembershipFailed,
    OwnerKeyMismatch,
    VotingKeyMismatch,
    CommitmentMismatch,
    ConservationFailed,
    AmountOverflow,
    NotActive,
    BondExpired,
    ExitBeforeUnlock,
    Slashed,
    ExitTagMismatch,
    VoteNullifierMismatch,
    VoteAlreadyUsed,
    EquivocationTagMismatch,
    InvalidRewardInputs,
    ZeroClaim,
    ClaimAmountMismatch,
    ClaimRecipientLinkable,
    SessionKeyNotDistinct,
    NotEquivocation,
    EvidenceInvalid,
    /// Stake statement v3: the bond's end tag is in the ended set (its unbond request took effect).
    BondEnded,
    /// Stake statement v3: the ended-set non-membership witness does not lead to the root.
    EndedSetWitness,
    /// An open-ended bond attests only with a v3 statement (an ended-set root and a witness).
    EndedProofMissing,
    /// An unbond request names a bond that is not open-ended.
    NotOpenBond,
    Relation(RelationError),
    Crypto(z0_crypto::Error),
}

impl From<z0_crypto::Error> for StakeError {
    fn from(error: z0_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl fmt::Display for StakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidEncoding => "invalid canonical stake encoding",
            Self::UnsupportedEncoding => "unsupported stake codec, version or role",
            Self::LimitExceeded => "local stake relation input limit exceeded",
            Self::ChainMismatch => "chain identifier mismatch",
            Self::VersionMismatch => "note or relation version mismatch",
            Self::ContextMismatch => "external validation context mismatch",
            Self::UntrustedAnchor => "anchor is not allowed by the external context",
            Self::WrongEpoch => "statement epoch does not match the external epoch",
            Self::WrongDuty => "statement duty is not the checkpoint attestation duty",
            Self::WrongDenomination => "bond amount is not an approved denomination or differs from the statement",
            Self::TermNotInMenu => "bond term is not in the approved term menu or differs from the policy",
            Self::ActivationMismatch => "bond activation epoch is not creation plus the activation delay",
            Self::InvalidBondPolicy => "invalid committed bond epoch ordering",
            Self::RestrictedKeyNotDistinct => "voting and owner keys must be distinct",
            Self::NotOrdinaryInput => "bond creation input is not an ordinary payment note",
            Self::NonNativeInput => "bond creation input is not native value",
            Self::DuplicateNullifier => "duplicate input nullifier",
            Self::AlreadySpent => "input is present in the external spent set",
            Self::NullifierSecretMismatch => "nullifier secret does not open its committed binding",
            Self::StakeSecretMismatch => "stake secret does not open its committed binding",
            Self::NullifierMismatch => "nullifier does not match the opening",
            Self::MembershipFailed => "opening does not have the claimed Merkle membership",
            Self::OwnerKeyMismatch => "authorization key does not match the committed owner",
            Self::VotingKeyMismatch => "voting key does not match the committed bond policy",
            Self::CommitmentMismatch => "commitment does not match its opening",
            Self::ConservationFailed => "inputs do not equal the bond or exit amount plus fee",
            Self::AmountOverflow => "amount arithmetic exceeds the atomic range",
            Self::NotActive => "bond is not active at the attested epoch",
            Self::BondExpired => "bond term ended before the attested epoch",
            Self::ExitBeforeUnlock => "bond exit before unlock epoch plus unlock lag",
            Self::Slashed => "bond exit tag is present in the external slashed set",
            Self::ExitTagMismatch => "exit tag does not match the bond's stake secret",
            Self::VoteNullifierMismatch => "vote nullifier does not match the bond, epoch and duty",
            Self::VoteAlreadyUsed => "vote nullifier is present in the external used set",
            Self::EquivocationTagMismatch => "equivocation tag does not match the bond secret and checkpoint",
            Self::InvalidRewardInputs => "eligible weight is zero or below the bond denomination",
            Self::ZeroClaim => "claim amount rounds down to zero",
            Self::ClaimAmountMismatch => "claim amount is not floor(D * B / W_elig)",
            Self::ClaimRecipientLinkable => "claim recipient reuses the bond's voting or owner key",
            Self::SessionKeyNotDistinct => "session key reuses the bond's voting or owner key",
            Self::NotEquivocation => "statements are not two checkpoints of one bond in one epoch",
            Self::EvidenceInvalid => "extracted key does not reproduce the shared vote nullifier",
            Self::BondEnded => "the bond's end tag is in the ended set: its unbond request took effect",
            Self::EndedSetWitness => "the ended-set witness does not lead to the statement's ended root",
            Self::EndedProofMissing => "an open-ended bond attests only with an ended-set root and witness (statement v3)",
            Self::NotOpenBond => "an unbond request needs an open-ended bond",
            Self::Relation(error) => return error.fmt(f),
            Self::Crypto(error) => return error.fmt(f),
        };
        f.write_str(message)
    }
}

impl std::error::Error for StakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Relation(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}
