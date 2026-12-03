//! z0 addresses. The codec lives in the shared `z0-address` crate (z0d decodes addresses as
//! `getblocktemplate` payouts too); this module re-exports it under its historical path.

pub use z0_address::*;

impl From<AddressError> for crate::WalletError {
    fn from(e: AddressError) -> Self {
        Self::Format(e.to_string())
    }
}
