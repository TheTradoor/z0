# z0-crypto

The post-quantum primitives the wallet and the relations build on: ML-DSA-87 authorization keys
(FIPS 204), ML-KEM-1024 note envelopes (FIPS 203) with an AES-256-GCM payload, and encrypted
seed backups.

## Main types

1. `AuthorizationKey`, `verify_authorization`: ML-DSA-87 signing and verification under a
   domain-separated `Context`.
2. `RecipientKey`, `seal`, `SealedNote`: a note payload encrypted to a recipient's ML-KEM-1024
   key.
3. The backup types: one authorization seed, one recipient seed and one nullifier secret,
   sealed under a separately held recovery secret that has no `Debug` or `Clone`.

## Place in the system

Used by `z0-relation` (capabilities and envelopes), `z0-wallet` (keys, backups) and the node's
transport. The crate forbids unsafe code and wraps audited implementations; it defines no new
primitives.

## Tests

`cargo test -p z0-crypto`. `tests/acvp.rs` runs selected NIST ACVP vectors
(`research/crypto/vectors/selected.json`); `tests/signature_reference.rs` checks signatures
against an independent reference (`research/signatures/cases.json`).
