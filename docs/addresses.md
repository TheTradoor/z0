# Addresses

A z0 address is the text form of a receive capability ([privacy.md](privacy.md)). There are two
forms: the full address, which contains the capability, and the short address, which names a
capability in the chain's address registry. Both use Bech32m (BIP-350). Sources:
`crates/z0-address/src/{lib,short}.rs`, `crates/z0-relation/src/{capability,registry}.rs`,
`crates/z0-ledger/src/registry.rs`.

## Prefixes

| Network | Prefix (HRP) | Addresses start with |
|---|---|---|
| main (`z0-main`) | `z0` | `z01` |
| test (`z0-test...`) | `z0t` | `z0t1` |
| any other network | `z0dev` | `z0dev1` |

A decoder refuses an address of another network, by prefix and again by the chain id inside the
capability.

## Full address

```
address    = hrp "1" data checksum
data       = 5 bit groups of F4Jumble(version || capability), zero padded
version    = 0x01
capability = the canonical RecipientCapability bytes
checksum   = Bech32m, 6 characters
```

The capability is 1,789 bytes: domain and version, chain id, owner key binding, nullifier
secret binding and the 1,568 byte ML-KEM-1024 key. A main network address is therefore 2,873
characters: `z01`, 2,864 data characters and the checksum. The length comes from the ML-KEM key.
Decoders accept up to 4,296 characters, the capacity of a QR code in alphanumeric mode.

**F4Jumble.** The payload is passed through F4Jumble (ZIP-316) before encoding, so every
character depends on every byte of the capability. Without it the start and end of an address
would be constant per network or copied from key material, and a forged address could match the
characters people compare. Matching k chosen characters of a given address costs about 2^(5k)
work.

**Checksum.** Bech32m detects every single character error and every two character error less
than 1,023 positions apart. A corruption that passes the checksum must still un-jumble to the
exact version and domain header and pass the full capability check, so it is refused with
probability about 1 - 2^-350.

**Case and spacing.** Addresses are written in lower case. A decoder accepts all lower or all
upper case (QR alphanumeric mode), refuses mixed case and ignores whitespace.

**Fingerprint.** Wallets display an address by its prefix and the first and last 8 data
characters, for example `z01abcdefgh...stuvwxyz`. Because of F4Jumble, comparing these
characters compares the whole capability.

## Short address

```
short address = hrp "1" data checksum             (Bech32m, no F4Jumble)
data          = 5 bit groups of (version || handle [|| tag]), zero padded
version       = 0x10   handle only                62 characters on main
                0x11   handle and subaddress tag  69 characters on main
handle        = SHA3-256(frame("z0.registry.handle.v1") || chain_id || capability)
tag           = 4 bytes
frame(x)      = 4 byte big endian length || x
```

A short address names a capability by its handle. The handle is a hash of the capability, so a
wallet knows its short address before registering it, and a payer checks that the capability it
looks up hashes to the handle before encrypting anything to it. Below 90 characters Bech32m
detects every error in up to 4 characters.

### The registry

The address registry is consensus state on main and test from genesis
(`crates/z0-ledger/src/registry.rs`):

| Rule | Main |
|---|---|
| Who may register | anyone, for any valid version 3 capability of the chain |
| How | an entry in a payment's public attachment |
| Cost | 0.01 Z0 burned per registration, out of the payment's fee |
| Per block | at most 32 registrations |
| Uniqueness | first come, for ever: a handle is never replaced |

Since the handle is the hash of the capability, a registration is the same whoever pays for it.
The registry is an append only tree of `H(handle, capability, height)` whose root and count enter
the state digest. Lookups need no Merkle proof, because the reader checks the capability against
the handle.

A wallet resolves a short address through its node (`resolveaddress`). The `z0-wallet send`
command registers the wallet's own capability with its next payment when the funds also cover
the burn, unless told not to (`--no-auto-register`). `--to self --amount 0 --register` only
registers.

### Subaddresses

The tagged form (version `0x11`) is how a wallet on a note version 3 network gives out many
addresses. The tag is placed in the note opening, which only sender and recipient see, and the
wallet maps it back to a subaddress index with a keyed permutation ([privacy.md](privacy.md)).
Index 0 is the untagged short address. A subaddress can be paid once the wallet's capability is
registered.

## Payment requests

Wallets accept `z0:` links in the style of ZIP-321 with a single recipient
(`crates/z0-wallet/src/uri.rs`):

```
z0:<address>?amount=1.5&label=Coffee%20shop&message=Order%2042
```

`amount` is in Z0 with up to 8 decimals. `label` and `message` are for display only and never
reach the chain. Unknown parameters are ignored unless they start with `req-`, which are refused.
