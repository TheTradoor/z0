# Privacy

A z0 payment shows the chain that some notes were spent and some notes were created, and proves
that this was authorized and balanced. It does not show which notes were spent, who paid, who
was paid or how much. This page describes the objects involved, what each layer hides and what
stays public. Sources: `crates/z0-relation`, `crates/z0-crypto`, `crates/z0-node/src/{transport,dandelion}.rs`,
`crates/z0-wallet/src/{send,light,subaddress,viewkey}.rs`.

## Notes and capabilities

A **capability** is a receive identity (the content of an address). A version 3 capability
holds:

| Field | Content |
|---|---|
| chain id | the network name, zero padded to 32 bytes |
| owner key binding | a 64 byte binding of the owner's ML-DSA-87 public key |
| nullifier secret binding | `H("z0.relation.nullifier-secret-binding.v2", chain, nf)` for the owner's secret `nf` |
| recipient key | the 1,568 byte ML-KEM-1024 encapsulation key |

A capability contains bindings of secrets, never the secrets.

A **note** is the opening of an output (`crates/z0-relation/src/note.rs`). On networks with note
version 3 (main and test) the opening is 418 bytes of framed fields: domain and version, chain
id, creation protocol version, asset id, amount, owner key binding, nullifier secret binding,
recipient key binding, serial, blinding, policy and a 4 byte subaddress tag.

| Object | Definition | Public? |
|---|---|---|
| Commitment | `H("z0.relation.note-commitment.v3", opening)` | yes, a leaf of the note tree |
| Nullifier | `H("z0.relation.note-nullifier.v2", chain, nf, commitment)` | yes, when the note is spent |
| Opening | the 418 bytes above | no, encrypted to the recipient |

The commitment hides the opening through its random serial and blinding. The nullifier can
only be computed with the owner's secret `nf`, and it does not reveal the commitment. A spent
note therefore cannot be matched to the output that created it.

## Encrypted outputs

Each output carries an envelope (`crates/z0-crypto/src/lib.rs`, `envelope.rs`):

1. ML-KEM-1024 encapsulation to the recipient key gives a shared secret and a 1,568 byte
   ciphertext.
2. A SHA3-512 KDF derives an AES-256-GCM key from the secret and a context that binds the chain,
   the protocol version and the output.
3. AES-256-GCM encrypts the opening. Its associated data includes the recipient key binding.

The envelope names no recipient. A wallet finds its notes by decapsulating every output with
its one ML-KEM key, whatever the number of its subaddresses. The payment proof shows that every
envelope byte is the correct encryption of the output's opening, so a sender cannot pay a
commitment the recipient is unable to open.

## Authorization

The owner of a note signs a message bound to the payment statement with ML-DSA-87 (FIPS 204,
context `z0 authorization v2`). The signature is checked inside the proof against the owner
key binding stored in the note, and neither the key nor the signature is published.

On main and test the owner key binding is the d2 binding: a SHA3-512 hash of the key's `tr`
value and of two Poseidon2 commitments, one to the expanded matrix A and one to NTT(t1 * 2^13),
the values FIPS 204 verification uses. Anyone who knows the public key can recompute it. It
lets the circuit verify the signature without expanding A from the key seed.

Knowing `nf` is not enough to spend: a spend needs both `nf` (for the nullifier) and the
signing key.

## The payment relation

A payment proof shows, for the statement and the context the ledger supplies:

1. every input note is a leaf of the note tree under the anchor (depth 32)
2. every input belongs to the spender: its nullifier is derived from the owner's `nf`, and a
   valid ML-DSA-87 signature by the bound owner key covers the statement
3. every input's origin record (creation height and kind) is in the origin tree at the
   reference height, and a reward output is at least 20,160 blocks old
4. every output commitment is the hash of a well formed opening for this chain, with a valid
   ML-KEM key, and every envelope is its correct encryption
5. per asset, the inputs equal the outputs plus the fee, with no overflow

The ledger adds what the proof cannot know: the anchor is a final root inside the anchor
window, the nullifiers are not spent, and the context is the one it derived itself.

### What is public and what is private

| Public | Private |
|---|---|
| that a payment exists, its block, its size | which notes are spent |
| the number of inputs (nullifiers) and outputs | the sender |
| nullifiers and output commitments | the recipients |
| the envelopes (fixed size per note version) | every amount |
| the fee | the owner keys and signatures |
| the anchor and the reference height | the Merkle paths and origin records |
| the attachment: address registrations and burns | the subaddress tags |

The fee is public because it moves value out of the private pool to the miner. The wallet
offers four standard fee steps (0, 0.00001, 0.0001 and 0.001 Z0) and warns about any other
value, because an unusual fee identifies its wallet.

The wallet builds every payment with one input and two outputs by default (the recipient and a
change note, which may have value zero), in random order. Payments of z0 wallets therefore share
one public shape. A payment with more inputs reveals its input count.

### Public by design

Block rewards (miner, development and founders' outputs) publish their openings so that
everyone can check issuance: role, amount and the full recipient capability. A later spend of a
reward note shows only a nullifier, so it is not linked to the reward. Rewards paid to one
capability are linkable to each other.

Staking is public at the level of bonds and totals: bond denominations, creation and
activation epochs, unbond requests, epoch budgets, claim amounts, eligible weight and vote
tallies. Owners, the link between a bond and its attestations, and the spending of rewards stay
private ([staking.md](staking.md)).

### Opt in disclosure

* A payment proof (`z0pay1...`) reveals one note's amount, recipient, serial and blinding to
  whoever receives it. It does not reveal the note's nullifier.
* An incoming view key (the ML-KEM seed and the address list) shows every incoming payment.
* A full view key (also `nf` and the owner public key) shows spends as well and derives new
  subaddresses. Neither can spend.

## Subaddresses

On note version 3 networks a wallet has one capability. A subaddress is a 4 byte tag inside the
note opening, seen only by the sender and the recipient (`crates/z0-wallet/src/subaddress.rs`):

```
k     = SHAKE256(framed "z0.wallet.subaddress.tag-key.v1", KEM seed)[0..32]
tag_i = PRP_k(i)        a 32 bit Feistel permutation of 8 SHAKE256 rounds, i >= 1
```

Index 0 has the zero tag. The address of subaddress i is the wallet's short address with
`tag_i` ([addresses.md](addresses.md)). Tags of one wallet look unrelated to anyone without the
key, but they share the registry handle, so the address strings themselves are linkable.

## Light wallets

A wallet without its own node can use a public node (`z0d --public-rpc`,
`crates/z0-wallet/src/light.rs`). Keys, view keys and scanning stay on the device: the wallet
downloads whole blocks and trial decrypts locally.

To spend, the wallet needs witness paths, and asking for them names the notes. Against a third
party node the wallet requests its real notes mixed with decoys, 8 commitments per request.
Decoys are real notes of the same kind, half drawn over the whole chain and half from the last
5,760 blocks. The wallet downloads block windows around decoys and real notes alike, in random
order. The node still learns that one of the 8 is being spent, and sees the submitted payment
and the client's IP address. A lying node can hide incoming payments, but it cannot spend and
never sees keys.

## Peer to peer

**Encrypted transport** (`crates/z0-node/src/transport.rs`). Every connection starts with a
handshake that combines an X25519 and an ML-KEM-1024 exchange. Each direction key is
`SHA3-256(label, transcript hash, X25519 secret, ML-KEM secret)`, so reading the traffic needs
both to be broken. Records are AES-256-GCM with at most 1 MiB of data, a per direction counter
as nonce and the length as associated data. Each direction rekeys after 2^20 records or 1 GiB.

**Identities.** Each node has a long term ML-DSA-87 key. Identities are exchanged inside the
encrypted channel, so a passive observer never sees them, and the dialer reveals its own only
after checking the responder's. An operator may pin outbound peers by fingerprint
(`host:port#<64 hex>`). Pinning is never an allowlist: inbound peers are not checked.

**Dandelion++** (`crates/z0-node/src/dandelion.rs`). A new payment first travels a stem, one
outbound peer at a time, then is broadcast (fluff).

| Parameter | Default |
|---|---|
| Epoch (stem relay and mode re-chosen) | 600 s |
| Fluff probability per node and epoch | 0.1 (expected stem length 10) |
| Embargo | 30 s plus an exponential extra of mean 15 s, extra capped at 60 s |

The origin never fluffs first. Each hop verifies the proof before forwarding. A node that has
not seen its stem payment fluffed when the embargo expires fluffs it itself. While embargoed, a
payment stays out of the node's block templates, since mining it would reveal a stem node.

**Tor.** `z0d --proxy host:port` sends every outbound connection through SOCKS5, with host
names (including `.onion`) resolved by the proxy.

## Wallet at rest

The wallet file is encrypted with AES-256-GCM under a key derived by Argon2id from the
passphrase. Only the format, the network name and the KDF parameters are in plain text. The 24
word recovery phrase encodes 256 bits of entropy from which all keys are derived with SHAKE256.

## Known limits

* Message sizes and timing on the wire are visible. A payment message is recognizable as a
  payment by its size.
* Peers see each other's IP addresses. Dandelion++ makes it harder to find the origin of a
  payment, but an adversary that controls the origin's stem relay learns it. There is no
  automatic peer discovery with eclipse resistance: operators choose their peers.
* The input count, output count, fee, anchor and reference height of every payment are public
  for ever.
* Reward outputs are public. Pools that want unlinkable payouts use a separate capability per
  payout.
* Two subaddresses of one wallet are linkable by anyone who sees both address strings.
* A public node used by a light wallet learns that one of 8 notes is being spent and sees the
  submitting IP address.
* The wallet's own node learns exactly which notes it spends. Run the node yourself.
* A compromised device reveals everything the wallet knows.
