# Short addresses: a capability registry

Status: implemented. The main and test profiles run note version 3 with the registry open from
genesis: a registration burns 0.01 Z0 and a block holds at most 32 registrations
(`crates/z0-node/src/profile.rs`, `REGISTRY`). The text codec is in
`crates/z0-address/src/short.rs`, the registry state in `crates/z0-ledger/src/registry.rs`, and
the wallet registers, resolves and pays short addresses (`wallet.md`, `exchanges.md`). The
sections below are the design as it was written before the implementation. Where they say
"proposal" or describe work to be done, read them as the design record. Decisions are in
section 7.

## Summary

* A z0 address today is about **2,880 characters** because it carries the receiver's
  ML-KEM-1024 public key (1,568 bytes). A sender must encrypt the payment to that key, so an
  address cannot simply be a hash the way a transparent chain's (Quantus: 49 characters) can.
* Squeezing the long address itself gains little: the KEM key alone is 1,568 bytes and the
  smallest possible full address is about **2,630 to 2,730 characters** (section 1). The rule
  "no weaker fallback" rules out a smaller KEM.
* **Proposal: register the full receive identity (the "capability") on chain once, and use a
  32-byte hash of it as the address.** The short address is **62 characters** on mainnet
  (`z01` + 59), fits a small QR code and has a strong Bech32m checksum. A sender's wallet looks the hash up in chain data and checks that the capability
  it gets hashes to the address, so no node can substitute a key.
* **Subaddresses** become the registered base plus a 4-byte tag (69 characters), with no extra
  registration: an exchange registers once and gives every customer a different short deposit
  address.
* **Privacy:** the address already reveals the capability to whoever holds it, so publishing it
  in a registry links nothing new, as long as subaddresses are not registered one by one. The
  real risk is the **lookup**: a node asked "what is address X?" learns whom you are about to
  pay. Wallets resolve through their own node (the desktop default already runs one), and light
  wallets download whole buckets of the registry over Tor.
* **Block size:** block reward openings name the miner's registered capability by its 32-byte
  handle instead of repeating 1,789 bytes, and the development fund's capability is implied by
  the network. An empty block falls from **4,486 to about 790 bytes** (about 670 if reward
  commitments are recomputed instead of stored): from about 4.7 GB to under 0.85 GB a year at
  30 s blocks.
* **Cost and spam:** a registration rides on an ordinary payment as a public attachment and
  burns a fixed fee (recommended 0.01 Z0), at most 32 registrations per block. A miner's first
  block registers its payout capability for free. Anyone may register anyone's capability
  (the result is the same entry), so a sender can register a new user's address with the first
  payment.
* **Long addresses keep working** forever and need no registration. Short and long addresses
  produce identical payments on chain.

## 1. What is in an address today, and what a sender needs

### 1.1 Byte breakdown

`RecipientCapability::to_bytes()` (`crates/z0-relation/src/capability.rs`) is a sequence of
frames, each a 4-byte big-endian length followed by the bytes:

| Field | Bytes | With frame | What it is | Does a sender need it? |
|---|---|---|---|---|
| Domain string `z0.relation.recipient-capability.v2` | 35 | 39 | says "this is a capability" | no: constant, implied by the address version |
| Capability version | 2 | 6 | currently 2 (v3 with the d2 binding) | yes, 1 byte is enough |
| Chain id | 32 | 36 | network name, zero padded | only to refuse other networks: the prefix (`z0`, `z0t`, ...) plus a 4-byte tag would do |
| Owner key binding | 64 | 68 | `SHA3-512(ML-DSA-87 public key)`; on mainnet the d2 binding (`payment-air/DESIGN.md` 10.2), also 64 bytes | **yes**: the note commits to it; only the owner's signature can spend |
| Nullifier secret binding | 64 | 68 | `H(chain, nf)`; ties the note to the receiver's nullifier secret | **yes**: the note commits to it |
| ML-KEM-1024 encapsulation key | 1,568 | 1,572 | `t` (1,536 bytes, 1,024 coefficients of 12 bits) and the seed `rho` (32 bytes) | **yes**: the envelope is encrypted to it |
| **Total** | 1,765 | **1,789** | | |

The address (`crates/z0-address`) is `version byte 0x01 || capability` = 1,790 bytes, jumbled
with F4Jumble (so every character depends on every byte) and written in Bech32m: 2,864 data
characters plus the prefix, the separator `1` and a 6-character checksum. That is 2,873
characters on mainnet (`z0`), 2,876 on the dev network (`z0dev`).

Note that the address does **not** contain the ML-DSA-87 public key (2,592 bytes) or any
signature data: only its 64-byte hash. The owner key is already "committed by hash", and the d2
key binding keeps it that way. Almost the entire address is the KEM key.

### 1.2 The smallest full address

What a sender really needs: a version, a network check, the owner binding, the nullifier binding
and the KEM key.

| Variant | Bytes | Characters (mainnet) | Saving |
|---|---|---|---|
| Today | 1,790 | 2,873 | |
| Drop the frames and the domain string, chain id as a 4-byte tag | 1 + 4 + 64 + 64 + 1,568 = 1,701 | 2,731 | 5% |
| ... and merge the two bindings into one 64-byte `H(owner binding, nullifier binding)` (a relation change: the spend proves both preimages) | 1,637 | 2,629 | 9% |
| ... and pack the KEM coefficients in base 3,329 instead of 12 bits (11.70 bits each) | about 1,600 | about 2,570 | 11% |

So "the KEM key plus a hash of the owner key" is about 1.6 KB and still about **2,600
characters**. It is not short by any human standard, it does not fit a phone-scannable QR code,
and the 9% to 11% variants need a relation change for a small gain. Not worth a format change
on its own.

Why not a smaller KEM: post-quantum KEMs at the ML-KEM-1024 level all have keys of a kilobyte or
more (FrodoKEM and HQC larger, Classic McEliece far larger). Schemes with tiny keys (isogeny based)
are either broken (SIKE) or far slower and less trusted (CSIDH). A lower ML-KEM parameter set
(ML-KEM-768: 1,184 bytes) would save a quarter and break the design rule "no weaker fallback".
The only way to a short string is to **not carry the key in the address at all**.

## 2. The design: a capability registry

### 2.1 The idea

A wallet publishes its full capability on chain **once**. The chain keeps a table:

```
handle (32 bytes)  ->  capability (about 1.7 KB), height of first registration
handle = SHA3-256(frame("z0.registry.handle.v1") || chain_id || capability)
frame(x) = 4-byte big-endian length || x
chain_id = the 32-byte chain id; capability = the canonical `RecipientCapability::to_bytes()`
```

The short address is the handle. To pay it, a wallet finds the capability in the table and
**checks that it hashes to the handle**. Whoever served the data cannot cheat: a different
capability has a different hash. The registry only has to be available, not trusted.

The handle is computed from the capability, so a wallet knows its own short address before
registering, and the same capability always has the same short address.

### 2.2 Short address format

```
short address = hrp "1" data checksum                       (Bech32m, BIP-350)
hrp           = "z0" | "z0t" | "z0dev"                    (as for long addresses)
data          = 5-bit groups of (version || handle [|| tag])
version       = 0x10  registered handle
                0x11  registered handle + 4-byte subaddress tag (section 2.5)
```

| Form | Payload | Characters (mainnet) | Example shape |
|---|---|---|---|
| Short address | 1 + 32 bytes | 62 | `z01` + 53 data + 6 checksum |
| Short subaddress | 1 + 32 + 4 bytes | 69 | |
| Long address (unchanged) | 1 + 1,789 bytes | 2,873 | version `0x01` |

* **Checksum.** Below 90 characters BIP-350's full guarantee applies: any error in up to 4
  characters is detected (the long address only gets the weaker 1-to-2-character guarantee,
  `crates/z0-address` docs). After decoding, a wallet also requires the handle to be registered
  on its chain, so a typo that survives the checksum almost surely names no registered handle.
* **No F4Jumble** is needed: the handle is already a hash, so every character depends on the
  whole capability.
* **Distinguishing forms.** The version byte tells long from short; a wallet accepts both
  wherever it accepts an address. `looks_like_address` is unchanged.
* **Display.** The whole short address fits on one line, so wallets show all of it; the
  `short_form` fingerprint (`z01abcdefgh...stuvwxyz`) stays for lists.
* **No checkphrase** (decision, 2026-12-02). An earlier draft showed five words derived
  from the handle next to the address. It is dropped: below 90 characters the Bech32m checksum
  already detects every error in up to four characters, and a second way to read an address is
  a second thing to get wrong.

**Why 32 bytes.** The attack that matters is a second preimage: making a capability whose handle
equals someone else's handle. Registration is first come, and a registered handle can never be
replaced, so the attacker would have to win before the victim registers, against a 256-bit hash
(2^256 classically, about 2^128 with Grover's algorithm). A collision (two capabilities of the
attacker's own with one handle, about 2^128 classically, about 2^85 with the BHT quantum
algorithm) only lets attackers confuse themselves: the chain stores whichever was registered
first. A 24-byte handle (49 characters, the length of a Quantus address) would give 2^96 against
a quantum second preimage, which is far beyond practice but below the 128-bit post-quantum target
the rest of z0 is built to. the design rule "no weaker fallback" points to 32 bytes; see
question Q1.

### 2.3 Registration

**Format.** A registration is a public **attachment to a payment statement** (new statement
version in v3):

```
attachment   = version u8 (1) | count u8 (1..=32) | count x entry
entry        = length u16 | canonical v3 capability bytes (for this chain)
```

The attachment is part of the public statement, so the statement digest that the spender's
ML-DSA signature covers (`authorization_context`, computed by the verifier from public bytes,
`payment-air/DESIGN.md` P2) binds it. No circuit changes: the proof does not look inside the
attachment. A miner or relay cannot strip or swap it without invalidating the signature.

**Validity (consensus).** Each entry must decode with `RecipientCapability::from_bytes` for this
chain (including the ML-KEM public key check), be capability version 3, and have a handle that
is not yet registered and not repeated in the block. The payment's public fee must be at least
the normal fee plus `count x REGISTRATION_BURN`; the burn part is destroyed (it goes to the
public burn of emission v2, `issuance.md` "Burns"), not to the miner.

**Who may register.** Anyone may register any valid capability. Registering is not ownership:
the entry is the same no matter who submits it, and a handle can only ever point to the
capability it is the hash of. This solves the first-payment problem: a new user with no coins
gives the first sender their long address (or a short address plus the long one as fallback),
and the sender's wallet can register it as part of the payment. It also lets exchanges, pools
and merchants register for their users.

**Spam and cost.** Every node keeps every entry forever (about 1.74 KB each), so registrations
must cost something.

* A fixed **burn** per entry, recommended **0.01 Z0** at launch (Q3). One million junk entries
  (1.7 GB on every node) would cost 10,000 Z0. Burning instead of paying the miner stops a miner
  from filling its own blocks with free registrations.
* At most **32 entries per block** (Q4): at most 56 KB a block. Entries also count against the
  block byte limit.
* No refundable deposit: a deposit needs ownership proofs and a deregistration rule, and
  deregistering would break addresses people still hold.
* No expiry or renewal (section 5.3).

**Miners: free implicit registration.** A coinbase reward opening may name its capability in
full; doing so registers it at no cost (one per block, paid for with proof of work). Every later
block uses the 32-byte handle (section 4). The rule as built: on a chain with note version 3 and
an open registry, the first miner opening of a block in full form registers its capability after
the block's payments, with no burn. It is skipped when the handle is registered already, when a
payment of the same block registers it (that payment pays its burn as usual), and when the
block's paid registrations already reach the limit of 32. It counts against that limit, enters
the registry tree and the state digest like any entry, and leaves with the block in a reorg.
A block with several miner notes names every miner by handle, so it registers nobody.

**Showing a short address.** A wallet shows both forms from the start, the short one marked
not usable until its registration is final (finality depth on mainnet). The CLI prints both at
`create` and `address`, the wallet server returns both with `short_usable`, and the desktop
wallet shows a "Not usable yet" mark on the receive screen. A
sender whose wallet cannot find a handle gets a clear error ("this address is not registered
yet; ask for the long address") and nothing is sent: an unregistered short address cannot lose
funds. If a reorganisation removes a registration, anyone can register the same capability
again and the handle comes back unchanged.

**Automatic registration (wallets).** A version 3 wallet can register itself with an
outgoing payment: when its address is not registered, no payment of the wallet is waiting to be
mined, the payment is not a burn, and the spendable notes cover amount + fee + burn, the payment
carries the registration and the burn is added to its fee (`z0_wallet::auto_register`; the CLI
`z0-wallet send` does it only with `--auto-register` and prints the burn first). On main and
test the wallet pays the burn of its own network profile and refuses a node that reports
another amount. No extra payment, no extra proof, and
nothing more is revealed than by a separate registration (3.1, item 3).

**Registration with the first funds** (`z0_wallet::auto_register_when_funded`). A wallet that
only receives registers with a payment to itself once one note covers the fee floor and the
burn. The desktop wallet does it at sign in, on by default (Settings, Short address, off
turns it off). The CLI does it with `z0-wallet receive --auto-register` and the wallet server
with `--auto-register`. Otherwise it is explicit: `z0-wallet send --to self --amount 0
--register`, or `register_address` on `z0-wallet-rpc` (2.8). Exchange withdrawals never
register on their own. Deviation from the plan: the desktop wallet holds no spending keys after
sign in, so it registers then and not after each scan, and its sends do not register (they
spend one note, the automatic rule looks at eight).

### 2.4 Collisions

* **Between honest wallets:** 32-byte hashes of different capabilities do not collide in
  practice (birthday bound 2^128).
* **On purpose:** see 2.2. A second registration of an existing handle is refused, so the first
  entry wins and stays.
* **Across networks:** the chain id is inside the hash and the prefix differs, so a test-network
  short address never resolves on mainnet.
* **Across forms:** long addresses (version `0x01`) and short addresses (`0x10`, `0x11`) cannot
  be confused, and the checksum covers the version.

### 2.5 Subaddresses

Today a subaddress keeps the wallet's KEM key and owner key and changes only the nullifier
secret (`crates/z0-wallet/src/subaddress.rs`). Registering every subaddress would be bad twice
over: one fee each, and the registry would publish that all of them share one KEM key and owner
binding, linking them for everyone (today only someone who sees both address strings can link
them).

**Proposal: tagged subaddresses.** A short subaddress is the wallet's registered handle plus a
4-byte tag:

* the sender resolves the handle to the wallet's primary capability, as for a short address;
* the payment note carries the tag inside its private opening, so only the receiver sees it,
  after trial decryption, and the wallet credits the payment to that subaddress;
* the tag is `PRP_k(index)`, a 32-bit keyed permutation (a small Feistel network keyed from the
  wallet's view secret), so tags reveal nothing about how many subaddresses exist and the
  wallet recovers the index by inverting it. A restored wallet needs no list of issued tags;
* all subaddresses spend with the primary nullifier secret. The nullifier already includes the
  note commitment, so notes stay distinct.

Properties: one registration for any number of subaddresses; scan cost unchanged (one
decapsulation per output); two subaddress strings of one wallet are linkable by anyone who sees
both (they share the handle), the same as today; payments to them are not linkable on chain.
Anyone holding the short address could form a subaddress with any tag; a payment to a tag the
wallet never issued is simply credited to that index. That is harmless.

Where the tag lives (Q6):

1. **A 4-byte field in the v3 note opening**: a 13th framed field after the policy, so the
   410-byte ordinary opening becomes 418 bytes (4-byte frame length + 4-byte tag). The proof
   does not constrain the tag beyond committing and encrypting it with the rest of the
   opening; zero means "no subaddress". Clean, and v3 changes the opening anyway. **Chosen.**
2. **Inside the 32-byte serial**, which the sender chooses freely: `serial = marker (4) || tag
   (4) || random (24)`. No relation change at all, so it could even be tried on the dev network,
   but a random serial matches the marker with probability 2^-32, and it gives a field two
   meanings.

**Unlinkable addresses** (for people who hand addresses to parties that must not be able to
link them) need separate capabilities with separate KEM keys, each registered on its own. Each
extra KEM key costs one more decapsulation per output when scanning. Wallets offer this as
"new unlinkable address", not as the default.

Existing v2 subaddresses (different nullifier secret per index) keep working as long addresses.

### 2.6 View keys

Scanning does not change: a wallet still finds its payments by trial decryption with its KEM
key, and the registry plays no part in it. Changes:

* the view-key file lists short addresses (handles) next to or instead of long ones;
* an incoming-only view key also carries the tag key `k` (it is not spend-sensitive), so a
  watch-only wallet attributes tagged payments to subaddresses and can form new tagged
  subaddresses. Today an incoming view key cannot derive subaddresses; with tags anyone can form
  them, so this is no longer a secret;
* a watch-only wallet can check its registration status, and can register the capability itself
  (the capability is public).

### 2.7 Payment-request URIs and QR codes

The `z0:` URI (`crates/z0-wallet/src/uri.rs`) accepts the short address unchanged in form:

```
z0:z01qqsp...?amount=1.5&label=Coffee%20shop      about 95 characters
Z0:Z01QQSP...                                     address only, 65 characters, QR alphanumeric mode
```

* An address-only QR code is version 3 or 4 (29 x 29 or 33 x 33 modules) in alphanumeric mode. A URI with an
  amount and a label is about 100 bytes in byte mode, version 5 or 6. Today's 2,876-character
  address needs a QR code above version 30 (more than 137 x 137 modules), which many phone
  cameras struggle with.
* `MAX_URI_LEN` can stay; the short form does not need it.
* Optional parameter `src=<https URL>` (recipient-hosted capability, section 6.4) for receivers
  who have not registered; the wallet fetches it and checks the hash, so the URL is trusted for
  availability only. Fetching it tells that web server you are about to pay, so wallets ask
  first.

### 2.8 Exchanges

* **Deposits:** one registration (plus the free implicit one if the exchange mines), then a
  tagged subaddress per customer (2.5): millions of deposit addresses, no extra registrations,
  attribution by tag after decryption, which is what the subaddress scan already does with the
  nullifier binding today.
* **Withdrawals:** the exchange's own node resolves customers' short addresses; nothing leaks.
* **Batch registration** (up to 32 capabilities per attachment, one burn each) for exchanges
  that want unlinkable deposit addresses with separate KEM keys, or that register on behalf of
  customers: `register_addresses` on the wallet server. A pool registers its miners this way
  (z0-poold `payouts.register_miners`), since a block pays only registered miners.
* `docs/exchanges.md` gains: accept long and short addresses on withdrawal, show short deposit
  addresses, run the RPC `resolveaddress` locally.

## 3. Privacy

### 3.1 Does registering link anything?

A registration publishes the capability, and the address (long or short) already gives it to
everyone the receiver shares it with. New:

1. **Everyone can list all registered capabilities**, not only the people a receiver gave its
   address to. Payment outputs on chain carry a commitment and an ML-KEM ciphertext; neither
   names the key. With the registry, an observer has the full list of keys to test ciphertexts
   against, so z0 now relies on ML-KEM ciphertexts **not revealing which public key they were
   made for** (key anonymity) for every registered user. `privacy.md` and `subaddress.rs` already
   assume it; the registry makes it load-bearing. **Question for the cryptographer
   (`crypto-review.md`):** confirm ML-KEM-1024 with z0's envelope (AES-256-GCM with the recipient
   binding in the AAD) is key-anonymous against chosen-ciphertext attackers.
2. **Registration time:** when a capability was registered, which roughly says when a wallet
   started receiving. Wallets can register early or let a sender register with a payment.
3. **The funding payment:** the payment that carries the registration is visible as "the owner
   (or a sponsor) of this capability spent a note now". Its inputs are hidden behind the
   nullifier and the proof, so this is a timing hint, not a link to past payments. Registrations
   are sent over Dandelion++/Tor like payments, so the IP is not linked either.
4. **Subaddresses:** with tags (2.5) the registry holds one entry per wallet, so nothing beyond
   what one address string reveals. Registering many subaddresses of one KEM key would link them
   publicly; wallets refuse to do that.
5. **Reward openings** are public already (`privacy.md`); naming them by handle changes nothing.

### 3.2 The lookup leak

To pay a short address the sender's wallet must fetch the capability. **A node asked for one
handle learns that this wallet is about to pay that receiver.** That is a who-pays-whom leak and
must be avoided by design.

| Option | Leak | Cost | Use |
|---|---|---|---|
| **Own node** (desktop default: built-in pruned node, `mainnet-plan.md` decision 11) | none: the registry is part of the node's state | the registry's disk (below) | **default** |
| **Remote node you control** | none beyond your own server | as above | advanced users |
| **Bucket download** from any node over Tor: fetch every entry whose handle starts with the same 12 bits (4,096 buckets) | the node learns one bucket, hiding the receiver among all entries in it | at 1 million entries, about 244 entries = 425 KB per lookup | light and phone wallets |
| **Full registry download** | none | at 100,000 entries 174 MB; the handle list alone is 3.2 MB | wallets with space, archival tools |
| **Private information retrieval** (lattice PIR such as SimplePIR or YPIR) | none (computational) | heavy server work; new code and assumptions | later, if light wallets dominate |
| **Remote single lookup** | **the node learns the receiver** | small | **never by default**; only for a node the user marks as their own |

Size per year (about 1.74 KB per entry: handle, compact capability, height; plus tree
overhead):

| Registrations per year | Registry growth |
|---|---|
| 10,000 (early mainnet) | 17 MB |
| 100,000 | 174 MB |
| 1,000,000 | 1.74 GB |
| maximum (32 per block at 30 s) | 58 GB, costing 336,000 Z0 in burns |

With tags, exchanges and merchants need one entry each, so 10,000 to 100,000 a year is the
realistic range.

Other rules for wallets:

* cache resolved capabilities in the address book (the long form is stored; the short form is
  its label);
* when a short address is pasted, resolve it at once from the local node; for bucket fetches,
  add a random delay and fetch dummy buckets so the timing does not point at the payment;
* never send a handle in a URL query or to a block explorer. The explorer shows registry
  entries, but wallets do not use it to resolve.

### 3.3 Mixing short and long addresses

* A payment to the short address and one to the long address of the same capability are
  **byte-for-byte the same kind of payment**. The chain cannot tell which form the sender used.
* A wallet that receives a long address computes its handle locally and shows "registered as
  z01..." when it is, so users see one identity, not two.
* The receiver cannot tell either; the only difference is in the sender's lookup (3.2).
* Reward openings are the only on-chain place where the form shows (full on first use, handle
  afterwards), and they are public anyway.

## 4. Reward openings by handle

Today every block carries two public reward openings (miner and development), each repeating the
full capability: `version 1 | role 1 | length 2 | capability 1,789 | amount 8 | serial 32 |
blinding 32` = 1,873 bytes plus a 4-byte frame (`crates/z0-ledger/src/issuance.rs`). That is the
3,754 bytes per block measured on the dev network (`mainnet-plan.md` 3.3, 83.7% of every block).

Reward openings on a chain with note version 3 (as built, `z0-ledger` `issuance::CompactRewardOpening`):

```
implied   = 2 | role u8 | slot u8 | amount u64 | serial 32 | blinding 32        75 bytes
by handle = 3 | role 0 (miner) | handle 32 | amount u64 | serial 32 | blinding 32   106 bytes
full      = 1 | role u8 | length u16 | capability | amount u64 | serial 32 | blinding 32   (miner only)
```

- **Implied.** The development capability (slot 0), founder 1 and founder 2 (slots 1 and 2) and the launch reserve of the genesis premine (slot 0) are fixed by the network parameters, so the block does not repeat them. On a version 3 chain these roles must use this form; a full opening for them is refused.
- **By handle.** The miner's capability is the one registered under the handle in an earlier block. The ledger resolves it against the parent's registry.
- **Full.** A miner whose address is not registered keeps the full opening, so mining needs no registration. The block registers the capability for free (section 2.3).

The openings are committed in the header's body root (`z0.mining.body.v2`) in the form the block carries them. Two encodings of one note (full and by handle) give two different body roots, so a sealed header fits exactly one of them and a relayer cannot re-encode a block into a second valid one.

The ledger expands a compact opening to the full one and runs the same reward checks on it (amounts, order, recipients, fees), so the note and every rule are the same in each form. RPC (`getblocks`) and the explorer serve the expanded, full openings: a wallet scans reward notes the same way on every network. A chain with note version 2 accepts only the full form and keeps its blocks byte for byte.

| Reward openings of one block | Bytes |
|---|---|
| Measured on the preview chain: four full openings (miner, development, two founders) | 7,476 |
| Version 3 chain, registered miner: 106 + 3 x 75 | 331 |
| Version 3 chain, miner not registered: about 1,873 + 3 x 75 | about 2,100 |

Each opening has a 4-byte frame in the block besides. Not built: serial and blinding derived by consensus from (role, slot, height, parent block id) instead of carried, which would save a further 64 bytes per opening (256 per block).

**What miners and pools do:** nothing beyond what they do now if they accept one larger block:
`getblocktemplate` with `payout` set to a short or long address works. If the capability is
registered, the template uses its handle; if not, the template uses the full form and that block
registers it. Pools register their payout capability once the same way. Registration is never a
step a pool must take: `payouts` entries whose address is not registered are left out of the
block and listed in `skipped` (docs/POOL-OPERATORS.md section 10), and an unregistered long
`payout` takes the whole block, which registers it. A pool that pays long addresses works
unchanged. Registering its miners (`register_addresses`) is optional and only lets more of them
be paid in the block. A miner who wants
separate payout addresses per rig uses separate capabilities (each registered once), not tagged
subaddresses: reward openings are public, so tags would not hide anything there.

Validator cost: one registry lookup per block. Reorgs: an opening "by handle" is valid only if
the registration is in the same branch, earlier; a reorg that removes the registration makes the
block invalid on that branch, as with any other dependency.

## 5. Consensus and migration

### 5.1 State

* **Registry:** handle -> (capability, first height). Stored in the node's indexed state
  (`mainnet-plan.md` phase 2, step 3), reverted on reorg like the nullifier set.
* **Commitment:** an append-only tree of `H(handle, capability)` in registration order (the same
  depth-32 SHA3-512 frontier as the note tree), its root and count in the next `state_digest`
  version. Finality votes sign `state_digest`, so a checkpoint snapshot carries a registry whose
  integrity is proven. Lookups need no Merkle proof (the handle is self-certifying); the root is
  for snapshots and fast sync.
* **Limits:** `MAX_REGISTRATIONS_PER_BLOCK = 32`, `REGISTRATION_BURN` (both profile parameters,
  changed only by activation height).

### 5.2 What depends on what

| Piece | Consensus change | Proof suite / relation change |
|---|---|---|
| Registry state, attachment, burn | yes (new statement version, state digest) | none: the attachment is public, outside the proof |
| Reward openings by handle | yes (new opening version) | none: reward notes are checked natively |
| Short address codec, resolving, URIs | no (wallet only) | none |
| Tagged subaddresses | no for option 2 (serial), yes for option 1 | option 1: the v3 note opening gets a 4-byte field (relation v3, payment-air v3 shapes) |
| Capability version 3 (d2 owner binding) | already planned | already planned (DESIGN.md 10) |

Only v3 capabilities can be registered, so the registry starts with relation v3 and the d2
binding. Nothing in it depends on the PQ128 suites or M5; it can be implemented and tested on a
dev network before them.

### 5.3 Pruning

* The registry is not prunable: an address may be paid years after registration. No expiry, no
  renewal: an address that silently stops working would be worse than the disk it costs.
* Registration attachments in old blocks are prunable below finality, like proofs: the state
  snapshot holds the registry.
* Bucket and full-registry downloads are served from state, not from blocks.

### 5.4 Activation and migration

* Mainnet starts with the registry and v3 reward openings at genesis; there is nothing to
  migrate.
* `z0-test` gets it in the release candidate (`mainnet-plan.md` phase 6) and tries it out: a wallet
  registering, a sender registering for a new user, an exchange with tagged deposits, a reorg
  that removes a registration, a light wallet resolving by bucket over Tor.
* The dev network keeps v2 capabilities, long addresses and full reward openings, byte for byte.
* **Long addresses keep working** on every network, for paying and for receiving, with or
  without registration. Wallets show the short address once the registration is final, and the
  long one under "show full address".

## 6. Alternatives considered

### 6.1 Hash-only address without a registry (like Quantus)

**Impossible for a private chain.** A transparent chain sends coins to an account id and the
receiver later proves it owns the matching key. In z0 the sender must create an encrypted
envelope that only the receiver can open, and that needs the receiver's KEM key; a hash does not
give the key back. Paying "to a hash" with no envelope would mean the receiver could not find
the payment by scanning, and the sender would have to deliver the note opening some other way
(6.4). The registry is exactly "hash-only plus a public place to find the key".

### 6.2 KEM-only or compressed long address (about 1.6 KB)

Pro: no new state, no lookup, no fee. Con: still about 2,600 characters (section 1.2), still a
QR code above version 30, needs a format change, and the larger savings need a relation change.
Not worth it alone. Kept in mind for v3: dropping the frames and domain string costs nothing
when the capability version changes anyway.

### 6.3 Human-readable names (DNS or ENS style)

Pro: `alice.z0` is easiest to type. Con: names are scarce, so they need auctions or renewals,
squatting and phishing rules, and someone who decides disputes; a typo in a name gives another
valid name (a hash-based address has a checksum). A name system can be built on top of handles
later (a name maps to a handle). Off chain, a DNS TXT record holding a short address works today
with whatever trust DNS deserves. Not part of this design.

### 6.4 Out-of-band exchange of the capability

Pro: no chain state at all. The receiver hosts its capability (a web server, a file, NFC, a
messaging app) and the address is the handle plus where to fetch it; the hash protects the
content. Con: the host learns who is about to pay; it must stay online; there is no single place
that always works. Supported as the optional `src=` URI parameter (2.7) for unregistered
receivers, not as the main design.

### 6.5 Registry index instead of a hash

The address could be the entry's position in the registry plus a short check (for example 5
bytes of index and 8 bytes of hash: 13 bytes, about 32 characters). Pro: shorter than Quantus.
Con: an index exists only after the registration is final, so a wallet cannot know its address
in advance; a reorg could assign the same index to another entry before finality; and it reveals
the registration order. The 32-byte hash is self-certifying and stable; 62 characters is short
enough.

### 6.6 Deposits instead of burns, expiry

Rejected in 2.3 and 5.3: refunds need ownership proofs and deregistration, and expiry breaks
addresses.

## 7. Open questions

| # | Question | Recommended answer |
|---|---|---|
| Q1 | Handle length | **32 bytes** (62 characters). 24 bytes (49, like Quantus) is safe in practice but below the 128-bit post-quantum target, against the "no weaker fallback" rule. |
| Q2 | Checkphrase | **No** (2026-12-02): the Bech32m checksum covers typos. |
| Q3 | Registration fee | **0.01 Z0 burned** per entry, a profile parameter. Burned, not paid to the miner. |
| Q4 | Registrations per block | **32**, also counted against the block byte limit. |
| Q5 | Who may register | **Anyone, any valid v3 capability** (the entry is the same whoever pays), so senders and exchanges can register for new users. |
| Q6 | Subaddress tags | **Tagged subaddresses with a 4-byte field in the v3 note opening** (option 1). Unlinkable addresses are separate registered capabilities. |
| Q7 | Lookups | **Own node by default; bucket download over Tor for light wallets; never single remote lookups by default.** PIR later if needed. |
| Q8 | Free miner registration in the coinbase | **Yes**, one per block. |
| Q9 | Reward commitments | **Recomputed by validators, not stored** (saves 128 bytes a block). |
| Q10 | Expiry | **None.** |
| Q11 | Dev chain | **Unchanged.** The registry starts with relation v3 on a dev network, then `z0-test`, then mainnet genesis. |
| Q12 | Cryptographer | Add to `crypto-review.md`: ML-KEM-1024 key anonymity with z0's envelope (3.1), and the 32-byte SHA3-256 handle as a binding commitment to the capability. |

## 8. Implementation plan

Decisions (coordinator, 2026-12-02):

* The tag is unconstrained in the circuit; zero means no subaddress.
* Both key modes (d2 and the v1-binding fallback) use the version 3 opening: one opening.
* Statement v3 (v2 plus the attachment bytes, possibly empty) is frozen together with the
  opening.
* The handle function lives in `z0-relation`; `z0-address` re-exports it.
* Version 2 capabilities, notes and statements stay byte for byte (dev chain).

What changes circuit bytes, and so must be final before the PA2/SA2 key export, is the opening
layout only (steps 1 to 3). The registry, the reward openings, the RPCs and the wallet are
outside the proofs.

| Step | Where | What | State |
|---|---|---|---|
| 0 | `z0-address` | Short address codec (`0x10`, `0x11`), vectors from an independent Python implementation, every 1- to 4-character error | done |
| 1 | `z0-relation` | Capability version 3 (`recipient-capability.v3`; the owner binding is given by the caller: d2 or `SHA3-512(pk)`); note version 3 (`note-opening.v3`, `note-commitment.v3`, 13th framed field = tag, 418 bytes; nullifier and binding domains unchanged, the commitment separates the versions); `registry_handle`; `PaymentAttachment` (kinded entries: registrations and burns); `burn_capability` | done |
| 1b | `z0-relation` `payment.rs` | `PaymentStatement` gets the attachment (statement v3 = v2 fields + one framed attachment field under `payment-statement.v3`). Adding the field breaks every struct literal, including `payment-air/tests/common/fixture.rs` and `pool/src/bin/z0-poold/nodecheck.rs`, so it landed together with a one-line edit in those two repositories | done |
| 2 | `payment-air` | `checks.rs` `mod opening` (domain v3, version 3, 13 fields, `LEN` 418), `payment.rs` (lengths, envelope ciphertext = 418 + 16, GCM plaintext length), `aes_air.rs` (27 AES blocks per envelope instead of 26), sponge absorb lengths; new shapes, manifests and `params_id` for every kind | done (DESIGN 19); the version 3 key package is still to be exported |
| 3 | `stake-air`, `z0-stake` | `StakeParams` carries the chain's note version: bond creation takes inputs of that version only and bond exit pays a note of that version (`z0-stake/src/transport.rs`). `create.rs` / `exit.rs` have one program per note version; the stake key manifest names version 3 as a third number on its `params` line (`params 2880 20160 3`), and a node refuses stake keys of another note version. The attestation program and key do not change. SA2 keys for note version 3 are a new export (mainnet-plan.md, phase 5) | done |
| 4 | `z0-ledger` | Note version as a chain parameter (origin records carry it); registry state and its tree, `state_digest` v6, attachment validation, registration burn and burn outputs (issuance.md "Burns"), limits, reorg revert, journal open with these rules | done |
| 4b | `z0-ledger`, `z0-node` | Reward notes of a version 3 chain are version 3 notes; compact reward openings (section 4): fixed recipients implied, the miner by registered handle, full only for a miner that is not registered. Template and genesis builders produce them, RPC and explorer serve the full openings | done |
| 5 | `z0-node` | Profile parameters, store and snapshots, mempool, RPC `resolveaddress` and `getregistrybucket`, `getblocktemplate` opening form, explorer fields; docs | after 4 |
| 6 | `z0-wallet` (+ CLI, wallet RPC, GUI) | Version 3 capability (owner binding from the payment suite), tag = `PRP_k(index)`, register and wait for finality, resolve and verify, credit by tag, view keys, URIs, address book; `exchange_e2e` with short tagged deposit addresses | done for the wallet core, the CLI and the wallet RPC (`version_3_exchange_registers_takes_short_tagged_deposits_and_burns`). Not done: the GUI, `z0:` links and address book entries with short addresses, registration without an explicit call, staking with version 3 notes |

Tests on the way: refusal fixtures (wrong chain, duplicate, version 2 capability, missing burn,
33 entries, by-handle opening to an unregistered handle), a reorg that removes a registration,
a restored wallet that attributes tags with no list, and a dev-chain replay that stays
byte-identical.
