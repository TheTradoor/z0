# Registry updates (governance keys)

The anchor chain registry can change after genesis, without a hard fork, by an update that the governance key set signs and the chain schedules in public. The treasury addresses cannot: they are fixed at genesis and change only by a hard fork.

## Key set

The genesis file pins the key set (network.json or genesis.json `governance`):

| Field | Meaning |
|---|---|
| `keys` | ML-DSA-87 public keys (hex), 1 to 5, distinct |
| `threshold` | distinct signatures an update needs. `z0d genesis` defaults to 2 when more than one key is given and to 1 for a single key. A single-key set is accepted |
| `delay` | least number of blocks between the block that includes an update and its activation: 20,160 on main and test (one week at 30 s), 20 on dev |

Main and test refuse to start without a key set, with another delay, or with a deterministic dev key. `z0d genesis` takes `--governance-key <hex or file>` (repeat for each key) and `--governance-threshold`. On a dev network the default is three deterministic dev keys (not secret).

The key set is part of the genesis parameters, so it is bound into the validation tag and the genesis.

## What an update can do

| Action | Payload |
|---|---|
| `set_treasury` | refused by consensus: treasury addresses change only by a hard fork. A chain added later brings its own treasury, fixed from then on. |
| `add_chain` | one anchor chain spec in the `anchoring.chains` format. Its header format must be implemented, its id unused, and the registry must stay valid. |
| `disable_entry`, `enable_entry` | one anchor chain id. Disable sets its deactivation to the activation height, enable clears it. |
| `rotate_keys` | a new key set and threshold (same rules as genesis). |
| `cancel` | the sequence number of a pending update. Takes effect in the block that includes it, before the target activates. |

## What an update can never do

There is no action for, and no code path from an update to: emission, the supply cap, issuance or its split, fees, proof suites and their keys, consensus rules (targets, block time, families, limits, finality), the delay itself, or any note or balance. Changing those needs a new release with a protocol activation.

## What the key set can do to the network

1. `disable_entry` on the only chain of a family stops that family after the delay, because its seals can no longer carry a passing anchor.
2. `add_chain` can register a chain with a low difficulty floor, which lowers the cost of anchoring that family.
3. `rotate_keys` hands all of the above to another key set.
4. Every update is public on chain for the whole delay (20,160 blocks on main, one week at the block target) and can be cancelled by the key set during that time. Nobody else can cancel it. Nodes that reject an update have to run different software.
5. Who holds the keys and how many keys the mainnet genesis has is not recorded in this repository (`threat-model.md`).

## Rules

An update is `{sequence, activation_height, action, payload, signatures}`, carried in a block as a stake transaction of kind 7 with no proof and no fee. In a block at height h:

* `sequence` is the number of updates already included on that branch (strict order, no replay).
* At least `threshold` signatures by distinct keys of the key set in force at h (key indexes strictly increasing), each over the update without its signatures, in the context of the chain id, protocol version and validation tag.
* A cancel has `activation_height = h` and names an earlier update that is not a cancel, not cancelled, and not yet active.
* Any other update has `h + delay <= activation_height <= h + delay + 525,600`.

The registry at height h is the genesis registry plus every uncancelled update with `activation_height <= h`, in sequence order. Every header keeps the update list of its own branch, so a reorg across an activation uses the registry of the new branch. The list is part of `state_digest` (version 7, only on chains with a key set).

## Tools

* `z0-wallet governance sign` signs an update offline with one key and writes the update with the signature added. Key holders sign the same file in turn.
* `submitregistryupdate {update_hex}` sends it to a node, which relays it like any stake transaction.
* `getregistry` shows the key set (fingerprints), the treasuries and anchor chains in force for the next block, pending updates with `blocks_left`, and the history. Pools and exchanges read the treasury scripts there. `getinfo` and `getanchorstate` report the values in force too.
