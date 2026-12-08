# Changelog

All notable changes are recorded here. Versions follow semantic versioning; consensus changes
are listed with the height or genesis at which they take effect.

## [Unreleased]

## [0.1.0-premainnet.3] - 2026-12-08

### Changed

- Difficulty: an algorithm mining alone keeps a gap of half its spacing, so its target
  rises with its hashrate.
- Difficulty: a silence eases an algorithm to the easiest target and no further.
- Both rules apply from `WorkParams::rules_v2_height`: block 1,200 on the one-day
  pre-mainnet chain, the genesis on the public mainnet.

## [0.1.0-premainnet.2] - 2026-12-08

### Fixed

- Wallet: a wallet file scanned on an earlier chain is scanned again from the genesis of the
  running network. The wallet records the genesis time it was scanned under and compares it
  with the node at every sync.

## [0.1.0] - initial release

First public release of the z0 node, wallet and explorer. Node `z0d`, consensus and ledger crates, wallet CLI and RPC server, desktop wallet and block explorer
for the main, test and dev network profiles.
