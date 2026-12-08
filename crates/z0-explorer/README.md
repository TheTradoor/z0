# z0-explorer

A block explorer over one z0d node: server-rendered pages and a read-only JSON API built from a
fixed list of public z0d methods.

## Structure

1. `model`: the JSON model of every page (`/api/page/<name>`).
2. `html`: page rendering from the model.
3. `history`: the local store behind the charts.
4. `addr`, `pools`: parent-chain treasury addresses and pool share pages.

## Place in the system

Shows only public chain data: blocks, reward notes, supply, mining, staking and, for a payment,
its block, fee, sizes, nullifiers and output commitments. The node's RPC token stays in this
process; bind to localhost (the default) or run it behind a reverse proxy.

## Tests

`cargo test -p z0-explorer`. Documentation: `docs/explorer.md`.
