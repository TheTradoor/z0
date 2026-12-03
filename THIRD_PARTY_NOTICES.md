# Third party notices

z0 is released under the MIT license ([LICENSE](LICENSE)). The following parts of this
repository come from other projects and keep their own licenses and notices.

| Path | Origin | License |
|---|---|---|
| `stark-backend/` | OpenVM STARK Backend v2.1.0, modified ([NOTICE](stark-backend/NOTICE)) | MIT OR Apache-2.0 |
| `stark-backend/vendor/p3-baby-bear`, `p3-monty-31` | Plonky3 0.4.3, modified | MIT OR Apache-2.0 |
| `circuits/payment-air/range/` | OpenVM v2.1.0 `openvm-circuit-primitives` (range checker, bitwise lookup) | MIT OR Apache-2.0 |
| `vendor/openvm-circuit-primitives-derive/` | OpenVM v2.1.0 | MIT OR Apache-2.0 |
| `vendor/qpow-math/` | Quantus Network chain, `qpow-math` (test cross check only) | MIT |
| `patches/quantus/` | a patch for the Quantus Network chain node | MIT |

Each of these directories carries the original license texts. Crates fetched from crates.io and
git sources (listed in `Cargo.lock`) are distributed under their own licenses.
