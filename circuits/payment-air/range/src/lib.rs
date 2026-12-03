//! z0-range: the variable range checker and the bitwise-operation lookup used by the payment and
//! stake AIRs, vendored from OpenVM v2.1.0 (`openvm-circuit-primitives`, commit 05f3b73,
//! `src/var_range` and `src/bitwise_op_lookup`; MIT OR Apache-2.0, see LICENSE-MIT and
//! LICENSE-APACHE).
//!
//! Why: the AIRs must compile against two proof backends in one z0d (upstream stark-backend
//! v2.1.0 and the z0 fork's `zk` build). OpenVM's primitives crate is bound to the upstream
//! backend, so the two AIRs we use are kept here, generic over whichever `openvm-stark-backend`
//! this crate is built with (`range/` for the upstream source, `range/zk/` for the fork).
//!
//! Changes from upstream, none of which touch the AIRs (constraints, widths, buses, names): the
//! `Chip` impls (CPU proving-context helper), the CUDA trace generators, the column-name
//! reflection (`ColumnsAir`, `StructReflection`), the tests and the `tracing` span are removed.
//! Consumers import this crate under the name `openvm_circuit_primitives`
//! (`openvm-circuit-primitives = { package = "z0-range", .. }`), so their sources are unchanged.

pub mod bitwise_op_lookup;
pub mod var_range;
