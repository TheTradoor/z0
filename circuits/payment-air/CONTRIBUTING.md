# Contributing

## Reporting

1. Security issues: follow `SECURITY.md` of the z0 repository. Do not open a public issue.
2. Bugs: state the version or commit, the network profile, the command or RPC call, what you
   expected and what happened. Logs and a minimal reproduction help.
3. Consensus or cryptography changes start as an issue that states the rule, the reason and
   the effect on existing chains before any code is written.

## Changes

1. One topic per pull request. Keep refactoring apart from behaviour changes.
2. Build and test with the pinned toolchain and `--locked`. Run `cargo fmt --all` and
   `cargo clippy --locked --all-targets -- -D warnings` before submitting.
3. Tests must be meaningful: invalid inputs, boundary transitions, overflow, monetary
   conservation, reorganisations and reproducibility. A change to consensus rules comes with
   tests for both the accepted and the refused case.
4. Generated test vectors come with the command that generated them and, where possible, an
   independent reference implementation.
5. Do not replace a cryptographic or consensus check with a weaker stand-in, not even behind a
   feature flag that a release build could enable.

## Style

1. Source files and documentation are plain ASCII, except where a format requires otherwise
   (test vectors, upstream files, user-facing strings).
2. Comments explain invariants, units, rounding, security assumptions and decisions that are
   not obvious. They do not narrate the code.
3. Documentation separates specification requirements, implementation status, measured results
   and open questions. A security property that is not implemented and checked is not described
   as one. Benchmark reports name the hardware, the software versions and the commit.
4. Preserve upstream attribution, citations and licence notices.

## Commits

1. The subject is a short noun phrase that names the completed change, for example
   "Fee floor in the wallet".
2. The body states what changed, the relevant context and how it was validated, in factual
   sentences.
3. Use your own name and address as author. Do not add co-author or reviewer lines for people
   who did not take part.

## Licence

Contributions are accepted under the licence of the repository they are made to.
