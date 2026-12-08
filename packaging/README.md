# Packaging

Phase 0 of `docs/mainnet-plan.md` (section 3.4, step 2 of section 5). Nothing here is used by
the dev servers; their units stay as deployed (`docs/deployment.md`).

| Path | What |
|---|---|
| `systemd/z0d@.service` | node, one instance per network (`z0d@main`, `z0d@test`) |
| `systemd/z0-wallet-rpc@.service` | exchange wallet API, own user, passphrase and node token as systemd credentials |
| `systemd/z0-explorer@.service` | optional explorer, `DynamicUser`, localhost only |
| `systemd/env/{main,test,dev}.env` | ports and peers, installed as `/etc/z0/<network>.env` |
| `systemd/sysusers.d/z0.conf` | the `z0` and `z0-wallet` system users |
| `windows/README.md` | Windows service notes |
| `repro/build.sh` | reproducible-build check: two clean builds, SHA-256 compared |
| `desktop/build.sh` | desktop wallet: Linux tarball, Windows zip, macOS app (`linux`, `windows`, `macos`) |
| `release/build.sh` | node, wallet, exchange, pool and miner archives for Linux and Windows with a quickstart README and SHA256SUMS (`--targets`, `--network`) |

## Current limits (until phase 1 and 2 land)

1. z0d has no `--network` flag yet. The instance name only picks the data directory and the env
   file. A fresh data directory gets a `network.json` with the **dev** values on first start
   (`NetworkParams::load_or_create`), so `z0d@main` today runs a dev-shaped network named
   `z0-dev`. Do not run these units for anything but testing until the profiles exist.
2. z0d takes the positional form `z0d [--proxy h:p] <data_dir> <rpc> <p2p> [peer ...]`; the
   unit builds it from the env file.
3. z0d re-verifies the whole chain on start, so `TimeoutStartSec=infinity`.

## Hardening choices

All three services: a dedicated user (z0d and the wallet RPC as fixed system users, so their
files survive upgrades; the explorer as a dynamic user), `NoNewPrivileges`, `ProtectSystem=strict`
with only the unit's `StateDirectory` writable, `ProtectHome`, `PrivateTmp`, `PrivateDevices`
(keeps `/dev/urandom`, which z0d reads today), no capabilities, `@system-service` syscall
filter, `MemoryDenyWriteExecute` (no JIT anywhere), `UMask=0077`, `Restart=on-failure`.

The wallet RPC and the explorer get z0d's `rpc-token` through `LoadCredential`, so they never
need read access to `/var/lib/z0d`. The wallet passphrase comes from a root-only file the same
way. The wallet RPC and explorer may only talk to localhost (`IPAddressAllow=localhost`); the
node needs the network and has no IP filter.

## Release tarball layout

One tarball per target, `z0-<version>-<target>.tar.gz` (targets `x86_64-linux-gnu`,
`aarch64-linux-gnu`; Windows gets a zip with the same tree and `.exe` names):

```
z0-<version>-<target>/
  bin/
    z0d
    z0-wallet
    z0-wallet-rpc
    z0-explorer
    z0-verify-release          # also verifies the next release
    z0-prover                  # dedicated-circuit prover, once it ships (plan 3.4)
  keys/
    <suite>/<vk files>         # verifying keys, hash-pinned by the compiled-in suite registry
  systemd/                     # the files in packaging/systemd
  sysusers.d/z0.conf
  share/doc/z0/
    README.md  LICENSE  THIRD_PARTY_NOTICES.md  BUILDINFO
  SHA3-512SUMS                 # every file above, relative paths, sorted
```

Next to the tarball (not inside it): `SHA3-512SUMS` for the tarballs themselves, and its
signatures `SHA3-512SUMS.mldsa87` (release key), `release-key.cert` (the SLH-DSA root's
certificate of that key) and `SHA3-512SUMS.minisig` (Ed25519, compatibility only). The format
and the verifier are in `release-tools/` next to this checkout (`DESIGN.md`, crate
`z0-verify-release`).

`BUILDINFO` is what `repro/build.sh` writes: commit, `SOURCE_DATE_EPOCH`, `rustc -vV`,
`cargo -V`. Two builders publish matching SHA-256 lists before a release goes out.

## Install from the tarball (Linux)

```
tar -xzf z0-<version>-x86_64-linux-gnu.tar.gz && cd z0-<version>-x86_64-linux-gnu
z0-verify-release ...          # first; see release-tools
install -m 0755 bin/* /usr/local/bin/
install -m 0644 systemd/*.service /etc/systemd/system/
install -m 0644 sysusers.d/z0.conf /usr/lib/sysusers.d/ && systemd-sysusers
install -d -m 0755 /etc/z0 && install -m 0644 systemd/env/main.env /etc/z0/main.env
systemctl daemon-reload && systemctl enable --now z0d@main
```

The `.deb` (later) does the same with `/usr/bin` paths.

## Reproducible builds

```
packaging/repro/build.sh                       # z0d z0-wallet z0-wallet-rpc, default features
packaging/repro/build.sh --bins z0-wallet      # quick check
```

It exports the committed tree (`git archive`) twice to different absolute paths, builds each
with its own target directory (`--release --locked --offline`, `CARGO_INCREMENTAL=0`,
`SOURCE_DATE_EPOCH` = commit time, `--remap-path-prefix`, `TZ=UTC`, `LC_ALL=C`, no rustc
wrapper), removes each target directory after copying the binaries out, and compares SHA-256.
The toolchain comes from `rust-toolchain.toml` when the project has one; it has none today
(the workspace says `rust-version = "1.94.1"`), so set `Z0_TOOLCHAIN` and publish it with the
hashes. Adding `rust-toolchain.toml` is left for a quiet moment, because it makes rustup
switch toolchains for everyone building in the tree.

Result 2026-11-30 (one machine, WSL Ubuntu, rustc 1.96.0, commit d8016b2): `z0-wallet` built
twice from different absolute paths gave the same SHA-256
(`fbcec7c2...b87b1e40`), and the binary contains no `/home` path. z0d and z0-wallet-rpc were not
run here (heavy build); a second machine has not run it yet.

`tools/block-bytes.py` splits a copy of a node's `blocks.z0` into headers, seals, reward
openings, statements and proofs (mainnet plan 3.2).

Still to do for a real release: a container or Guix recipe pinning the C toolchain and linker
(`cc`, `ld`, glibc), vendored dependencies (`cargo vendor`) inside the source tarball, and an
`aarch64` cross build.
