# QPoW GPU mining for z0: reuse or build?

Status: RESEARCH (2026-11-30), with a first set of our own measurements added the same day
(section "Measured results"). Nothing here is deployed. Outside that section, hashrates are
quoted from the named sources. Items marked **[unverified]** or **[estimate]** are exactly that.

Update after the first implementation pass (pool repository): work items 2, 3, 4 and 5 are
built, item 1 is measured on Windows (not under WSL2/Linux). On the RTX 4050 laptop: CUDA
102 MH/s, wgpu/Vulkan 30 MH/s, and the z0 prefix costs nothing. Details below; the miner guide
is `pool/docs/mining-qpow.md`.

## Summary in plain language

- **We do not need to write a GPU miner.** The official Quantus miner (`quantus-miner`,
  Apache-2.0) contains working GPU code for Nvidia (CUDA) and for AMD, Intel and Apple (wgpu:
  Vulkan, DX12, Metal). Its GPU code is built as libraries, and our own `z0-miner` already uses
  two of them (CPU and CUDA).
- **A stock Quantus miner cannot mine on our pool unchanged**, and no pool-side adapter can fix
  that. A stock miner picks a random 512-bit nonce. z0 requires the upper half of the nonce to be
  the z0 commitment. A miner that does not know about the prefix produces work that is valid for
  Quantus and worthless for z0.
- **So the answer is "reuse the engines, keep our thin client".** `z0-miner` is about 230 lines
  on top of the upstream engines. What is missing is small:
  1. the wgpu engine is not wired into `z0-miner`, so **AMD cards cannot mine today**;
  2. the CUDA path has never been run by us (the CUDA compiler library `libnvrtc` is missing);
  3. the pool has no per-miner difficulty, which a GPU needs.
- **The z0 prefix costs no speed.** The upstream GPU kernels already treat the upper half of the
  nonce as a constant and precompute it. Fixing it to the z0 commitment is the case they are
  optimised for.
- **The most actively tuned Quantus miner is closed source.** Public pools (Kryptex) use
  SRBMiner-MULTI over Stratum. It is proprietary and takes a 2% fee. We cannot fork it. Whether
  it could be pointed at a z0 pool is unknown and is an optional later question, mainly for AMD
  speed.
- **QPoW hashpower cannot be rented** on NiceHash or MiningRigRentals. Test hashrate comes from
  our own cards: the project's RTX 4050 first, then rented GPU servers (Vast.ai, Clore.ai), which
  is how Quantus's own team benchmarks.

## Recommendation

**Reuse the upstream `quantus-miner` engines inside `z0-miner`. Build no new kernel now.**

| # | Work | Why | Effort **[estimate]** |
|---|---|---|---|
| 1 | Run the CUDA path on the RTX 4050 (test plan below) | Nothing GPU-side is measured yet | 1 day |
| 2 | Wire `engine-gpu` (wgpu) into `z0-miner`: a `wgpu` cargo feature and `--gpu-devices` | AMD, Intel, Apple, and Nvidia on Windows | 1-2 days |
| 3 | Add `z0-miner benchmark` (no pool) | Hashrate numbers without a network | 0.5 day |
| 4 | Pool: per-miner share target (vardiff) on the QPoW lane, share-rate limit | One share target for all miners does not fit a CPU and a GPU together | 2-4 days |
| 5 | Windows and Linux release builds of `z0-miner` | Miners will not compile Rust | 1-2 days |
| 6 | Re-vendor `quantus-miner` when upstream improves the kernels | Upstream's CUDA kernel gained about 40% within a week in September 2026 | 0.5 day each time |

Later and only if needed:

- **AMD speed.** Upstream wgpu on AMD looks clearly slower than a tuned native kernel (see the
  numbers below). If AMD miners matter, write an OpenCL or HIP back end as a third engine behind
  the same `MinerEngine` trait. 3-5 weeks **[estimate]**, including tuning on real RDNA cards,
  which we do not own.
- **Stratum front end for SRBMiner-MULTI.** Only possible if its Quantus Stratum dialect lets the
  pool fix nonce bytes 0..32 per job. That dialect is undocumented **[unverified]**. Finding out
  means running the closed binary against a local listener; this was not done (the task was
  read-only).

Not recommended: changing z0 consensus so that stock miners work. That would mean moving the z0
commitment out of the nonce and into the Quantus block itself (for example an extrinsic with a
Merkle proof to `extrinsics_root`). It needs a much deeper node patch, a funded Quantus account
per pool, a bigger seal, and one Quantus template rebuild per z0 template. The nonce prefix is
simpler and already works.

## What we already have (read 2026-11-30)

- `pool/src/proto.rs`: the miner protocol `z0-pool/1`. QUIC, TLS 1.3 with a pinned certificate,
  4-byte big-endian length then JSON. Messages: `Hello { token, account }`, `Job { job_id,
  pre_hash, nonce_prefix, share_target }`, `Share { job_id, nonce }`, `ShareAck`.
- `pool/src/miner.rs`, `pool/src/bin/z0_miner.rs`: `z0-miner`. It calls the upstream
  `MinerEngine::search_range` with `start = prefix || random low half`, `end = prefix || ff...ff`,
  and re-checks that a candidate keeps the prefix. Engines wired: `FastCpuEngine`, and
  `CudaEngine` behind `--features cuda`. **`engine-gpu` (wgpu) is not wired.**
- `pool/src/upstream.rs`: the pool is itself an external miner of the quantus-node
  (`quantus-miner/2`) and reads the optional `header` field added by
  `patches/quantus/0001-z0-job-header.patch`.
- `pool/src/core.rs`: one share target for everybody, the easiest of the configured share
  target, the Quantus target and the z0 target. No vardiff.
- `vendor/quantus-miner` at `003cfbd` (2026-11-24, workspace version 4.2.1), Apache-2.0.
- Dev (`docs/deployment.md`): `z0-qpow-pool` listens on QUIC `127.0.0.1:9933`;
  `z0-cpu-miner-qpow` is `z0-miner` with one CPU worker.
- The project's laptop: RTX 4050 (6 GB, laptop, 45 W cap), driver 596.64, visible in WSL2.
  WSL has `libcuda` (`/usr/lib/wsl/lib`). **`libnvrtc` was not found in the usual library
  paths**, so the CUDA engine cannot start yet. This is the open item already listed in
  `parent-chains.md`.

## 1. Miners that exist for Quantus QPoW

### Official: `Quantus-Network/quantus-miner`

- **Licence:** Apache-2.0. The node (`Quantus-Network/chain`) is MIT-style; `quantus-miner-api`
  is MIT-0.
- **Activity:** 378 commits, 18 stars, 19 forks, 9 open issues (GitHub, 2026-11-30). Our vendored
  head is from 2026-11-24.
- **Back ends** (vendored README and crates):

| Engine | Crate | Covers | Kernel |
|---|---|---|---|
| CPU | `engine-cpu` | any CPU | Rust |
| wgpu (default GPU path) | `engine-gpu` | Vulkan and DX12 (Nvidia, AMD, Intel), Metal (Apple) | WGSL; three kernel files, the 64-bit one is 573 lines |
| CUDA (`--cuda-gpu`) | `engine-cuda` | Nvidia only | CUDA C, 548 lines, compiled at start by NVRTC |

- **No OpenCL, no ROCm/HIP.** A HIP request for AMD Instinct is open (issue #109, 2026-10-02).
- **Known problems** (GitHub issues, read 2026-11-30):
  - #105 (2026-09-12, open): `--cuda-gpu` crashes on Windows with no log. Upstream's README says
    its CUDA numbers are Linux only.
  - #103 (2026-09-10, open): RTX 5090 fails to start, NVRTC falls back to an older target.
  - #56 (2026-04-21, open): RX 7900 XTX on Linux/RADV loses the device and the miner panics
    (v3.0.1; not known whether it still happens).
  - #60 (2026-04-23, open): low throughput on RTX 5060.

### Third party

- **SRBMiner-MULTI** (doktor83), algorithm name `quantus`.
  - GPU only: AMD, Nvidia, Intel. Fee 2.00% per its README (Kryptex's guide says 2.5%).
  - Proprietary: "All rights reserved"; binaries only; reverse engineering and redistribution
    need written permission. **Not forkable.**
  - Active: `quantus` improvements in 3.8.3 (30 Oct), 3.8.6 (8 Nov) and 3.9.0 (22 Nov);
    latest release 3.9.2 (29 Nov; the release page omits the year, presumably 2026).
  - Speaks Stratum to pools. Kryptex's guide (2026-11-26) calls it the only miner with AMD
    support for Quantus. No per-GPU hashrates are published in its release notes.
- **"cppminer"**: named in issue #110 as a fork with a faster CUDA kernel (296.8 MH/s against
  253.4 MH/s for upstream on the same CMP 50HX). No repository or licence was found
  **[unverified]**.
- **Private kernels**: the authors of issues #106 and #110 describe their own HIP and OpenCL
  ports. They are not published.

### Hashrates from those sources (none measured by us)

Upstream documents, Linux, `quantus-miner benchmark`, GPU only:

| GPU | Engine | Miner version | Rate | Date |
|---|---|---|---|---|
| RTX 4090 | CUDA | PR #104 build | 880-902 MH/s | 2026-09-11 |
| RTX 4090 | CUDA | v4.2.0 | 862-886 MH/s | 2026-09-11 |
| RTX 3080 Ti | CUDA | PR #100 build | 380-381 MH/s | 2026-09-10 |
| RTX 3080 Ti | CUDA | v4.0.2 | 273 MH/s | 2026-09-04 |
| RTX 3080 Ti | wgpu/Vulkan | v4.0.2 | 106 MH/s | 2026-09-04 |
| RTX 5060 Ti | CUDA | v4.0.2 | 104.5 MH/s | 2026-09-04 |
| RTX 3070 | CUDA | v4.0.2 | 81.5 MH/s | 2026-09-04 |
| RTX 4060 Ti | CUDA | v4.0.2 | 79.1 MH/s | 2026-09-04 |
| RTX 3060 Ti | CUDA | v4.0.2 | 68.0 MH/s | 2026-09-04 |

From GitHub issues (user reports):

| GPU | Engine | Rate | Source |
|---|---|---|---|
| AMD RX 9060 XT 16 GB, Windows 11 | upstream wgpu/Vulkan, batch 16M | 71.6 MH/s (63.6 at the default 1M batch) | #106, 2026-09-12 |
| AMD RX 9060 XT, Windows 11 | straight HIP port of the CUDA kernel | 69.95 MH/s | #106 |
| AMD Radeon AI PRO R9700 (300 W) | the reporter's own OpenCL kernel | 211 MH/s | #110, 2026-10-08 |
| Nvidia CMP 50HX (225 W) | upstream CUDA | 253.4 MH/s | #110 |

Reading:

- On Nvidia, CUDA is about 2.6x the wgpu path on the same card (3080 Ti, v4.0.2), and the CUDA
  kernel gained about 40% more between v4.0.2 and the PR #100 build a week later.
- On AMD, wgpu works on current cards. A tuned native AMD kernel appears to be worth a lot more,
  but the 211 MH/s figure is from a different, larger card, so no ratio can be stated.
- **RTX 4050 laptop [estimate]:** 30-60 MH/s on CUDA under WSL2/Linux, 15-25 MH/s on wgpu under
  Windows. Derived from the 4060 Ti row and the card's smaller core count and power cap. The test
  plan replaces this with a measurement.
- Network scale: Kryptex showed 28.73 TH/s network hashrate and difficulty 343.93 TH on
  2026-11-30. A 50 MH/s card is about 1.7 millionths of that: one Quantus block in roughly
  80 days. On a public network the 4050 tests z0 shares and z0 blocks, not Quantus blocks.

## 2. How Quantus miners talk to nodes and pools

### Node protocol: `quantus-miner/2` (vendored `MINING.md`, chain checkout of 2026-11-25)

- **Transport:** QUIC, TLS 1.3, self-signed node certificate pinned by SHA-256, ALPN
  `quantus-miner/2`, default port 9833/udp. The node is the server. Miners must send keep-alives.
- **Framing:** 4-byte big-endian length, then JSON.
- **Messages:**
  - `Ready { token }`, miner -> node: the shared secret from the node's `miner-auth-token` file.
  - `NewJob { job_id, mining_hash, difficulty }`, node -> miner: 32-byte pre-hash in hex,
    difficulty as a decimal U512.
  - `JobResult { status, job_id, nonce, work, hash_count, elapsed_time, miner_id }`,
    miner -> node: `work` is the 64-byte nonce in hex.
- **Nonce range:** none. `MINING.md`: each miner "independently selects a random starting
  nonce". The code does exactly that (`miner-service/src/lib.rs`, `generate_random_nonce()`,
  then searches up to `U512::MAX`).
- **One result per job:** after a solution the miner stops and waits for the next `NewJob`.
- **No shares, no accounts.** Every connected miner shares one token. `MINING.md` warns not to
  expose the port to the internet. It is a solo-mining link, not a pool protocol.

### Pool protocols

- **Quantus has no official mining-pool protocol that we found.** The `pool-service` crate in
  `quantus-miner` is a browser captcha pool over HTTP (`/api/session`, `/api/share`): it hands
  out disjoint nonce ranges and low-difficulty shares to WASM solvers. It is not meant for GPU
  miners.
- **Public pools use Stratum with SRBMiner-MULTI.** Kryptex: `stratum+tcp://qtc.kryptex.network:7049`
  (TLS on 8049), PROP and SOLO modes, 1% pool fee (guide dated 2026-11-26). The Stratum dialect
  for `quantus` is defined between the pool and the closed miner and is not published
  **[unverified]**. No open-source Quantus Stratum pool or proxy was found.

## 3. Can a stock Quantus miner mine on our pool unchanged?

**No.** Exposing the same external-miner API as a quantus-node is easy (the pool already speaks
that protocol as a client and vendors the transport crate), but it does not help:

| # | Incompatibility | Fixable on the pool side? |
|---|---|---|
| 1 | **Nonce prefix.** `NewJob` has no field for a nonce prefix or range, and the stock miner starts from a random 512-bit nonce. z0 requires nonce bytes 0..32 to equal the z0 commitment (`QuantusSeal::z0_value`, `CommitmentMismatch`). The chance that a random nonce carries the right 256-bit prefix is zero in practice. | **No.** The binding is z0 consensus. |
| 2 | ALPN `quantus-miner/2` against our `z0-pool/1`. | Yes, a second listener. |
| 3 | Auth is one shared token with no account name, so shares cannot be credited to a miner. | Partly: one token or one port per miner. |
| 4 | No share target. | Yes: send the share difficulty as `difficulty`. |
| 5 | One result per job, then the miner idles. | Yes: send a fresh `NewJob` after each result. |

Items 2-5 could be bridged. Item 1 cannot: the stock miner would produce Quantus-only work.
Our job-header patch plays no part here: the stock miner ignores the extra `header` field, and
it never needs the header. Only the pool does.

What the pool must send a miner for z0 is therefore exactly what `z0-pool/1` already sends:
`pre_hash`, `nonce_prefix`, `share_target`. The miner must be prefix-aware. `z0-miner` is.

**SRBMiner-MULTI:** the same question in Stratum form. It works only if the pool can dictate
nonce bytes 0..32 per job, for example as a 32-byte extranonce that the miner places at the top
of the nonce and that can change with every job. Not known **[unverified]**. Its developer fee
time would in any case be mined for the developer on Quantus, not on z0.

## 4. Building our own: what it would take

Not needed for Nvidia, and not needed to get AMD working. For reference, and for a possible
native AMD engine later.

### The work function

- `hash = hash_squeeze_twice(pre_hash[32] || nonce[64])`, read as a big-endian U512; valid for
  Quantus if `hash < U512::MAX / difficulty` (`qpow-math`, `z0_qpow::nonce_hash`).
- **Poseidon2 over the Goldilocks field** (p = 2^64 - 2^32 + 1), sponge width 12, S-box x^7.
  Input bytes are absorbed 4 bytes per field element, 8 elements (32 bytes) per block.
- **Five permutations per hash** (`pow-core::mining_midstate`).
  - The first two depend only on the pre-hash and the nonce's high 256 bits. Upstream precomputes
    them once per job as a "midstate". **With the z0 prefix this midstate is constant for a whole
    job**, so z0 mining should run at full upstream speed (step 3 of the test plan checks it).
  - The CUDA engine goes further: it also folds in the upper 192 bits of the low half and varies
    only the low 64 bits per launch (`mining_prestate_low64`).
  - Issue #110 proposes comparing only the first output word on the GPU and re-hashing
    candidates on the CPU. z0's rule `floor(hash / 2^256) <= T` reads only the high half of the
    hash, so such a filter fits z0 as well.
- **Cost:** about 1,470 field multiplications per nonce (comment in `engine-cuda/src/lib.rs`).
  Each is a 64x64->128-bit multiply plus a Goldilocks reduction.
- **Memory:** none. The state is 12 words. This is a pure compute algorithm: only the GPU core
  matters (SRBMiner 3.8.4 lists `quantus` among the algorithms that mostly use the GPU core).
- **Parallelism:** perfect. Every nonce is independent; one GPU thread per nonce, no shared state.
- **Speed-up over CPU:** not measured here. Upstream quotes about 120 kH/s for a browser WASM
  solver on an M-series laptop; one mid-range GPU is in the tens to hundreds of MH/s. Expect
  two to three orders of magnitude per device against a CPU core **[estimate]**.
- **ASIC/FPGA note:** an algorithm with no memory and pure field arithmetic is a natural FPGA and
  ASIC target. That is a Quantus design property we inherit; it is outside this document.

### Effort **[estimate]**

| Option | What | Effort | Risk |
|---|---|---|---|
| A (recommended) | Keep `z0-miner`, add the wgpu engine, measure | days | low |
| B | Native AMD engine (OpenCL or HIP) as a third `MinerEngine`, starting from `mining.cu` (Apache-2.0) | 3-5 weeks | medium: issue #106 shows a straight port only matches wgpu; the gains come from AMD-specific tuning (#110: inline `v_mad_co_u64_u32` +8%, two nonces per work item +3%) |
| C | A new miner from scratch | 2-3 months | high, and pointless while A exists |

Fork rules: Apache-2.0 allows forking, modifying and redistributing `quantus-miner` code,
provided the licence text and notices are kept and changed files are marked. `pool/README.md`
already records this for the vendored crates. We keep changes on our side and send nothing
upstream.

## 5. Renting hashpower

- **NiceHash:** 19 algorithms on its marketplace page (2026-11-30); none is Quantus, QPoW or
  Poseidon2.
- **MiningRigRentals:** no algorithm with "quant" or "poseidon" in its list (2026-11-30).
- Even if QPoW were listed, rented rigs would run a stock Stratum miner, which does not know the
  z0 prefix (section 3).
- **Realistic sources of test hashrate:**
  1. the project's RTX 4050;
  2. rented GPU servers by the hour, running our own `z0-miner` binary. Upstream's benchmark
     notes give working recipes: Vast.ai (a 3080 Ti at about $0.11/h, 2026-09-04) and Clore.ai.
     On CUDA-only containers the wgpu path fails for lack of a Vulkan driver, so use
     `--features cuda` there and install `cuda-nvrtc-12-4`;
  3. for AMD, a borrowed or rented RDNA card; none of the above services was checked for AMD
     availability.

## Test plan: RTX 4050

Run everything on the laptop first. Touch the shared dev only in step 6 and only with the
agreement of the project lead. Steps 1-5 need no server.

**0. Prerequisites (approval needed: this downloads NVIDIA packages).**
- WSL2 Ubuntu: install the NVRTC runtime that matches the engine's `cuda-12040` binding
  (upstream's notes use `cuda-nvrtc-12-4` and
  `LD_LIBRARY_PATH=/usr/local/cuda-12.4/lib64`; keep `/usr/lib/wsl/lib` on the path for
  `libcuda`).
- Use WSL2 for CUDA. Native Windows CUDA is the open upstream crash (#105).
- The wgpu path is tested from a native Windows build (DX12 or Vulkan). WSL2 is not expected to
  offer wgpu a usable NVIDIA adapter **[unverified]**.

**1. Kernel correctness.** In `vendor/quantus-miner`: `cargo test -p engine-cuda --release`.
The tests compare the GPU against golden vectors and the CPU hash, including nonce carries.
Pass = the GPU tests actually run (they skip silently when no engine starts) and pass.

**2. Raw hashrate, no z0.** Build the vendored upstream CLI (`cargo build -p miner-cli --release`)
and run `quantus-miner benchmark --cuda-gpu --gpu-devices 1 --cpu-workers 0 --duration 30`,
three times, on mains power. Record MH/s, temperature and power (`nvidia-smi`). Repeat with
`--gpu-batch-size` 4M, 16M and 32M. Also run `benchmark --cpu-workers 1` for the CPU baseline.

**3. Prefix costs nothing.** Start the pool in z0-only mode and the miner with CUDA:

```sh
cd pool && cargo build --release --features cuda
./target/release/z0-pool --data-dir /tmp/z0-gpu-test --share-difficulty 250000000
./target/release/z0-miner --pool-cert-sha256-file /tmp/z0-gpu-test/tls/cert-sha256 \
    --token-file /tmp/z0-gpu-test/miner-token --account rtx4050 --cuda-workers 1
```

Share difficulty 250,000,000 gives about one share every 5 s at 50 MH/s; scale it to the rate
from step 2. The share target is the easiest of the share, Quantus and z0 targets, so if the dev
z0 target is easier than that, shares arrive faster; note the actual share target from the job.
Run 15 minutes. Pass =
- the miner's reported rate is within 3% of step 2 (try `--cuda-batch` 32M as well as the
  `z0-miner` default of 4M);
- zero rejected shares in the miner log and the pool stats;
- accepted shares x share weight / time agrees with the reported rate within the statistical
  error (about +/-15% for 180 shares);
- the embedded dev network gains z0 QPoW blocks.

**4. Real Quantus node, local.** Run the commands of `pool/scripts/e2e-real-quantus.sh` with the
patched `quantus-node` on the dev chain, with the miner started with `--cuda-workers 1` instead
of `--cpu-workers 4`. Pass = the node imports the blocks, z0 accepts QPoW blocks whose headers
pay the treasury preimage, zero rejected shares. Watch for two things a CPU never triggered:
- the dev chain starts at a very low difficulty, so the first seconds can produce a flood of
  shares and the CUDA engine's "more than 8 hits per launch" warning. The pool's share target is
  the easiest of three targets, so it cannot protect itself. This is the case for work item 4;
- job changes every few seconds: check how the pool classifies late shares (it keeps the last
  8 jobs) and that none is lost at a job change.

**5. wgpu on Windows (the AMD stand-in).** After work item 2: build `z0-miner --features wgpu`
natively on Windows and repeat steps 2 and 3 with `--gpu-devices 1`. The 4050 then exercises the
same WGSL kernel family and DX12/Vulkan stack an AMD card would use. It proves the code path,
not AMD performance or AMD driver stability.

**6. Shared dev network (decision).** Two things to settle first:
- **Access.** `z0-qpow-pool` listens on `127.0.0.1:9933` on server A. QUIC is UDP, so a plain SSH
  port forward does not carry it. Either the pool listens on a reachable address with a firewall
  rule for the project's IP (the token and the pinned certificate still protect it), or the test
  uses a UDP tunnel. Both are server changes.
- **Difficulty.** The dev's QPoW family is mined by one CPU thread. A GPU is far faster and will
  pull the QPoW-family difficulty up to its own level. When it leaves, the CPU miner will find
  QPoW blocks only rarely until the difficulty has come back down. Keep the run short, note the
  QPoW target before and after, and check how fast the per-family ASERT recovers; or use a
  separate dev network instead of the shared dev.

Record for each step: date, driver, miner commit, command line, MH/s, shares sent/accepted/
rejected, blocks found. Put the results in this file's next revision and close the "measured GPU
hashrate" item in `parent-chains.md`.

## Measured results (2026-11-30, RTX 4050 Laptop GPU)

Machine: the project's laptop, RTX 4050 Laptop GPU 6 GB, driver 596.64, Windows 11, 20 CPU
threads. Miner: pool commits `e73571d`, `5f6a510`, `95ddf7f`, slim crate `pool/miner`
built natively on Windows (MSVC) with `wgpu,cuda`. All runs local; nothing was deployed and the
shared dev was not touched. Runs were kept short (6 to 150 s) because other work uses the GPU;
the GPU was idle before each run. Not done: any 15-minute run, any AMD card, CUDA on Linux.

**Where it runs**

| Environment | CUDA engine | wgpu engine |
|---|---|---|
| Windows 11 native | works, with the installed CUDA 13.2 toolkit's NVRTC | works: Vulkan (64-bit kernel) and DX12 (32-bit kernel) |
| WSL2 Ubuntu | not runnable: no `libnvrtc` anywhere in WSL (nothing was downloaded) | no usable adapter (wgpu test prints SKIPPED) |

- Upstream issue #105 (CUDA "crashes on Windows with no log") did not reproduce in `z0-miner`.
  The likely cause upstream: the engine looks for NVRTC under CUDA 12 file names only; a
  CUDA 13 toolkit ships `nvrtc64_130_0.dll`; the lookup panics, and upstream's release profile
  is `panic = "abort"` with a silenced panic hook. `z0-miner` links the installed DLL under the
  neutral name `nvrtc.dll` in `%LOCALAPPDATA%\z0-miner\nvrtc` and does not build with
  `panic = "abort"`. **[the upstream cause is our reading of the code, not confirmed with upstream's binary]**
- One real defect found on the way: after a CUDA worker thread exits, the next thread gets
  `CUDA_ERROR_NOT_INITIALIZED`. `z0-miner` therefore keeps its worker threads for the life of
  the process (across pool reconnects and benchmark runs).
- wgpu's adapter order changes from call to call on Windows; device numbers are now sorted
  (our vendor patch), so `--devices` is stable.
- wgpu on DX12 lost the device on the Intel integrated GPU; on the 4050 it ran. Vulkan is the
  default and had no failure.

**Step 1, kernel correctness.** Upstream `cargo test -p engine-cuda --release` on Windows: 10
passed, on the GPU. Our own test (`src/miner/engines.rs`): for one job with a z0 prefix and
60,000 nonces across a 64-bit carry, the CPU engine, the CUDA engine and the wgpu engine each
return exactly the 32 valid nonces the reference hash finds. The known hash is also checked
against `z0-qpow` (`tests/miner_vector.rs`).

**Step 2 and 3, raw hashrate and the cost of the prefix** (`z0-miner benchmark`, 10 s per row;
the "free" mode is what a stock Quantus miner does; upstream's own CLI was not built):

| Engine | Device | Free nonce | z0 prefix | Prefix / free |
|---|---|---|---|---|
| cuda (batch 8M) | RTX 4050 Laptop | 102.75 MH/s | 101.56 MH/s | 0.988 |
| wgpu Vulkan (batch 4M) | RTX 4050 Laptop | 29.72 MH/s | 29.73 MH/s | 1.000 |
| wgpu DX12, 32-bit kernel | RTX 4050 Laptop | not run | 10.18 MH/s | |
| wgpu Vulkan | Intel Iris Xe | not run | 3.55 MH/s | |
| cpu, 1 thread | laptop CPU | 159.4 kH/s | 159.7 kH/s | 1.002 |
| cpu, 20 threads | laptop CPU | not run | 1.97 MH/s | |

- CUDA batch size: 4M 102.3, 16M 101.2, 32M 101.9 MH/s (6 s runs): no effect on this card.
- wgpu batch size: 1M 28.9, 16M 29.7 MH/s.
- With a real share target (one hit per 20M hashes, every hit re-hashed on the CPU): CUDA 15 of
  15 valid, wgpu 12 of 12 valid, prefix kept.
- The earlier estimate for this card (30-60 MH/s CUDA, 15-25 MH/s wgpu) was too low.
- GPU at 73 C and 37 W right after the runs.

**Step 3, through a local pool** (pool in WSL in z0-only mode, embedded chain with QPoW target
2^224, miner on Windows over QUIC to the WSL address):

| Run | Miner rate | Shares | Rejected | z0 blocks |
|---|---|---|---|---|
| CUDA, fixed share difficulty 5e8, 120 s | 99.2 MH/s (benchmark 101.6: -2.4%) | 14 | 0 | 3 |
| wgpu, fixed share difficulty 5e8, 70 s | 29.5 MH/s (benchmark 29.7: -0.7%) | 3 | 0 | 0 |
| CUDA + 1 CPU thread, vardiff from 1e6, 150 s | 99.6 MH/s and about 0.19 MH/s | 151 and 20 | 0 | 3 |

Vardiff run: the GPU's difficulty went 1e6 -> 4e6 -> 1.6e7 -> 6.4e7 -> 2.56e8 -> 9.6e8 within
about 30 s (121 of its 151 shares fell into those 30 s); afterwards 28 shares in 110 s. Credited
work for the GPU after the first 40 s: 117 MH/s against 99.6 reported (28 shares: about +-19%
statistical error). The CPU thread settled at 7.2e5 hashes per share, 20 shares, credited
0.14 MH/s.

**Step 4, real quantus-node, dev chain, local** (patched node of 2026-11-25 -> new pool ->
CUDA, 130 s): the node imported 1,445 blocks; z0 accepted 791 QPoW blocks; 6,353 shares, 6
refused by the share-rate limit, 0 invalid. As predicted, the dev chain's difficulty (about
262,000 hashes per block) is the floor: every share is a Quantus block, so neither vardiff nor
the rate limit may hold them back. The GPU then spends its time returning hits: 47 shares per
second, an effective 9 MH/s instead of 100, and 4,435 "more than 8 candidates per launch"
warnings from the CUDA engine. 110 z0 submissions were duplicates of a block just found
(`DuplicateBlock`), harmless. This regime exists only on a chain far easier than one GPU; on
the public Quantus network (difficulty about 3.4e14) it cannot occur.

**Step 5, wgpu on Windows:** covered by the rows above (Vulkan and DX12 on the 4050).

**Step 6, shared dev:** not done (decision).

## Open questions

- Is Quantus on mainnet? Kryptex lists QTC as launched in 2026 with pool payouts; the `MINING.md`
  in our chain checkout still describes the Planck network as a testnet **[unverified]**.
- SRBMiner's Quantus Stratum dialect (section 3).
- Whether issue #56 (RX 7900 XTX device loss) still occurs with the current wgpu engine.
- Real AMD numbers for our build: we have no AMD card to test on.
- CUDA under Linux and WSL2 with our build: not run (NVRTC is not installed in WSL).
- The dev-chain flood regime (step 4): should the pool forward only the first Quantus solution
  per upstream job to the node, and should the miner take all hits of a launch at once? Only
  matters on chains far easier than one GPU.

## Sources (all read 2026-11-30)

Local, in this workspace:
- `vendor/quantus-miner` @ `003cfbd` (2026-11-24): `README.md`, `docs/vast-gpu-benches.md`
  (2026-09-04 to 2026-09-11), `docs/clore-gpu-benches.md` (2026-09-04), crates `pow-core`,
  `engine-cpu`, `engine-gpu`, `engine-cuda`, `miner-service`, `quic-transport`, `pool-service`.
- `vendor/quantus-chain` (checkout of 2026-11-25): `MINING.md`, `miner-api`.
- `pool/` (`proto.rs`, `miner.rs`, `core.rs`, `upstream.rs`, `README.md`),
  `project/crates/z0-qpow`, `project/patches/quantus/0001-z0-job-header.patch`,
  `project/docs/parent-chains.md`, `project/docs/deployment.md`.

Web:
- Quantus miner repository: https://github.com/Quantus-Network/quantus-miner
- Issues: https://github.com/Quantus-Network/quantus-miner/issues (list);
  #56 (2026-04-21), #105 (2026-09-12), #106 (2026-09-12, closed 2026-10-22),
  #109 (2026-10-02), #110 (2026-10-08).
- Kryptex guide "How to mine Quantus (QTC)", dated 2026-11-26:
  https://pool.kryptex.com/articles/how-to-mine-quantus-en
- Kryptex QTC page, "last updated 30/11/2026": https://pool.kryptex.com/qtc/about-coin
- SRBMiner-MULTI releases and README: https://github.com/doktor83/SRBMiner-Multi/releases ,
  https://github.com/doktor83/SRBMiner-Multi
- NiceHash algorithms: https://www.nicehash.com/algorithm
- MiningRigRentals rigs and algorithms: https://www.miningrigrentals.com/rigs

Not reachable: the quantus-miner GitHub releases page (HTTP 504), so upstream's published
binaries and their dates were not checked. Web pages were read through an automated summariser;
figures taken from them should be re-read at the source before they are relied on.
