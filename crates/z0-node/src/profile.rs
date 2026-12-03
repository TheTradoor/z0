//! Network profiles (docs/mainnet-plan.md section 2).
//!
//! A profile is the rule set a network runs:
//!
//! | | consensus values from | emission | blocks | anchoring | proof suites |
//! |---|---|---|---|---|---|
//! | `Main` (`z0-main`) | `genesis.json`, written by `z0d genesis --network main` and checked against the profile at every start | v2 | 30 s, 90 s per family | DigiByte, Dogecoin and Quantus required from genesis | PA2 / SA2 only: the PA2-MAIN / SA2-MAIN packages, pinned in [`rules`] |
//! | `Test` (`z0-test`) | `genesis.json` (`z0d genesis --network test`), same check | v2 | same | same | same |
//! | `Dev` | `network.json` (created with dev defaults on first start, or written by the devnet kit) | dev | 60 s | optional | anything |
//! | `Dev` with mainnet rules | `network.json` with a `profile` block (`z0d genesis --network dev`) | v2 | 30 s, 90 s per family | required from genesis | PA2 / SA2 only: the PA2-MAIN / SA2-MAIN packages, pinned in [`rules`] |
//!
//! Every network with mainnet rules has note version 3 (version 3 capabilities, tagged
//! subaddresses, burns) and the address registry from genesis ([`rules::NOTE_VERSION`],
//! [`rules::REGISTRY`]); its reward recipients are version 3 capabilities and its key packages
//! the note version 3 ones. A dev network with dev rules keeps note version 2 unless its
//! network.json says otherwise.
//!
//! **Main** is the default network. Its genesis values (launch reserve, founders, development
//! fund, genesis time, initial targets, anchor checkpoints, suite key pins) are chosen once by
//! `z0d genesis --network main`, which writes `genesis.json`. Every node of the network holds
//! the identical file. [`check`] runs at every start: every value a profile fixes must be the
//! profile's, and nothing a dev network may do is accepted. The node never creates or edits
//! `genesis.json`. Initialising main again from block 0 is a new `z0d genesis` run with the
//! same binaries.
//!
//! **Dev** networks are for development and tests. Without a `profile` block they run the dev
//! rules (60 s blocks, the period-table emission, optional anchoring, any proof suite, payout
//! names). With a `profile` block named `dev` they run mainnet rules under a `z0-dev...` name,
//! and may list dev options, each a deviation from main that is recorded in the file (so every
//! node agrees) and printed at start:
//!
//! * `regtest-parents`: any valid anchoring registry (regtest parents, test treasuries, unset
//!   checkpoints) instead of the approved set.
//! * `no-quantus-anchor`: QPoW seals need no Quantus anchor (`anchoring.dev_qpow_unanchored`).
//! * `no-proof-suites`: no payment or stake suites (payments and stakes are refused).
//! * `native-stake`: allows `dev_stake_native` (NOT private: stakers reveal their witnesses),
//!   run with the profile's relation parameters.
//! * `upstream-suites`: the payment and stake suites are the upstream (100-bit, NOT
//!   zero-knowledge) builds, kinds `pa2-v1` / `pa2-d2` and `sa2-v1`, instead of main's
//!   zero-knowledge kinds. Main and test accept only the zero-knowledge suites.
//!
//! A dev network with mainnet rules also starts checkpoint finality at the first epoch
//! boundary instead of main's first eligible epoch, so finality can be tested within days.

use serde::{Deserialize, Serialize};
use z0_ledger::finality::FinalityParams;
use z0_ledger::z0_core::EmissionParams;

use crate::anchoring::{approved_registry, ID_DGB, ID_DOGE, ID_QTC};
use crate::params::{FinalityPins, NetworkParams};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Main,
    Test,
    Dev,
}

/// The options a dev network with mainnet rules may list.
pub const DEV_OPTIONS: [&str; 5] = ["regtest-parents", "no-quantus-anchor", "no-proof-suites", "native-stake", "upstream-suites"];

/// Main and test parameters: written by `z0d genesis`, never by the node.
pub const GENESIS_FILE: &str = "genesis.json";
/// Dev parameters: created with dev defaults on first start, or written by the devnet kit.
pub const NETWORK_FILE: &str = "network.json";

/// The `profile` block of genesis.json (main, test) or of a dev network.json with mainnet
/// rules. Absent = a dev network with dev rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePins {
    /// `main`, `test` or `dev`.
    pub name: String,
    /// Hex `RecipientCapability` of the launch reserve (the genesis premine).
    pub launch_reserve: String,
    /// Hex `RecipientCapability` of founder 1 and founder 2.
    pub founders: [String; 2],
    /// Dev options (dev only; see the module docs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_options: Vec<String>,
}

impl Profile {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "main" => Ok(Self::Main),
            "test" => Ok(Self::Test),
            "dev" => Ok(Self::Dev),
            _ => Err(format!("unknown network `{name}` (main, test or dev)")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Test => "test",
            Self::Dev => "dev",
        }
    }

    /// The profile of loaded parameters.
    pub fn of(params: &NetworkParams) -> Result<Self, String> {
        match &params.profile {
            Some(p) => Self::parse(&p.name),
            None => Ok(Self::Dev),
        }
    }

    /// The file that holds this profile's parameters in the data directory.
    pub fn file(self) -> &'static str {
        match self {
            Self::Main | Self::Test => GENESIS_FILE,
            Self::Dev => NETWORK_FILE,
        }
    }

    /// The network name (chain id) of main and test; the default name of a dev network.
    pub fn default_network(self) -> &'static str {
        match self {
            Self::Main => "z0-main",
            Self::Test => "z0-test",
            Self::Dev => "z0-dev",
        }
    }

    /// Default (node RPC, P2P) ports (mainnet-plan section 2).
    pub fn default_ports(self) -> (u16, u16) {
        match self {
            Self::Main => (9930, 9931),
            Self::Test => (19930, 19931),
            Self::Dev => (29930, 29931),
        }
    }

    /// The merged-mining slot id of the profile. A dev network without a `profile` block may
    /// set any id in network.json.
    pub fn aux_chain_id(self) -> u32 {
        match self {
            Self::Main => 0x7A30,
            Self::Test => 0x7A31,
            Self::Dev => 0x7A32,
        }
    }
}

/// Consensus size limits: the profile's on networks with mainnet rules (main, test, dev with a
/// `profile` block); none beyond the fixed caps on a dev network with dev rules.
pub fn block_limits(params: &NetworkParams) -> z0_ledger::BlockLimits {
    if !mainnet_rules(params) {
        return z0_ledger::BlockLimits::legacy_dev();
    }
    z0_ledger::BlockLimits {
        max_block_bytes: Some(rules::MAX_BLOCK_BYTES),
        payment_proof_bytes: vec![(rules::PAYMENT_SUITE.0, rules::PAYMENT_PROOF_BYTES)],
        stake_proof_bytes: vec![(rules::STAKE_SUITE.0, rules::STAKE_PROOF_BYTES)],
    }
}

/// Whether the network runs mainnet rules (emission v2, 30 s, anchoring, PA2 / SA2 only):
/// main, test, and a dev network with a `profile` block.
pub fn mainnet_rules(params: &NetworkParams) -> bool {
    params.profile.is_some()
}

/// The emission of a network: v2 with mainnet rules, the dev schedule otherwise.
pub fn emission(params: &NetworkParams) -> &'static EmissionParams {
    match params.profile.as_ref().map(|p| p.name.as_str()) {
        Some("test") => EmissionParams::test(),
        Some(_) => EmissionParams::main(),
        None => EmissionParams::dev(),
    }
}

/// Whether a dev network lists dev option `name`.
pub fn dev_option(params: &NetworkParams, name: &str) -> bool {
    params.profile.as_ref().is_some_and(|p| p.name == "dev" && p.dev_options.iter().any(|s| s == name))
}

/// Mainnet-rules consensus values that are not genesis values.
pub mod rules {
    /// Depth finality during the bootstrap, then checkpoints.
    pub const FINALITY_DEPTH: u64 = 60;
    /// Payment reference window: 4 hours at 30 s.
    pub const PAYMENT_WINDOW: u64 = 480;
    /// Anchor window: 12 hours at 30 s; covers depth + payment window + proving time.
    pub const ANCHOR_WINDOW: u64 = 1440;
    /// Session-key period without the compressed PQ+ZK stake suite (finality-design "S2a as
    /// built"): 360 blocks.
    pub const KEY_PERIOD_BLOCKS: u64 = 360;
    /// Default initial targets of `z0d genesis` (2^bits); set them from measured hashrate.
    pub const DEFAULT_TARGET_BITS: u32 = 236;
    /// Display names of founder 1 and founder 2 on main and test (block explorer).
    pub const FOUNDER_NAMES: [&str; 2] = ["Th0rigin", "Trunov"];
    /// Each family's block time with all three mining: 30 s blocks x 3 families.
    pub const FAMILY_SPACING_SECONDS: u64 = 90;
    /// ASERT half-life: 6 hours (`z0_mining::work::MAINNET_HALF_LIFE`).
    pub const ASERT_HALF_LIFE: u64 = z0_mining::work::MAINNET_HALF_LIFE;
    /// Header times at most 15 minutes ahead of local UTC (`z0_mining::work::MAINNET_FUTURE_LIMIT`).
    pub const FUTURE_LIMIT: u64 = z0_mining::work::MAINNET_FUTURE_LIMIT;
    /// The payment suite of mainnet rules: the dedicated payment circuit (payment-air, PA2) with
    /// zero-knowledge proofs and the d2 owner-key binding. `pa2-v1-pqzk` is the fallback if the
    /// d2 binding is not signed off (cryptographer gate D2): change this kind and the package.
    /// Suite id 1 is the OpenVM verifier of dev builds; it is never registered here.
    pub const PAYMENT_SUITE: (u16, &str) = (2, "pa2-d2-pqzk");
    /// Consensus block byte limit (encoded block body). 32 MiB: half the p2p message limit
    /// (`p2p::MAX_MESSAGE`, 64 MiB), so a full block always propagates. It holds one
    /// uncompressed PQZK payment proof (20-26 MB) or about eight compressed ones (3.4-3.8 MB).
    pub const MAX_BLOCK_BYTES: usize = 32 << 20;
    /// Largest proof per suite in bytes (payment suite 2 and stake suite 2): above the measured
    /// PQZK sizes, below the block limit. Lower these once compression (M5) is the shipped form.
    pub const PAYMENT_PROOF_BYTES: usize = 28 << 20;
    pub const STAKE_PROOF_BYTES: usize = 28 << 20;
    /// Protocol activation table of main and test: version 1 from genesis. A release that
    /// implements a new version appends `(version, height)` here.
    pub const PROTOCOL_ACTIVATIONS: [crate::params::ProtocolActivation; 1] = [crate::params::ProtocolActivation { version: 1, height: 0 }];
    /// The stake suite of mainnet rules: the dedicated stake circuits (stake-air, SA2) with
    /// zero-knowledge proofs and the `sa2-main` manifest of note version 3 (`params 2880 20160
    /// 3`, `binding d2`: bond creation proves the d2 owner binding of its input notes).
    pub const STAKE_SUITE: (u16, &str) = (2, "sa2-pqzk");
    /// The note version of mainnet rules (main, test, dev with a `profile` block): version 3
    /// capabilities (`z0.relation.recipient-capability.v3`), openings with the 4-byte subaddress
    /// tag, statements with an attachment (burns, address registrations). Every reward
    /// recipient (launch reserve, founders, development fund, miners) is a version 3
    /// capability, and both key packages are the note version 3 ones.
    pub const NOTE_VERSION: u16 = z0_relation::TAGGED_NOTE_VERSION;
    /// Registry burn per registration: 0.01 Z0 (docs/short-addresses.md, Q3).
    pub const REGISTRY_BURN: u64 = z0_ledger::z0_core::ATOMIC_UNITS_PER_Z0 / 100;
    /// The address registry of mainnet rules (docs/short-addresses.md): open from genesis,
    /// [`REGISTRY_BURN`] burned per registered capability, at most 32 registrations per block.
    pub const REGISTRY: crate::params::RegistryPins = crate::params::RegistryPins { activation_height: 0, burn: REGISTRY_BURN, max_per_block: z0_ledger::MAX_BLOCK_REGISTRATIONS as u32 };
    /// The proof parameter set of mainnet rules: PQ128, zero-knowledge (the z0 fork).
    pub const PARAMS_ID: &str = crate::params::PQZK_PARAMS_ID;
    /// The upstream suites a dev network with the `upstream-suites` option uses instead (100-bit,
    /// NOT zero-knowledge).
    pub const UPSTREAM_PAYMENT_KINDS: [&str; 2] = ["pa2-v1", "pa2-d2"];
    pub const UPSTREAM_STAKE_KIND: &str = "sa2-v1";

    /// A suite key package: its name, its directory under the node's data directory, and the
    /// SHA3-512 of its `manifest.txt` (the network.json pin).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SuitePackage {
        pub name: &'static str,
        pub keys: &'static str,
        pub manifest_sha3_512: &'static str,
    }

    // The mainnet suite packages of main and test: the ONLY place their pins are written (a
    // re-export, for example after a rename of the circuit domain strings, changes these lines).
    /// PA2-MAIN: payment-air PA2 circuits for note version 3 (418-byte openings with the
    /// subaddress tag) in the d2 key mode with the zero-knowledge engine (kind `pa2-d2-pqzk`,
    /// params `fork-pq128-zk-m5pre`), reward maturity 20,160 (manifest `maturity 20160`, `note 3`),
    /// shapes 1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2. Export (payment-air `pqzk/` build): `export_keys d2
    /// <dir> --maturity 20160 --note 3 <shapes>`.
    pub const PA2_MAIN: SuitePackage = SuitePackage {
        name: "PA2-MAIN",
        keys: "payment-suites/pa2-main",
        manifest_sha3_512: "e12c6bed55027679d32a18e421bd0e8c8e3918ad5593f3c0db3d54f12b0e258209bcf75f4325198b02ee7606de77f5e13f4fad00274321b979a98efa9b0d4082",
    };
    /// SA2-MAIN: stake-air keys with the zero-knowledge engine (kind `sa2-pqzk`) for note version
    /// 3 with relation parameters 2880 / 20,160 and the d2 owner binding of bond inputs (manifest
    /// `params 2880 20160 3`, `binding d2`), programs attest, exit, create1, create2. Export
    /// (stake-air `pqzk/` build): `export_keys --params 2880,20160 --note 3 --d2` with the
    /// version 3 fixtures (`bench/fixtures/note3/{exit,d2-create1,d2-create2}.bin`).
    pub const SA2_MAIN: SuitePackage = SuitePackage {
        name: "SA2-MAIN",
        keys: "stake-suites/sa2-main",
        manifest_sha3_512: "ae9c1564c8ea56ae6cf5ed1dc1f317775bccd5b49fbb03a61caa6d956538da713a8ff044b4cf1d32e311922bf69e53f0cfbdf48c36a9562fa4bcb37d3b036b8b",
    };

    /// What is not final about the proofs of this build. Printed by z0d at start.
    pub const PROOF_NOTICE: &str =
        "proofs are zero-knowledge, PQ128 (fork-pq128-zk-m5pre), uncompressed (about 4 to 9 MB each) until proof compression ships";
}

/// The payment and stake suite pins of main and test: suite 2 from genesis with the PA2-MAIN and
/// SA2-MAIN packages ([`rules::PA2_MAIN`], [`rules::SA2_MAIN`]). `keys` are the default key
/// directories (operator-local; network.json may move them). `None` for other profiles.
pub fn main_suites(profile: Profile) -> Option<(crate::params::PaymentSuitePins, crate::stake_suites::StakeSuitePins)> {
    if !matches!(profile, Profile::Main | Profile::Test) {
        return None;
    }
    let (pa, sa) = (rules::PA2_MAIN, rules::SA2_MAIN);
    Some((
        crate::params::PaymentSuitePins {
            suite: rules::PAYMENT_SUITE.0,
            name: pa.name.into(),
            kind: rules::PAYMENT_SUITE.1.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: pa.keys.into(),
            manifest_sha3_512: pa.manifest_sha3_512.into(),
            params_id: rules::PARAMS_ID.into(),
        },
        crate::stake_suites::StakeSuitePins {
            suite: rules::STAKE_SUITE.0,
            name: sa.name.into(),
            kind: rules::STAKE_SUITE.1.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: sa.keys.into(),
            manifest_sha3_512: sa.manifest_sha3_512.into(),
            params_id: rules::PARAMS_ID.into(),
        },
    ))
}

/// Checkpoint finality (K = 360, N = 10, 2/3).
///
/// * Main and test: from the first epoch in which a bond made from matured mined coins can vote
///   (maturity, then the bond's activation delay), rounded up to an epoch boundary and N:
///   28,800 on main.
/// * Dev with mainnet rules: from the earliest boundary the rules allow (the first positive
///   epoch boundary, 2,880), so finality can be exercised within days: the unlocked premine
///   (an ordinary origin) can be bonded at once, and bonds vote from their activation epoch
///   (2 epochs later). Until bonds register, finality stays on the depth rule.
pub fn finality(profile: Profile, emission: &EmissionParams) -> FinalityPins {
    let epoch = emission.staking_epoch_blocks;
    let step = lcm(lcm(epoch, z0_ledger::stake::EPOCH_BLOCKS), 10);
    let earliest = match profile {
        Profile::Dev => step,
        _ => emission.reward_maturity_blocks + (z0_stake::ACTIVATION_DELAY_EPOCHS + 1) * epoch,
    };
    let activation = earliest.div_ceil(step) * step;
    let mut p = FinalityParams::dev(activation);
    p.key_period_blocks = rules::KEY_PERIOD_BLOCKS;
    p.registration_lead_periods = z0_ledger::finality::default_registration_lead_for(rules::KEY_PERIOD_BLOCKS, epoch);
    FinalityPins::from(p)
}

fn lcm(a: u64, b: u64) -> u64 {
    let (mut x, mut y) = (a, b);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    a / x * b
}

/// Labels of the deterministic dev capabilities `z0d genesis --network dev` fills in.
const DEV_CAPABILITY_LABELS: [&str; 3] = ["development", "dev-founder-1", "dev-founder-2"];

/// Check loaded parameters against their profile. Run at every start.
///
/// * Dev without a `profile` block: only that the name is not main's or test's.
/// * Main, test, and dev with mainnet rules: every consensus value the profile fixes must be
///   exactly the profile's; genesis values (name, time, targets, capabilities, anchor
///   checkpoints, suite key pins) must be present and well formed. Main and test accept no
///   dev option, no deterministic dev capability, no unset checkpoint and only the approved
///   anchor set with the owner's treasuries.
///
/// Returns the notices to print (dev options).
/// Display names of founder 1 and founder 2 (`getblockinfo` reward `name`): the owners on main
/// and test, "Founder 1" and "Founder 2" elsewhere.
pub fn founder_names(params: &NetworkParams) -> [String; 2] {
    match Profile::of(params) {
        Ok(Profile::Main | Profile::Test) => rules::FOUNDER_NAMES.map(String::from),
        _ => ["Founder 1".into(), "Founder 2".into()],
    }
}

pub fn check(params: &NetworkParams) -> Result<Vec<String>, String> {
    let profile = Profile::of(params)?;
    let Some(pins) = params.profile.as_ref() else {
        if [Profile::Main, Profile::Test].iter().any(|p| params.network == p.default_network()) {
            return Err(format!(
                "{NETWORK_FILE}: the name {} is reserved; main and test are created with `z0d genesis --network main|test` ({GENESIS_FILE})",
                params.network
            ));
        }
        return Ok(vec![]);
    };
    let who = format!("{} (profile {})", profile.file(), profile.name());
    let fail = |msg: String| Err(format!("{who}: {msg}"));
    let dev = profile == Profile::Dev;
    let mut notices = Vec::new();
    // Name and chain id.
    if dev {
        let n = &params.network;
        if !n.starts_with("z0-dev") || n.len() > 32 {
            return fail(format!("a dev network is named z0-dev[...] (at most 32 bytes), not `{n}`"));
        }
    } else if params.network != profile.default_network() {
        return fail(format!("the network name must be {}", profile.default_network()));
    }
    // Governance: main and test need the owner's keys and the one-week delay.
    match &params.governance {
        None if !dev => return fail("governance (the owner key set) is required".into()),
        None => {}
        Some(g) => {
            if let Err(e) = g.params() {
                return fail(e);
            }
            if !dev && g.delay != z0_ledger::governance::MAINNET_DELAY {
                return fail(format!("governance delay must be {}", z0_ledger::governance::MAINNET_DELAY));
            }
            if !dev && g.uses_dev_keys() {
                return fail("governance uses a deterministic dev key".into());
            }
        }
    }
    for s in &pins.dev_options {
        if !dev {
            return fail(format!("dev option `{s}` exists only on dev networks"));
        }
        if !DEV_OPTIONS.contains(&s.as_str()) {
            return fail(format!("unknown dev option `{s}` ({})", DEV_OPTIONS.join(", ")));
        }
        notices.push(format!("DEV OPTION `{s}`: this network deviates from mainnet rules here (docs/deployment.md, Dev networks)"));
    }
    // Note version 3 and the address registry.
    if params.note_version != Some(rules::NOTE_VERSION) {
        return fail(format!("note_version must be {}", rules::NOTE_VERSION));
    }
    if params.registry != Some(rules::REGISTRY) {
        return fail(format!("registry must be the profile's: {}", serde_json::to_string(&rules::REGISTRY).unwrap_or_default()));
    }
    // Capabilities (development, premine, founders) for this chain, of its note version.
    let development = params.development_capability_bytes()?;
    let Some((reserve, founders)) = params.v2_capabilities()? else {
        return fail("the launch reserve and founders are missing".into());
    };
    let chain_id = params.chain().chain_id;
    for (what, cap) in [("development_capability", &development), ("launch_reserve", &reserve), ("founders[0]", &founders[0]), ("founders[1]", &founders[1])] {
        if let Err(e) = capability_of_version(cap, chain_id, rules::NOTE_VERSION) {
            return fail(format!("{what}: {e}"));
        }
        if !dev {
            // Anyone can derive the keys of a deterministic dev capability.
            for label in DEV_CAPABILITY_LABELS {
                if *cap == crate::params::dev_capability(chain_id, label) || *cap == crate::params::dev_capability_for(chain_id, label, rules::NOTE_VERSION) {
                    return fail(format!("{what} is the deterministic dev capability `{label}`, whose keys are public; supply a wallet's capability"));
                }
            }
        }
    }
    // Work: three families, 30 s, the profile's merged-mining id, the 6 h ASERT half-life and
    // the 15 min future limit.
    if params.scrypt_target_bits.is_none() {
        return fail("three proof families (sha256d, qpow, scrypt) are required".into());
    }
    if !dev && params.asert_half_life != Some(rules::ASERT_HALF_LIFE) {
        return fail(format!("asert_half_life must be {}", rules::ASERT_HALF_LIFE));
    }
    if !dev && params.future_limit != Some(rules::FUTURE_LIMIT) {
        return fail(format!("future_limit must be {}", rules::FUTURE_LIMIT));
    }
    if !dev && params.quantus_rewards_preimage.as_deref() != Some(crate::anchoring::QTC_TREASURY_INNER_HASH) {
        return fail(format!("quantus_rewards_preimage must be the treasury inner hash {}", crate::anchoring::QTC_TREASURY_INNER_HASH));
    }
    // The network-wide AuxPoW treasury: main and test take the owner's script from
    // genesis.json and never a dev placeholder; a missing or placeholder value stops the node.
    if let Err(e) = params.treasury() {
        return fail(e);
    }
    // Initial targets: main and test start from the measured hashrate of each family, never
    // from the 2^bits default.
    if !dev && params.initial_targets.is_none() {
        return fail("initial_targets is required: a launch input, `z0d genesis --initial-hashrate sha256d=H/s --initial-hashrate scrypt=H/s --initial-hashrate qpow=H/s`".into());
    }
    if let Some(t) = &params.initial_targets {
        if t.scrypt.is_none() {
            return fail("initial_targets needs all three families".into());
        }
        for x in [Some(&t.sha256d), Some(&t.qpow), t.scrypt.as_ref()].into_iter().flatten() {
            let v = match crate::params::target_from_hex(x) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            if v.is_zero() || v > z0_mining::U320::pow2(255) {
                return fail(format!("initial target {x} must be 1 to 2^255"));
            }
        }
    }
    if params.aux_chain_id != profile.aux_chain_id() {
        return fail(format!("aux_chain_id must be {:#06x}", profile.aux_chain_id()));
    }
    if params.genesis_time == 0 {
        return fail("genesis_time is not set".into());
    }
    let e = emission(params);
    if params.work().family_spacing() != e.family_block_target_seconds() {
        return fail("per-family spacing must be 90 s".into());
    }
    // Windows and finality.
    if (params.anchor_window, params.payment_window, params.finality_depth) != (rules::ANCHOR_WINDOW, rules::PAYMENT_WINDOW, Some(rules::FINALITY_DEPTH)) {
        return fail(format!(
            "anchor_window {}, payment_window {} and finality_depth {} are fixed by the profile",
            rules::ANCHOR_WINDOW,
            rules::PAYMENT_WINDOW,
            rules::FINALITY_DEPTH
        ));
    }
    let want = finality(profile, e);
    if params.finality != Some(want) {
        return fail(format!("finality must be the profile's: {}", serde_json::to_string(&want).unwrap_or_default()));
    }
    // Proof suites: only the dedicated circuits, from genesis.
    if params.payments.is_some() || params.staking_proofs.is_some() {
        return fail("the OpenVM verifiers (`payments`, `staking_proofs`) are refused".into());
    }
    if params.dev_stake_native && !dev_option(params, "native-stake") {
        return fail("native staking (NOT private) needs the `native-stake` dev option".into());
    }
    let no_suites = dev_option(params, "no-proof-suites");
    // Main and test: only the zero-knowledge suites. Dev with `upstream-suites`: only the upstream
    // ones (the kind's parameter set is checked with the pins, `PaymentSuitePins::check`).
    let upstream = dev && dev_option(params, "upstream-suites");
    let (ps, pk) = rules::PAYMENT_SUITE;
    let payment_kind_ok = |k: &str| if upstream { rules::UPSTREAM_PAYMENT_KINDS.contains(&k) } else { k == pk };
    let payment_ok = match params.payment_suites.as_slice() {
        [] => no_suites,
        [s] => {
            s.suite == ps
                && payment_kind_ok(&s.kind)
                && crate::params::payment_kind_params_id(&s.kind) == Some(s.params_id.as_str())
                && s.activation_height == 0
                && s.sunset_height.is_none()
                && s.protocol_version.unwrap_or(1) == 1
                && !no_suites
        }
        _ => false,
    };
    if !payment_ok {
        let kinds = if upstream { rules::UPSTREAM_PAYMENT_KINDS.join(" or ") } else { pk.to_string() };
        return fail(format!("payment_suites must be exactly suite {ps} kind {kinds} from height 0 (keys and manifest are operator-local)"));
    }
    let (ss, sk) = rules::STAKE_SUITE;
    let sk = if upstream { rules::UPSTREAM_STAKE_KIND } else { sk };
    let stake_ok = match params.stake_suites.as_slice() {
        [] => no_suites,
        [s] => {
            s.suite == ss
                && s.kind == sk
                && crate::stake_suites::stake_kind_params_id(&s.kind) == Some(s.params_id.as_str())
                && s.activation_height == 0
                && s.sunset_height.is_none()
                && s.protocol_version.unwrap_or(1) == 1
                && !no_suites
        }
        _ => false,
    };
    if !stake_ok {
        return fail(format!("stake_suites must be exactly suite {ss} kind {sk} from height 0 (keys and manifest are operator-local)"));
    }
    // Anchoring: required from genesis, the approved set with the owner's treasuries.
    let Some(a) = &params.anchoring else {
        return fail("anchoring is required from genesis".into());
    };
    if a.required_from != 0 {
        return fail("anchoring.required_from must be 0".into());
    }
    if a.dev_qpow_unanchored && !dev_option(params, "no-quantus-anchor") {
        return fail("anchoring.dev_qpow_unanchored needs the `no-quantus-anchor` dev option".into());
    }
    // Main and test: `params(false)` refuses unset checkpoints and the dev flag.
    let registry = a.params(dev)?;
    if !dev_option(params, "regtest-parents") {
        let approved = crate::anchoring::AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains: approved_registry(0) }.params(true)?;
        let ids: Vec<u8> = a.chains.iter().map(|c| c.id).collect();
        if ids.len() != 3 || ![ID_DGB, ID_DOGE, ID_QTC].iter().all(|i| ids.contains(i)) {
            return fail("anchoring must list exactly DigiByte (1), Dogecoin (2) and Quantus (3) (mainnet-plan 2.2)".into());
        }
        for id in [ID_DGB, ID_DOGE, ID_QTC] {
            let (have, want) = (registry.chain(id).expect("listed"), approved.chain(id).expect("approved"));
            if have.treasury.script != want.treasury.script || have.families != want.families || have.activation != 0 {
                return fail(format!("anchor chain {id}: treasury, families and activation must be the approved ones (mainnet-plan 2.2)"));
            }
        }
    }
    Ok(notices)
}

/// Main and test: the suite key packages must be the ones this build pins ([`rules::PA2_MAIN`],
/// [`rules::SA2_MAIN`], by the SHA3-512 of their `manifest.txt`). A dev network with mainnet
/// rules pins its own keys. Run by `z0d genesis` and at every start, after [`check`] (apart
/// from it, so the profile rules can be tested with stand-in key directories).
pub fn check_packages(params: &NetworkParams) -> Result<(), String> {
    let profile = Profile::of(params)?;
    let Some((pay, stake)) = main_suites(profile) else {
        return Ok(());
    };
    let pinned = |have: Option<&str>, want: &str| have.is_some_and(|h| h.eq_ignore_ascii_case(want));
    let who = format!("{} (profile {})", profile.file(), profile.name());
    if !pinned(params.payment_suites.first().map(|s| s.manifest_sha3_512.as_str()), &pay.manifest_sha3_512) {
        return Err(format!("{who}: payment suite 2 must be the {} package (manifest {})", pay.name, pay.manifest_sha3_512));
    }
    if !pinned(params.stake_suites.first().map(|s| s.manifest_sha3_512.as_str()), &stake.manifest_sha3_512) {
        return Err(format!("{who}: stake suite 2 must be the {} package (manifest {})", stake.name, stake.manifest_sha3_512));
    }
    Ok(())
}

/// What `z0d genesis` needs.
#[derive(Clone, Debug, Default)]
pub struct GenesisOptions {
    /// Dev only: the network name (default `z0-dev`; must start with it). Main and test have
    /// fixed names.
    pub name: Option<String>,
    pub genesis_time: u64,
    /// Premine recipient (launch reserve): a z0 address or hex capability for this chain.
    /// Because a capability is bound to its chain id, it must be made for this network name
    /// (`z0-wallet --network z0-main address --hex`).
    pub premine: String,
    /// Founder recipients. Required on main and test. Dev default: deterministic dev
    /// capabilities (NOT private).
    pub founders: [Option<String>; 2],
    /// Development fund. Required on main and test. Dev default: the deterministic dev
    /// capability (NOT private).
    pub development: Option<String>,
    /// Initial target 2^bits of every family (default 236).
    pub target_bits: Option<u32>,
    /// Measured hashrate per family (hashes per second: sha256d, qpow, scrypt), replacing
    /// `target_bits` for that family: its first target finds one block per 90 s (all three
    /// families mining) at that rate.
    pub initial_hashrate: [Option<f64>; 3],
    /// PA2 key directory (its `manifest.txt` is pinned by SHA3-512).
    pub pa2_keys: Option<String>,
    /// SA2 key directory (the `sa2-main` package on mainnet rules).
    pub sa2_keys: Option<String>,
    /// Anchoring pins. Main and test: the approved registry with each chain's checkpoint.
    pub anchoring: Option<crate::anchoring::AnchoringPins>,
    /// Dev only.
    pub dev_options: Vec<String>,
    /// Governance public keys (hex, or a file holding the hex), 1 to 5. Required on main and
    /// test. Dev default: the deterministic dev keys (NOT secret).
    pub governance_keys: Vec<String>,
    /// Signatures an update needs (default 2, or 1 with a single key).
    pub governance_threshold: Option<u8>,
    /// The network-wide SHA256d and Scrypt parent treasury (`aux_treasury_script`): a hex output
    /// script, or `kind:address` with kind ltc, doge, dgb or xec. Required on main and test.
    /// Dev default: the dev placeholder.
    pub aux_treasury: Option<String>,
}

/// The `aux_treasury_script` hex of a `--aux-treasury` value (hex script or `kind:address`).
pub fn aux_treasury_hex(text: &str) -> Result<String, String> {
    let t = text.trim();
    let script = match t.split_once(':') {
        Some((kind @ ("ltc" | "doge" | "dgb" | "xec"), address)) => crate::anchoring::treasury_script(address.trim(), kind)?,
        Some((kind, _)) => return Err(format!("--aux-treasury: unknown address kind `{kind}` (ltc, doge, dgb, xec) or a hex output script")),
        None => hex::decode(t).map_err(|_| format!("--aux-treasury `{t}`: neither a hex output script nor kind:address"))?,
    };
    let hex = hex::encode(script);
    crate::params::aux_treasury_script(&hex).map_err(|e| format!("--aux-treasury: {e}"))?;
    Ok(hex)
}

/// The genesis governance pins: the given keys (main, test, dev), or the dev key set.
fn governance(dev: bool, o: &GenesisOptions) -> Result<crate::params::GovernancePins, String> {
    if o.governance_keys.is_empty() {
        return Ok(crate::params::GovernancePins::dev());
    }
    let keys = o
        .governance_keys
        .iter()
        .map(|k| {
            let k = k.trim();
            if hex::decode(k).is_ok() {
                Ok(k.to_ascii_lowercase())
            } else {
                std::fs::read_to_string(k).map(|t| t.trim().to_ascii_lowercase()).map_err(|e| format!("--governance-key {k}: {e}"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = o.governance_threshold.unwrap_or(if keys.len() > 1 { 2 } else { 1 });
    let delay = if dev { z0_ledger::governance::DEV_DELAY } else { z0_ledger::governance::MAINNET_DELAY };
    let g = crate::params::GovernancePins { keys, threshold, delay };
    g.params()?;
    if !dev && g.uses_dev_keys() {
        return Err("--governance-key: a deterministic dev key cannot govern main or test".into());
    }
    Ok(g)
}

/// `cap` decodes as a capability for `chain_id` and makes notes of `note_version` (a version 2
/// capability for 2, a version 3 one for 3).
fn capability_of_version(cap: &[u8], chain_id: [u8; 32], note_version: u16) -> Result<(), String> {
    let c = z0_relation::RecipientCapability::from_bytes(cap, chain_id).map_err(|e| format!("not a capability for this chain: {e:?}"))?;
    let want = if note_version == z0_relation::TAGGED_NOTE_VERSION { z0_relation::TAGGED_CAPABILITY_VERSION } else { z0_relation::RECIPIENT_CAPABILITY_VERSION };
    if c.version() != want {
        return Err(format!(
            "a version {} capability; this network has note version {note_version} and pays version {want} capabilities only (create the wallet with --note-version {note_version})",
            c.version()
        ));
    }
    Ok(())
}

fn recipient(text: &str, chain_id: [u8; 32], what: &str) -> Result<String, String> {
    let t = text.trim();
    let b = if crate::node::is_address_text(t) {
        z0_address::decode(t, chain_id).map_err(|e| format!("{what}: {e}"))?
    } else {
        hex::decode(t).map_err(|_| format!("{what}: neither a z0 address nor a hex capability"))?
    };
    capability_of_version(&b, chain_id, rules::NOTE_VERSION).map_err(|e| format!("{what}: {e}"))?;
    Ok(hex::encode(b))
}

/// The payment suite kind `z0d genesis` writes: main's, or with the dev option
/// `upstream-suites` the upstream `pa2-v1`.
fn genesis_payment_kind(o: &GenesisOptions) -> (&'static str, &'static str) {
    if o.dev_options.iter().any(|s| s == "upstream-suites") {
        (rules::UPSTREAM_PAYMENT_KINDS[0], crate::params::UPSTREAM_PARAMS_ID)
    } else {
        (rules::PAYMENT_SUITE.1, rules::PARAMS_ID)
    }
}

fn manifest_pin(dir: &str) -> Result<String, String> {
    use sha3::{Digest, Sha3_512};
    let m = std::fs::read(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
    Ok(hex::encode(Sha3_512::digest(&m)))
}

/// The parameters of a new chain of `profile`, checked by [`check`]: `genesis.json` of main or
/// test, or the `network.json` of a dev network with mainnet rules.
pub fn genesis_params(profile: Profile, o: &GenesisOptions) -> Result<NetworkParams, String> {
    let dev = profile == Profile::Dev;
    if o.genesis_time == 0 {
        return Err("--genesis-time is required".into());
    }
    if o.premine.trim().is_empty() {
        return Err("--premine <z0 address or hex capability for this network> is required".into());
    }
    if !dev {
        if o.name.as_deref().is_some_and(|n| n != profile.default_network()) {
            return Err(format!("the network name of {} is {}; --name is for dev networks", profile.name(), profile.default_network()));
        }
        if !o.dev_options.is_empty() {
            return Err(format!("--dev-option exists only on dev networks, not on {}", profile.name()));
        }
        let missing: Vec<&str> = [
            ("--founder1", o.founders[0].is_none()),
            ("--founder2", o.founders[1].is_none()),
            ("--development", o.development.is_none()),
            ("--pa2-keys", o.pa2_keys.is_none()),
            ("--sa2-keys", o.sa2_keys.is_none()),
            ("--anchoring", o.anchoring.is_none()),
            ("--governance-key", o.governance_keys.is_empty()),
            ("--aux-treasury", o.aux_treasury.is_none()),
            ("--initial-hashrate sha256d", o.initial_hashrate[0].is_none()),
            ("--initial-hashrate qpow", o.initial_hashrate[1].is_none()),
            ("--initial-hashrate scrypt", o.initial_hashrate[2].is_none()),
        ]
        .iter()
        .filter_map(|(k, m)| m.then_some(*k))
        .collect();
        if !missing.is_empty() {
            return Err(format!("{} needs every genesis value; missing: {}", profile.default_network(), missing.join(", ")));
        }
    }
    let mut p = NetworkParams::dev(o.genesis_time);
    p.network = match (&o.name, dev) {
        (Some(n), true) => n.clone(),
        _ => profile.default_network().into(),
    };
    let bits = o.target_bits.unwrap_or(rules::DEFAULT_TARGET_BITS);
    (p.sha256d_target_bits, p.qpow_target_bits, p.scrypt_target_bits) = (bits, bits, Some(bits));
    if !dev {
        (p.asert_half_life, p.future_limit) = (Some(rules::ASERT_HALF_LIFE), Some(rules::FUTURE_LIMIT));
        p.quantus_rewards_preimage = Some(crate::anchoring::QTC_TREASURY_INNER_HASH.into());
    }
    p.aux_treasury_script = o.aux_treasury.as_deref().map(aux_treasury_hex).transpose()?;
    if o.initial_hashrate.iter().any(Option::is_some) {
        let spacing = rules::FAMILY_SPACING_SECONDS;
        let t = |i: usize| -> Result<String, String> {
            match o.initial_hashrate[i] {
                Some(h) => Ok(crate::params::target_for_hashrate(h, spacing)?.to_be_hex()[16..].to_string()),
                None => Ok(z0_mining::U320::pow2(bits).to_be_hex()[16..].to_string()),
            }
        };
        p.initial_targets = Some(crate::params::InitialTargets { sha256d: t(0)?, qpow: t(1)?, scrypt: Some(t(2)?) });
    }
    p.aux_chain_id = profile.aux_chain_id();
    (p.anchor_window, p.payment_window, p.finality_depth) = (rules::ANCHOR_WINDOW, rules::PAYMENT_WINDOW, Some(rules::FINALITY_DEPTH));
    (p.note_version, p.registry) = (Some(rules::NOTE_VERSION), Some(rules::REGISTRY));
    let chain_id = p.chain().chain_id;
    let dev_cap = |label: &str| hex::encode(crate::params::dev_capability_for(chain_id, label, rules::NOTE_VERSION));
    p.development_capability = match &o.development {
        Some(d) => recipient(d, chain_id, "development")?,
        None => dev_cap(DEV_CAPABILITY_LABELS[0]),
    };
    let founder = |i: usize| -> Result<String, String> {
        match &o.founders[i] {
            Some(t) => recipient(t, chain_id, &format!("founder {}", i + 1)),
            None => Ok(dev_cap(DEV_CAPABILITY_LABELS[i + 1])),
        }
    };
    p.profile = Some(ProfilePins {
        name: profile.name().into(),
        launch_reserve: recipient(&o.premine, chain_id, "premine")?,
        founders: [founder(0)?, founder(1)?],
        dev_options: o.dev_options.clone(),
    });
    p.finality = Some(finality(profile, p.emission()));
    p.governance = Some(governance(dev, o)?);
    if let Some(dir) = &o.pa2_keys {
        // The payment keys' manifest must be for this profile's reward maturity and note version
        // (`pa2-main`: a first line `maturity 20160`, then `note 3`; no maturity line = the dev's
        // 10,080, no note line = version 2), as z0d checks at start.
        let want = p.emission().reward_maturity_blocks;
        let text = std::fs::read_to_string(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
        let mut lines = text.lines().peekable();
        let got = match lines.peek().and_then(|l| l.strip_prefix("maturity ")) {
            None => z0_stake::StakeParams::DEV.reward_maturity_blocks,
            Some(m) => {
                let m = m.trim().parse::<u64>().map_err(|_| format!("{dir}/manifest.txt: bad `maturity` line"))?;
                lines.next();
                m
            }
        };
        if got != want {
            return Err(format!("--pa2-keys {dir}: the manifest is for reward maturity {got}, this network needs {want} (use the pa2-main key package)"));
        }
        let note = match lines.peek().and_then(|l| l.strip_prefix("note ")) {
            None => z0_relation::RECIPIENT_NOTE_VERSION,
            Some(n) => n.trim().parse::<u16>().map_err(|_| format!("{dir}/manifest.txt: bad `note` line"))?,
        };
        if note != p.note_version() {
            return Err(format!(
                "--pa2-keys {dir}: the manifest is for note version {note}, this network has note version {} (use the pa2-main key package of note version {})",
                p.note_version(),
                p.note_version()
            ));
        }
        let (kind, params_id) = genesis_payment_kind(o);
        p.payment_suites = vec![crate::params::PaymentSuitePins {
            suite: rules::PAYMENT_SUITE.0,
            name: if got == z0_stake::StakeParams::DEV.reward_maturity_blocks { "PA2-DEV".into() } else { rules::PA2_MAIN.name.into() },
            kind: kind.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: dir.clone(),
            manifest_sha3_512: manifest_pin(dir)?,
            params_id: params_id.into(),
        }];
    }
    if let Some(dir) = &o.sa2_keys {
        // The stake keys' manifest must name this profile's relation parameters (`sa2-main`:
        // a first line `params 2880 20160`, with ` 3` after it for note version 3; no line =
        // the dev values 1440 / 10,080 with note version 2).
        let want = z0_stake::StakeParams::from_emission(p.emission()).with_note_version(p.note_version());
        let text = std::fs::read_to_string(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
        let line = text.lines().next().and_then(|l| l.strip_prefix("params ")).map(str::to_string);
        let got = match line {
            None => z0_stake::StakeParams::DEV,
            Some(l) => {
                let v: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                match v.as_slice() {
                    [e, m] => z0_stake::StakeParams { epoch_blocks: *e, reward_maturity_blocks: *m, note_version: z0_relation::RECIPIENT_NOTE_VERSION },
                    [e, m, 3] => z0_stake::StakeParams { epoch_blocks: *e, reward_maturity_blocks: *m, note_version: z0_relation::TAGGED_NOTE_VERSION },
                    _ => return Err(format!("{dir}/manifest.txt: bad `params` line")),
                }
            }
        };
        if got != want {
            return Err(format!(
                "--sa2-keys {dir}: the manifest is for epoch {} / maturity {} / note version {}, this network needs {} / {} / {} (use the sa2-main key package)",
                got.epoch_blocks, got.reward_maturity_blocks, got.note_version, want.epoch_blocks, want.reward_maturity_blocks, want.note_version
            ));
        }
        let upstream = o.dev_options.iter().any(|s| s == "upstream-suites");
        let (kind, params_id) =
            if upstream { (rules::UPSTREAM_STAKE_KIND, crate::params::UPSTREAM_PARAMS_ID) } else { (rules::STAKE_SUITE.1, rules::PARAMS_ID) };
        p.stake_suites = vec![crate::stake_suites::StakeSuitePins {
            suite: rules::STAKE_SUITE.0,
            name: if got == z0_stake::StakeParams::DEV { "SA2-DEV".into() } else { rules::SA2_MAIN.name.into() },
            kind: kind.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: dir.clone(),
            manifest_sha3_512: manifest_pin(dir)?,
            params_id: params_id.into(),
        }];
    }
    p.anchoring = o.anchoring.clone();
    check(&p)?;
    Ok(p)
}
