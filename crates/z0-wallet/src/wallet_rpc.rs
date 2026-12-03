//! The exchange wallet API behind `z0-wallet-rpc`: JSON-RPC over HTTP on localhost with a
//! bearer token, like z0d. Transport-independent here so tests call [`WalletService::handle`].
//!
//! Request `{"method": "...", "params": {...}}`, answer `{"result": ...}` or `{"error": "..."}`.
//! Amounts are integers in atoms (1 Z0 = 100000000 atoms).
//!
//! * `get_height` -> `{height, finalized_height}` (after a refresh).
//! * `refresh` -> sync with z0d and trial-decrypt new payments; every read method below does it
//!   first, so answers are current.
//! * `get_balance` -> `{balance, unlocked, immature, pending_out, height, finalized_height,
//!   per_subaddress: [{index, balance, unlocked}]}`. `unlocked` = spendable now (final, mature,
//!   not locked by a pending send).
//! * `get_address` -> the primary address (and its short address on a note version 3 network).
//!   `new_address {label?}` -> `{index, address, label}`.
//!   `list_addresses` -> `[{index, address, label, balance}]` (index 0 is the primary).
//!   On a note version 3 network a subaddress is the wallet's short address with a tag (69
//!   characters), payable once the wallet's address is registered:
//!   `register_address {fee?}` -> `{job, status}` (a payment to this wallet that registers it;
//!   the registry burn is added to the fee; `job` is null with the reason in `status` when the
//!   network has no registry or the address is registered already), and `get_registration` ->
//!   `{supported, short_address, registered, final, height, burn}`.
//! * `get_transfers {in?: true, out?: true, min_height?: 0, subaddress?}` -> `{transfers: [{type,
//!   amount, fee, subaddress, address, label, height, confirmations, final, commitment, id, kind,
//!   spent}]}`.
//! * `transfer {address, amount, fee?: 0, max_inputs?: 1, consolidate?: true}` -> `{job, status}`
//!   at once. `address` is a full address or a short one (resolved with the node's registry and
//!   checked against its handle; a tag in it credits the recipient's subaddress). A transfer to
//!   the network's burn address (`getburns.burn_address` on z0d) burns the amount in public.
//!   Proving runs in the background (a minute or two with the payment-air prover on a CPU,
//!   about 20 minutes with the OpenVM prover). With
//!   `max_inputs` 2..=8 a payment that needs more notes than that first merges notes in the
//!   background (status `consolidating`, [`crate::consolidate`]; rounds of merges to this wallet,
//!   each waited for until final), then pays. `get_transfer_status {job}` -> `{job, status:
//!   "preparing" | "consolidating" | "proving" | "submitted" | "failed", elapsed_seconds, error?,
//!   payment_id?, commitment?, fee, amount, merges}`.
//! * `consolidate {merge_inputs?: 8, many?: 32, max_merges?: 4}` -> `{job, status, merges}`: when
//!   the wallet holds more than `many` spendable notes, merge the smallest ones in the background
//!   (`merges` planned; the job's status as for `transfer`).
//! * `prove_payment {commitment | id}` -> `{proof}` (received note by commitment, or a sent
//!   payment by id or recipient output commitment). `verify_payment {proof, address?}` ->
//!   `{valid, amount, address, height, block_id, confirmations, final, ...}`.
//! * `validate_address {address}` -> `{valid, network, fingerprint, subaddress (index of this
//!   wallet or null), error?}`.
//!
//! A watch-only wallet answers everything except `transfer` (refused: no spending keys) and
//! `new_address` with an incoming-only view key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Value};
use z0_relation::WalletKeys;

use crate::consolidate::{merge_request, merges_in_flight, plan_for_payment, plan_tidy, MAX_ROUNDS};
use crate::node::NodeRpc;
use crate::prover_slot::ProverSlot;
use crate::scan::Note;
use crate::send::{prepare_send_notes_with, prepare_send_with, record_pending, resolve_short_address, submit_suite, PreparedSend, SendOptions, SendRequest, MAX_MULTI_INPUTS};
use crate::{payproof, receive, sync, transfers, Wallet, WalletError};

/// Makes a node client per request (HTTP in the binary, in-process in tests).
pub type NodeFactory = Arc<dyn Fn() -> Box<dyn NodeRpc> + Send + Sync>;
/// Turns a prepared payment into proof bytes (the external prover in the binary).
pub type ProveFn = Arc<dyn Fn(&PreparedSend, &AtomicBool) -> Result<Vec<u8>, WalletError> + Send + Sync>;
/// Compares the prover's payment suite with the node's (`getpaymentsuites`) before a witness is
/// built: kind, key manifest, parameter set, active for the next block.
pub type SuiteCheck = Arc<dyn Fn(&mut dyn NodeRpc) -> Result<(), WalletError> + Send + Sync>;

/// A configured prover as the service uses it: [`ProveFn`], the payment suite its proofs are
/// submitted as, and the check against the node (none for the OpenVM prover, suite 1).
pub fn prover_from_config(cfg: crate::ProverConfig) -> (ProveFn, u16, Option<SuiteCheck>) {
    let suite = cfg.proof_suite();
    let check: Option<SuiteCheck> = cfg.pa2.is_some().then(|| {
        let cfg = cfg.clone();
        Arc::new(move |rpc: &mut dyn NodeRpc| crate::check_suite(&cfg, rpc)) as SuiteCheck
    });
    let prove: ProveFn = Arc::new(move |prepared, cancel| crate::prove(&cfg, &prepared.prover_input, &mut |_| {}, cancel).map(|o| o.proof));
    (prove, suite, check)
}

/// What a background job proves with.
#[derive(Clone)]
struct Proving {
    slot: ProverSlot,
    prove: ProveFn,
    cancel: Arc<AtomicBool>,
    suite: u16,
    check: Option<SuiteCheck>,
}

#[derive(Clone, Debug)]
struct Job {
    status: &'static str,
    started: Instant,
    error: Option<String>,
    payment_id: Option<String>,
    commitment: Option<String>,
    amount: u64,
    fee: u64,
    merges: usize,
}

struct State {
    wallet: Wallet,
    path: PathBuf,
    keys: Option<WalletKeys>,
}

/// One wallet served over RPC.
pub struct WalletService {
    state: Arc<Mutex<State>>,
    node: NodeFactory,
    prove: Option<ProveFn>,
    jobs: Arc<Mutex<BTreeMap<u64, Job>>>,
    next_job: Mutex<u64>,
    cancel: Arc<AtomicBool>,
    slot: ProverSlot,
    /// The payment suite the prover's proofs are for (1: the OpenVM prover).
    suite: u16,
    suite_check: Option<SuiteCheck>,
}

type Shared = Arc<Mutex<State>>;

/// One payment (or merge: `notes` given) of a background job: the prover slot first, then the
/// witness with the wallet locked (its inputs are locked at once by a placeholder pending send),
/// the proof without the lock, then submit and record. Returns (payment id, recipient output).
fn job_send(state: &Shared, rpc: &mut dyn NodeRpc, pv: &Proving, tag: &str, req: SendRequest, notes: Option<Vec<Note>>, max_inputs: usize, opts: SendOptions) -> Result<(String, String), WalletError> {
    // The prover must prove for a suite the node accepts in the next block, with the node's keys
    // and parameter set: refuse here, before any note is locked or any witness leaves the wallet.
    if let Some(check) = &pv.check {
        check(rpc)?;
    }
    let guard = pv.slot.acquire(&mut || {})?;
    let prepared = {
        let mut g = state.lock().unwrap();
        let st = &mut *g;
        let keys = st.keys.as_ref().ok_or_else(|| WalletError::Keys("watch-only".into()))?;
        sync(&mut st.wallet, rpc)?;
        receive(&mut st.wallet, keys, rpc)?;
        let prepared = match notes {
            Some(n) => prepare_send_notes_with(&st.wallet, keys, rpc, &req, n, &opts)?,
            None => prepare_send_with(&st.wallet, keys, rpc, &req, max_inputs, &opts)?,
        };
        // Lock the inputs at once so another job does not pick them while proving.
        let placeholder = crate::send::Submitted { id: tag.to_string(), reference_height: prepared.reference_height, valid_until_height: prepared.valid_until_height };
        record_pending(&mut st.wallet, &prepared, &placeholder, 0);
        st.wallet.save(&st.path)?;
        prepared
    };
    let proof = (pv.prove)(&prepared, &pv.cancel);
    drop(guard);
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    // Drop the placeholder; on success record the real pending send.
    st.wallet.scan_mut().pending.retain(|p| p.id != tag);
    st.wallet.scan_mut().sent.retain(|p| p.id != tag);
    let result = proof.and_then(|proof| submit_suite(rpc, &prepared, &proof, pv.suite));
    let out = result.map(|s| {
        record_pending(&mut st.wallet, &prepared, &s, now_unix());
        (s.id, prepared.recipient_commitment.clone())
    });
    st.wallet.save(&st.path)?;
    out
}

/// Sync, then whether merges of this wallet are in flight and the wallet's scan (cloned).
fn job_refresh(state: &Shared, rpc: &mut dyn NodeRpc) -> Result<(bool, crate::scan::ScanState), WalletError> {
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    let keys = st.keys.as_ref().ok_or_else(|| WalletError::Keys("watch-only".into()))?;
    sync(&mut st.wallet, rpc)?;
    receive(&mut st.wallet, keys, rpc)?;
    st.wallet.save(&st.path)?;
    Ok((merges_in_flight(st.wallet.scan()), st.wallet.scan().clone()))
}

/// Merge `groups` (one job_send each, as merges to this wallet). Returns how many were submitted.
fn job_merges(state: &Shared, rpc: &mut dyn NodeRpc, pv: &Proving, job: u64, groups: Vec<Vec<Note>>, fee: u64) -> Result<usize, WalletError> {
    let mut n = 0;
    for (i, g) in groups.into_iter().enumerate() {
        let req = {
            let st = state.lock().unwrap();
            merge_request(&st.wallet, &g, fee)?
        };
        let max = g.len();
        job_send(state, rpc, pv, &format!("job-{job}-merge-{i}"), req, Some(g), max, SendOptions::default())?;
        n += 1;
    }
    Ok(n)
}

fn err(e: WalletError) -> String {
    e.to_string()
}

fn u64_param(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a non-negative integer (atoms)")),
    }
}

fn str_param<'a>(p: &'a Value, k: &str) -> Result<&'a str, String> {
    p.get(k).and_then(Value::as_str).ok_or_else(|| format!("missing {k}"))
}

impl WalletService {
    /// Serve `wallet` (saved at `path`). `keys` are the unsealed spending keys of a hot wallet
    /// (`None` for a watch-only wallet). `prove` is needed for `transfer`.
    pub fn new(wallet: Wallet, path: PathBuf, keys: Option<WalletKeys>, node: NodeFactory, prove: Option<ProveFn>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State { wallet, path, keys })),
            node,
            prove,
            jobs: Arc::new(Mutex::new(BTreeMap::new())),
            next_job: Mutex::new(1),
            cancel: Arc::new(AtomicBool::new(false)),
            slot: ProverSlot::none(),
            suite: z0_ledger::DEFAULT_PROOF_SUITE,
            suite_check: None,
        }
    }

    /// Submit this service's proofs as payment suite `suite` (the payment-air prover: 2 or
    /// above) and run `check` against the node before each one ([`prover_from_config`]).
    pub fn with_suite(mut self, suite: u16, check: Option<SuiteCheck>) -> Self {
        self.suite = suite;
        self.suite_check = check;
        self
    }

    fn proving(&self, prove: ProveFn) -> Proving {
        Proving { slot: self.slot.clone(), prove, cancel: self.cancel.clone(), suite: self.suite, check: self.suite_check.clone() }
    }

    /// Take `slot` (this machine's prover slot, [`crate::prover_slot`]) before each witness.
    pub fn with_slot(mut self, slot: ProverSlot) -> Self {
        self.slot = slot;
        self
    }

    fn new_job(&self, status: &'static str, amount: u64, fee: u64) -> u64 {
        let id = {
            let mut n = self.next_job.lock().unwrap();
            let id = *n;
            *n += 1;
            id
        };
        self.jobs.lock().unwrap().insert(id, Job { status, started: Instant::now(), error: None, payment_id: None, commitment: None, amount, fee, merges: 0 });
        id
    }

    /// `consolidate`: merge the smallest notes in the background when there are many.
    fn start_consolidate(&self, p: &Value) -> Result<Value, String> {
        let prove = self.prove.clone().ok_or("consolidation is disabled: no prover configured (--prover, --openvm-toml, --vmexe)")?;
        let merge_inputs = u64_param(p, "merge_inputs")?.unwrap_or(MAX_MULTI_INPUTS as u64) as usize;
        let many = u64_param(p, "many")?.unwrap_or(crate::consolidate::DEFAULT_MANY_NOTES as u64) as usize;
        let max_merges = u64_param(p, "max_merges")?.unwrap_or(4) as usize;
        let groups = {
            let mut g = self.state.lock().unwrap();
            if g.keys.is_none() {
                return Err("this is a watch-only wallet: it can never spend".into());
            }
            self.refresh(&mut g)?;
            plan_tidy(g.wallet.scan(), many, merge_inputs, max_merges)
        };
        let planned = groups.len();
        if planned == 0 {
            return Ok(json!({"job": null, "status": "nothing to merge", "merges": 0}));
        }
        let id = self.new_job("consolidating", 0, 0);
        let (state, jobs, node, pv) = (self.state.clone(), self.jobs.clone(), self.node.clone(), self.proving(prove));
        std::thread::spawn(move || {
            let mut rpc = node();
            let r = job_merges(&state, rpc.as_mut(), &pv, id, groups, 0);
            if let Some(j) = jobs.lock().unwrap().get_mut(&id) {
                match r {
                    Ok(n) => {
                        j.status = "submitted";
                        j.merges = n;
                    }
                    Err(e) => {
                        j.status = "failed";
                        j.error = Some(e.to_string());
                    }
                }
            }
        });
        Ok(json!({"job": id, "status": "consolidating", "merges": planned}))
    }

    /// Stop running proofs (on shutdown).
    pub fn cancel_jobs(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    fn refresh(&self, st: &mut State) -> Result<(), String> {
        let mut rpc = (self.node)();
        sync(&mut st.wallet, rpc.as_mut()).map_err(err)?;
        match &st.keys {
            Some(k) => receive(&mut st.wallet, k, rpc.as_mut()).map(drop).map_err(err)?,
            None => crate::receive::receive_watch(&mut st.wallet, rpc.as_mut()).map(drop).map_err(err)?,
        }
        st.wallet.save(&st.path).map_err(err)
    }

    fn balances(st: &State) -> Value {
        let w = &st.wallet;
        let s = w.scan();
        let b = w.balance();
        let mut per: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        per.insert(0, (0, 0));
        for a in w.addresses() {
            per.insert(a.index, (0, 0));
        }
        for n in s.notes.iter().filter(|n| n.spent_height.is_none()) {
            let e = per.entry(s.address_index(&n.commitment)).or_default();
            e.0 += n.amount;
            if s.is_spendable(n) {
                e.1 += n.amount;
            }
        }
        json!({
            "balance": b.total,
            "unlocked": b.spendable,
            "immature": b.immature,
            "pending_out": b.pending_out,
            "height": b.tip,
            "finalized_height": s.finalized,
            "watch_only": w.is_watch_only(),
            // By note role; founder and launch-reserve notes exist only under emission v2.
            "by_role": {
                "miner": b.miner,
                "development": b.development,
                "staking": b.staking,
                "founder": b.founder,
                "launch_reserve": b.launch_reserve,
                "received": b.received,
            },
            "per_subaddress": per.iter().map(|(i, (bal, un))| json!({"index": i, "balance": bal, "unlocked": un})).collect::<Vec<_>>(),
        })
    }

    fn start_transfer(&self, p: &Value) -> Result<Value, String> {
        let prove = self.prove.clone().ok_or("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)")?;
        let amount = u64_param(p, "amount")?.ok_or("missing amount (atoms)")?;
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        let max_inputs = u64_param(p, "max_inputs")?.unwrap_or(1) as usize;
        if !(1..=MAX_MULTI_INPUTS).contains(&max_inputs) {
            return Err(format!("max_inputs must be 1..={MAX_MULTI_INPUTS}"));
        }
        let auto_merge = p.get("consolidate").and_then(Value::as_bool).unwrap_or(true) && max_inputs > 1;
        let to = str_param(p, "address")?.to_string();
        let (chain, tagged) = self.spending_chain()?;
        // A short address is looked up in the node's registry and checked against its handle
        // (a note version 2 network has no registry: the address is refused).
        let (recipient, tag) = if tagged && crate::address::short::is_short_address(&to) {
            resolve_short_address((self.node)().as_mut(), chain, &to).map_err(|e| format!("address: {e}"))?
        } else {
            (crate::address::decode(&to, chain).map_err(|e| format!("address: {e}"))?, [0; 4])
        };
        Ok(self.spawn_transfer(prove, recipient, SendOptions { tag, register: false }, amount, fee, max_inputs, auto_merge))
    }

    /// The wallet's chain id and whether it is a note version 3 wallet; refused for a
    /// watch-only wallet.
    fn spending_chain(&self) -> Result<([u8; 32], bool), String> {
        let st = self.state.lock().unwrap();
        if st.keys.is_none() {
            return Err("this is a watch-only wallet: it can never spend".into());
        }
        Ok((st.wallet.chain_id(), st.wallet.is_tagged()))
    }

    /// `register_address`: a payment to this wallet that registers its capability for the short
    /// address. Nothing to do (`job` null) when the network has no registry or the address is
    /// registered already.
    fn start_registration(&self, p: &Value) -> Result<Value, String> {
        let prove = self.prove.clone().ok_or("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)")?;
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        self.spending_chain()?;
        let reg = self.registration()?;
        let nothing = |status: &str| Ok(json!({"job": null, "status": status}));
        if reg["supported"] != true {
            return nothing("this network has no address registry");
        }
        if reg["registered"] == true {
            return nothing("already registered");
        }
        let own = self.state.lock().unwrap().wallet.capability().to_vec();
        Ok(self.spawn_transfer(prove, own, SendOptions { tag: [0; 4], register: true }, 0, fee, 1, false))
    }

    /// `get_registration`: this wallet's short address and its state in the node's registry.
    fn registration(&self) -> Result<Value, String> {
        let (short, chain, capability) = {
            let st = self.state.lock().unwrap();
            (st.wallet.short_address(0), st.wallet.chain_id(), st.wallet.capability().to_vec())
        };
        let mut rpc = (self.node)();
        let info = crate::node::node_info(rpc.as_mut()).map_err(err)?;
        let supported = short.is_some() && info.note_version == 3 && info.registry_burn.is_some();
        let entry = match supported {
            true => rpc.call("resolveaddress", json!({"handle": hex::encode(z0_relation::registry_handle(&chain, &capability))})).map_err(err)?,
            false => Value::Null,
        };
        let registered = entry.get("found").and_then(Value::as_bool) == Some(true) && entry.get("capability").and_then(Value::as_str) == Some(hex::encode(&capability).as_str());
        Ok(json!({
            "supported": supported,
            "short_address": short,
            "registered": registered,
            "final": registered && entry.get("final").and_then(Value::as_bool) == Some(true),
            "height": if registered { entry.get("height").cloned().unwrap_or(Value::Null) } else { Value::Null },
            "burn": info.registry_burn,
        }))
    }

    /// Start the background job of one payment; returns `{job, status}` at once.
    #[allow(clippy::too_many_arguments)]
    fn spawn_transfer(&self, prove: ProveFn, recipient: Vec<u8>, opts: SendOptions, amount: u64, fee: u64, max_inputs: usize, auto_merge: bool) -> Value {
        let id = self.new_job("preparing", amount, fee);
        let (state, jobs, node, pv) = (self.state.clone(), self.jobs.clone(), self.node.clone(), self.proving(prove));
        std::thread::spawn(move || {
            let set = |f: &dyn Fn(&mut Job)| {
                if let Some(j) = jobs.lock().unwrap().get_mut(&id) {
                    f(j);
                }
            };
            let run = || -> Result<(String, String), WalletError> {
                let mut rpc = node();
                // Too many notes for one payment: merge in rounds first (each waited for).
                let mut rounds = 0;
                while auto_merge {
                    let (in_flight, scan) = job_refresh(&state, rpc.as_mut())?;
                    if in_flight {
                        if pv.cancel.load(Ordering::SeqCst) {
                            return Err(WalletError::Format("cancelled".into()));
                        }
                        std::thread::sleep(std::time::Duration::from_secs(15));
                        continue;
                    }
                    let plan = match plan_for_payment(&scan, amount.saturating_add(fee), max_inputs, MAX_MULTI_INPUTS.min(max_inputs.max(2))) {
                        Ok(p) => p,
                        Err(_) => break, // insufficient: the payment itself reports it
                    };
                    if plan.groups.is_empty() {
                        break;
                    }
                    rounds += 1;
                    if rounds > MAX_ROUNDS {
                        return Err(WalletError::Format(format!("the payment still needs more than {max_inputs} notes after {MAX_ROUNDS} rounds of merges")));
                    }
                    set(&|j| j.status = "consolidating");
                    let n = job_merges(&state, rpc.as_mut(), &pv, id, plan.groups, 0)?;
                    set(&|j| j.merges += n);
                }
                set(&|j| j.status = "proving");
                let req = SendRequest { recipient: recipient.clone(), label: String::new(), amount, fee };
                job_send(&state, rpc.as_mut(), &pv, &format!("job-{id}"), req, None, max_inputs, opts)
            };
            match run() {
                Ok((pid, c)) => set(&|j| {
                    j.status = "submitted";
                    j.payment_id = Some(pid.clone());
                    j.commitment = Some(c.clone());
                }),
                Err(e) => set(&|j| {
                    j.status = "failed";
                    j.error = Some(e.to_string());
                }),
            }
        });
        json!({"job": id, "status": "preparing"})
    }

    fn job_status(&self, p: &Value) -> Result<Value, String> {
        let id = u64_param(p, "job")?.ok_or("missing job")?;
        let jobs = self.jobs.lock().unwrap();
        let j = jobs.get(&id).ok_or("unknown job")?;
        Ok(json!({
            "job": id,
            "status": j.status,
            "elapsed_seconds": j.started.elapsed().as_secs(),
            "error": j.error,
            "payment_id": j.payment_id,
            "commitment": j.commitment,
            "amount": j.amount,
            "fee": j.fee,
            "merges": j.merges,
        }))
    }

    /// Handle one request.
    pub fn handle(&self, request: &Value) -> Value {
        let p = request.get("params").cloned().unwrap_or(json!({}));
        let r: Result<Value, String> = match request.get("method").and_then(Value::as_str).unwrap_or("") {
            "transfer" => self.start_transfer(&p),
            "register_address" => self.start_registration(&p),
            "get_registration" => self.registration(),
            "consolidate" => self.start_consolidate(&p),
            "get_transfer_status" => self.job_status(&p),
            "verify_payment" => (|| {
                let mut rpc = (self.node)();
                let v = payproof::verify(rpc.as_mut(), str_param(&p, "proof")?, p.get("address").and_then(Value::as_str)).map_err(err)?;
                Ok(v.to_json())
            })(),
            m => {
                let mut guard = self.state.lock().unwrap();
                self.locked(&mut guard, m, &p)
            }
        };
        match r {
            Ok(v) => json!({"result": v}),
            Err(e) => json!({"error": e}),
        }
    }

    fn locked(&self, st: &mut State, method: &str, p: &Value) -> Result<Value, String> {
        match method {
            "refresh" => {
                self.refresh(st)?;
                Ok(json!({"height": st.wallet.balance().tip}))
            }
            "get_height" => {
                self.refresh(st)?;
                Ok(json!({"height": st.wallet.balance().tip, "finalized_height": st.wallet.scan().finalized}))
            }
            "get_balance" => {
                self.refresh(st)?;
                Ok(Self::balances(st))
            }
            "get_address" => Ok(json!({"index": 0, "address": st.wallet.address(), "short_address": st.wallet.short_address(0)})),
            "new_address" => {
                let label = p.get("label").and_then(Value::as_str).unwrap_or("");
                let e = st.wallet.new_address(st.keys.as_ref(), label).map_err(err)?;
                st.wallet.save(&st.path).map_err(err)?;
                Ok(json!({"index": e.index, "address": st.wallet.address_of(e.index), "label": e.label}))
            }
            "list_addresses" => {
                let bal = Self::balances(st);
                let of = |i: u32| bal["per_subaddress"].as_array().and_then(|a| a.iter().find(|x| x["index"] == i)).map_or(json!(0), |x| x["balance"].clone());
                let mut list = vec![json!({"index": 0, "address": st.wallet.address(), "label": "primary", "balance": of(0)})];
                for a in st.wallet.addresses() {
                    list.push(json!({"index": a.index, "address": st.wallet.address_of(a.index), "label": a.label, "balance": of(a.index)}));
                }
                Ok(json!({"addresses": list}))
            }
            "get_transfers" => {
                self.refresh(st)?;
                let flag = |k: &str| p.get(k).and_then(Value::as_bool).unwrap_or(true);
                let min = u64_param(p, "min_height")?.unwrap_or(0);
                let sub = u64_param(p, "subaddress")?;
                let list: Vec<Value> = transfers::list(&st.wallet, flag("in"), flag("out"), min)
                    .iter()
                    .filter(|t| sub.is_none_or(|s| t.direction == transfers::Direction::In && u64::from(t.address_index) == s))
                    .map(transfers::Transfer::to_json)
                    .collect();
                Ok(json!({"transfers": list, "height": st.wallet.balance().tip, "finalized_height": st.wallet.scan().finalized}))
            }
            "prove_payment" => {
                let key = p.get("commitment").or_else(|| p.get("id")).and_then(Value::as_str).ok_or("give commitment or id")?;
                let proof = if st.wallet.scan().notes.iter().any(|n| n.commitment == key.to_ascii_lowercase()) {
                    payproof::prove_received(&st.wallet, key)
                } else {
                    let mut rpc = (self.node)();
                    payproof::prove_sent(&st.wallet, rpc.as_mut(), key)
                };
                Ok(json!({"proof": proof.map_err(err)?}))
            }
            "validate_address" => {
                let text = str_param(p, "address")?;
                if st.wallet.is_tagged() && crate::address::short::is_short_address(text) {
                    // A short address: well formed for this network. Whether it is registered is
                    // the node's to say (`resolveaddress`); `transfer` checks it.
                    return Ok(match crate::address::short::ShortAddress::decode(text, &st.wallet.chain_id()) {
                        Ok(short) => {
                            let own = short.matches(&st.wallet.chain_id(), st.wallet.capability()).then(|| match short.tag {
                                None => Some(0),
                                Some(tag) => st.wallet.addresses().iter().map(|a| a.index).find(|i| st.wallet.tag_of(*i) == Some(tag)),
                            });
                            json!({"valid": true, "network": st.wallet.network(), "fingerprint": crate::address::short_form(text), "subaddress": own.flatten()})
                        }
                        Err(e) => json!({"valid": false, "error": e.to_string()}),
                    });
                }
                Ok(match crate::address::decode(text, st.wallet.chain_id()) {
                    Ok(cap) => {
                        let own = std::iter::once(0u32).chain(st.wallet.addresses().iter().map(|a| a.index)).find(|i| st.wallet.address_capability(*i).as_deref() == Some(cap.as_slice()));
                        json!({"valid": true, "network": st.wallet.network(), "fingerprint": crate::fingerprint(&cap), "subaddress": own})
                    }
                    Err(e) => json!({"valid": false, "error": e.to_string()}),
                })
            }
            _ => Err("unknown method".into()),
        }
    }
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Constant-time compare (over SHA3-256 digests, so lengths do not leak either).
fn token_matches(given: &str, expected: &str) -> bool {
    use sha3::{Digest, Sha3_256};
    use subtle::ConstantTimeEq;
    let (a, b) = (Sha3_256::digest(given.as_bytes()), Sha3_256::digest(expected.as_bytes()));
    a.as_slice().ct_eq(b.as_slice()).into()
}

/// Serve `service` on `addr` (use 127.0.0.1) until the process exits. Requests must carry
/// `Authorization: Bearer <token>`; bodies above 1 MiB are refused.
pub fn serve(service: Arc<WalletService>, addr: &str, token: &str) -> std::io::Result<()> {
    let server = tiny_http::Server::http(addr).map_err(std::io::Error::other)?;
    let expected = format!("Bearer {token}");
    for mut req in server.incoming_requests() {
        let authed = req.headers().iter().any(|h| h.field.equiv("Authorization") && token_matches(h.value.as_str(), &expected));
        let response = if !authed {
            json!({"error": "unauthorized"})
        } else if req.body_length().unwrap_or(0) > 1 << 20 {
            json!({"error": "request too large"})
        } else {
            let mut body = Vec::new();
            match std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut body).ok().and_then(|_| serde_json::from_slice::<Value>(&body).ok()) {
                Some(r) => service.handle(&r),
                None => json!({"error": "bad request"}),
            }
        };
        let status = if response.get("error") == Some(&json!("unauthorized")) { 401 } else { 200 };
        let header = tiny_http::Header::from_bytes("Content-Type", "application/json").expect("static header");
        let _ = req.respond(tiny_http::Response::from_string(response.to_string()).with_status_code(status).with_header(header));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_compare() {
        assert!(super::token_matches("Bearer abc", "Bearer abc"));
        assert!(!super::token_matches("Bearer abd", "Bearer abc"));
        assert!(!super::token_matches("Bearer ab", "Bearer abc"));
        assert!(!super::token_matches("", "Bearer abc"));
    }
}
