//! Pinned test vectors for staking relation v2: `tests/vectors/stake-relation-v2.json`.
//!
//! Check mode (default): every stored private prover input is decoded and evaluated
//! against its stored expected context, and must give the stored public output digest or
//! the stored refusal. Deterministic derivations are recomputed from the fixed seeds.
//!
//! Regenerate (signatures and envelopes are randomized, so the file changes):
//!   Z0_STAKE_WRITE_VECTORS=1 cargo test --release -p z0-stake --test vectors
//!
//! All keys and secrets are synthetic values from fixed seeds. The private inputs
//! hold those synthetic secrets; never put real wallet material in this format.

mod common;

use std::collections::BTreeMap;

use common::*;
use z0_core::Amount;
use z0_stake::*;

const FILE: &str = "tests/vectors/stake-relation-v2.json";

type Vector = BTreeMap<String, String>;

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE)
}

fn create_context(v: &mut Vector, c: &TransportBondCreateContext) {
    v.insert("ctx.chain_id".into(), hex(&c.chain_id));
    v.insert("ctx.protocol_version".into(), c.protocol_version.to_string());
    v.insert("ctx.validation_tag".into(), hex(&c.validation_tag));
    v.insert("ctx.anchor".into(), hex(&c.anchor));
    v.insert("ctx.origin_count".into(), c.origin_count.to_string());
    v.insert("ctx.origin_root".into(), hex(&c.origin_root));
    v.insert("ctx.parent_height".into(), c.parent_height.to_string());
}

fn exit_context(v: &mut Vector, c: &TransportBondExitContext) {
    v.insert("ctx.chain_id".into(), hex(&c.chain_id));
    v.insert("ctx.protocol_version".into(), c.protocol_version.to_string());
    v.insert("ctx.validation_tag".into(), hex(&c.validation_tag));
    v.insert("ctx.anchor".into(), hex(&c.anchor));
    v.insert("ctx.parent_height".into(), c.parent_height.to_string());
}

fn attest_context(v: &mut Vector, c: &TransportAttestationContext) {
    v.insert("ctx.chain_id".into(), hex(&c.chain_id));
    v.insert("ctx.protocol_version".into(), c.protocol_version.to_string());
    v.insert("ctx.validation_tag".into(), hex(&c.validation_tag));
    v.insert("ctx.snapshot_anchor".into(), hex(&c.snapshot_anchor));
    v.insert("ctx.epoch".into(), c.epoch.to_string());
    v.insert("ctx.checkpoint_id".into(), hex(&c.checkpoint_id));
    v.insert("ctx.reward_budget".into(), c.reward_budget.atomic().to_string());
    v.insert("ctx.eligible_weight".into(), c.eligible_weight.atomic().to_string());
}

fn fixed<const N: usize>(v: &Vector, key: &str) -> [u8; N] {
    unhex(&v[key]).try_into().unwrap_or_else(|_| panic!("{key} length"))
}

fn number(v: &Vector, key: &str) -> u64 {
    v[key].parse().unwrap()
}

fn read_create_context(v: &Vector) -> TransportBondCreateContext {
    TransportBondCreateContext {
        chain_id: fixed(v, "ctx.chain_id"),
        protocol_version: number(v, "ctx.protocol_version") as u32,
        validation_tag: fixed(v, "ctx.validation_tag"),
        anchor: fixed(v, "ctx.anchor"),
        origin_count: number(v, "ctx.origin_count"),
        origin_root: fixed(v, "ctx.origin_root"),
        parent_height: number(v, "ctx.parent_height"),
    }
}

fn read_exit_context(v: &Vector) -> TransportBondExitContext {
    TransportBondExitContext {
        chain_id: fixed(v, "ctx.chain_id"),
        protocol_version: number(v, "ctx.protocol_version") as u32,
        validation_tag: fixed(v, "ctx.validation_tag"),
        anchor: fixed(v, "ctx.anchor"),
        parent_height: number(v, "ctx.parent_height"),
    }
}

fn read_attest_context(v: &Vector) -> TransportAttestationContext {
    TransportAttestationContext {
        chain_id: fixed(v, "ctx.chain_id"),
        protocol_version: number(v, "ctx.protocol_version") as u32,
        validation_tag: fixed(v, "ctx.validation_tag"),
        snapshot_anchor: fixed(v, "ctx.snapshot_anchor"),
        epoch: number(v, "ctx.epoch"),
        checkpoint_id: fixed(v, "ctx.checkpoint_id"),
        reward_budget: Amount::from_atomic(number(v, "ctx.reward_budget")),
        eligible_weight: Amount::from_atomic(number(v, "ctx.eligible_weight")),
    }
}

fn outcome(result: Result<TransportStakeChecksPassed, TransportStakeError>) -> String {
    match result {
        Ok(passed) => format!("ok:{}", hex(&transport_stake_output_digest(passed.public_output()))),
        Err(error) => format!("refused:{error:?}"),
    }
}

fn vector(name: &str, relation: &str, description: &str) -> Vector {
    let mut v = Vector::new();
    v.insert("name".into(), name.into());
    v.insert("relation".into(), relation.into());
    v.insert("description".into(), description.into());
    v
}

fn create_vector(name: &str, description: &str, built: &Create) -> Vector {
    let mut v = vector(name, "bond_create", description);
    create_context(&mut v, &built.context);
    v.insert("statement_hex".into(), hex(&built.statement.canonical_bytes().unwrap()));
    let input = built.bytes();
    v.insert("expect".into(), outcome(evaluate_transport_bond_create(&input, &built.context)));
    v.insert("private_input_hex".into(), hex(&input));
    v
}

fn exit_vector(name: &str, description: &str, built: &Exit) -> Vector {
    let mut v = vector(name, "bond_exit", description);
    exit_context(&mut v, &built.context);
    v.insert("statement_hex".into(), hex(&built.statement.canonical_bytes().unwrap()));
    let input = built.bytes();
    v.insert("expect".into(), outcome(evaluate_transport_bond_exit(&input, &built.context)));
    v.insert("private_input_hex".into(), hex(&input));
    v
}

fn attest_vector(name: &str, description: &str, built: &Attest) -> Vector {
    let mut v = vector(name, "attestation", description);
    attest_context(&mut v, &built.context);
    v.insert("statement_hex".into(), hex(&built.statement.canonical_bytes().unwrap()));
    let input = built.bytes();
    v.insert("expect".into(), outcome(evaluate_transport_attestation(&input, &built.context)));
    v.insert("private_input_hex".into(), hex(&input));
    v
}

/// Deterministic values from the fixed seeds, recomputed in check mode.
fn derivations() -> Vector {
    let note = bond(&BondSpec::default());
    let secret = stake_secret(0x13);
    let duty = checkpoint_duty_id();
    let mut v = vector(
        "derivations",
        "derivations",
        "Bond seed 0x40, owner auth(0x10), voting auth(0x11), nullifier secret 0x12, stake secret 0x13 (first byte 0x01); epoch 30; checkpoint C0*64",
    );
    v.insert("checkpoint_duty_id".into(), hex(&duty));
    v.insert("bond_opening_hex".into(), hex(&note.private_opening_bytes()));
    v.insert("bond_commitment".into(), hex(&note.commitment()));
    v.insert("bond_nullifier".into(), hex(&note.nullifier(&nf(0x12)).unwrap()));
    v.insert("stake_secret".into(), hex(secret.export_backup().as_ref()));
    v.insert("vote_nullifier_e30".into(), hex(&secret.vote_nullifier(&CHAIN, ATTEST_EPOCH, &duty)));
    v.insert("vote_nullifier_e31".into(), hex(&secret.vote_nullifier(&CHAIN, ATTEST_EPOCH + 1, &duty)));
    v.insert(
        "equivocation_tag_e30_c0".into(),
        hex(&secret.equivocation_tag(&CHAIN, ATTEST_EPOCH, &duty, &[0xC0; 64])),
    );
    v.insert(
        "equivocation_tag_e30_c1".into(),
        hex(&secret.equivocation_tag(&CHAIN, ATTEST_EPOCH, &duty, &[0xC1; 64])),
    );
    v.insert("exit_tag".into(), hex(&secret.exit_tag(&CHAIN)));
    v.insert(
        "claim_amount".into(),
        claim_amount(note.denomination(), Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE))
            .unwrap()
            .atomic()
            .to_string(),
    );
    v
}

fn generate() -> Vec<Vector> {
    let mut vectors = vec![derivations()];
    vectors.push(create_vector(
        "bond_create_ok",
        "Two ordinary inputs (one ordinary origin, one mature reward origin) into a 1000-coin, 30-epoch bond created in epoch 20",
        &create(&CreateSpec::default()),
    ));
    let odd = Amount::from_atomic(500 * COIN);
    vectors.push(create_vector(
        "bond_create_wrong_denomination",
        "500 coins is not an approved denomination",
        &create(&CreateSpec {
            amounts: vec![500 * COIN + FEE],
            statement_denomination: odd,
            bond: BondSpec { denomination: odd, ..BondSpec::default() },
            ..CreateSpec::default()
        }),
    ));
    vectors.push(create_vector(
        "bond_create_term_not_in_menu",
        "A 31-epoch term is not in the menu 30/90/180/360",
        &create(&CreateSpec {
            term: 31,
            bond: BondSpec { unlock: ACTIVATION + 31, ..BondSpec::default() },
            ..CreateSpec::default()
        }),
    ));
    vectors.push(create_vector(
        "bond_create_hidden_term_differs",
        "Public term 30, hidden policy unlocks after 90 epochs",
        &create(&CreateSpec {
            bond: BondSpec { unlock: ACTIVATION + 90, ..BondSpec::default() },
            ..CreateSpec::default()
        }),
    ));
    vectors.push(exit_vector(
        "bond_exit_ok",
        "Exit at epoch 59 = unlock 52 + lag 7 into one ordinary note of 1000 coins minus fee",
        &exit(EXIT_EPOCH, &BondSpec::default()),
    ));
    vectors.push(exit_vector(
        "bond_exit_before_unlock",
        "Exit at epoch 58, one epoch before unlock + lag",
        &exit(EXIT_EPOCH - 1, &BondSpec::default()),
    ));
    vectors.push(attest_vector(
        "attestation_ok",
        "Bond active 22..52 attests checkpoint C0 of epoch 30 and claims floor(D*B/W)",
        &attest(&AttestSpec::default()),
    ));
    vectors.push(attest_vector(
        "attestation_before_activation",
        "Claim at epoch 21, before activation epoch 22",
        &attest(&AttestSpec { epoch: ACTIVATION - 1, ..AttestSpec::default() }),
    ));
    let mut off = attest(&AttestSpec::default());
    off.statement.claim.amount = Amount::from_atomic(off.statement.claim.amount.atomic() + 1);
    off.sign();
    vectors.push(attest_vector("attestation_claim_plus_one", "Claim amount floor(D*B/W) + 1", &off));
    let mut off = attest(&AttestSpec::default());
    off.statement.claim.amount = Amount::from_atomic(off.statement.claim.amount.atomic() - 1);
    off.sign();
    vectors.push(attest_vector("attestation_claim_minus_one", "Claim amount floor(D*B/W) - 1", &off));
    vectors.push(attest_vector(
        "attestation_double_same_epoch",
        "Second attestation of the same bond in epoch 30 (fresh session key and claim): valid alone, but its vote nullifier repeats attestation_ok",
        &attest(&AttestSpec { fresh: 0x90, ..AttestSpec::default() }),
    ));
    vectors.push(attest_vector(
        "attestation_equivocation",
        "Same bond, epoch 30, conflicting checkpoint C1: with attestation_ok it reveals the stake secret",
        &attest(&AttestSpec { checkpoint: [0xC1; 64], fresh: 0xA0, ..AttestSpec::default() }),
    ));
    vectors.push(attest_vector(
        "attestation_next_epoch",
        "Same bond, epoch 31, fresh session key and claim: shares no bond-specific public field with attestation_ok",
        &attest(&AttestSpec { epoch: ATTEST_EPOCH + 1, checkpoint: [0xC1; 64], fresh: 0xB0, ..AttestSpec::default() }),
    ));
    vectors
}

fn write(vectors: &[Vector]) {
    let mut out = String::from("{\n  \"format\": \"z0 stake relation v2 vectors (synthetic keys)\",\n  \"vectors\": [\n");
    for (i, v) in vectors.iter().enumerate() {
        out.push_str("    {\n");
        let entries: Vec<String> = v.iter().map(|(k, val)| format!("      \"{k}\": \"{val}\"")).collect();
        out.push_str(&entries.join(",\n"));
        out.push_str(if i + 1 == vectors.len() { "\n    }\n" } else { "\n    },\n" });
    }
    out.push_str("  ]\n}\n");
    std::fs::create_dir_all(path().parent().unwrap()).unwrap();
    std::fs::write(path(), out).unwrap();
}

/// Minimal reader for the flat format written above: string values only, one per line.
fn read() -> Vec<Vector> {
    let text = std::fs::read_to_string(path()).expect("vector file present");
    let mut vectors = Vec::new();
    let mut current: Option<Vector> = None;
    for line in text.lines().map(str::trim) {
        if line == "{" {
            current = Some(Vector::new());
            continue;
        }
        if line.starts_with('}') {
            if let Some(v) = current.take() {
                if v.contains_key("name") {
                    vectors.push(v);
                }
            }
            continue;
        }
        if let Some(v) = current.as_mut() {
            if let Some((key, value)) = line.trim_end_matches(',').split_once("\": \"") {
                v.insert(key.trim_start_matches('"').to_string(), value.trim_end_matches('"').to_string());
            }
        }
    }
    vectors
}

fn evaluate(v: &Vector) -> String {
    let input = unhex(&v["private_input_hex"]);
    match v["relation"].as_str() {
        "bond_create" => {
            let context = read_create_context(v);
            let result = evaluate_transport_bond_create(&input, &context);
            if let Ok(passed) = &result {
                let expected = expected_transport_bond_create_output(&unhex(&v["statement_hex"]), &context).unwrap();
                assert_eq!(passed.public_output(), expected);
            }
            outcome(result)
        }
        "bond_exit" => {
            let context = read_exit_context(v);
            let result = evaluate_transport_bond_exit(&input, &context);
            if let Ok(passed) = &result {
                let expected = expected_transport_bond_exit_output(&unhex(&v["statement_hex"]), &context).unwrap();
                assert_eq!(passed.public_output(), expected);
            }
            outcome(result)
        }
        "attestation" => {
            let context = read_attest_context(v);
            let result = evaluate_transport_attestation(&input, &context);
            if let Ok(passed) = &result {
                let expected = expected_transport_attestation_output(&unhex(&v["statement_hex"]), &context).unwrap();
                assert_eq!(passed.public_output(), expected);
            }
            outcome(result)
        }
        other => panic!("unknown relation {other}"),
    }
}

fn statement(vectors: &[Vector], name: &str) -> AttestationStatement {
    let v = vectors.iter().find(|v| v["name"] == name).unwrap();
    AttestationStatement::from_bytes(&unhex(&v["statement_hex"])).unwrap()
}

#[test]
fn stake_relation_v2_vectors() {
    if std::env::var_os("Z0_STAKE_WRITE_VECTORS").is_some() {
        write(&generate());
    }
    let vectors = read();
    assert_eq!(vectors.len(), 14, "vector count");
    let expected_outcomes = [
        ("bond_create_ok", "ok:"),
        ("bond_create_wrong_denomination", "refused:Stake(WrongDenomination)"),
        ("bond_create_term_not_in_menu", "refused:Stake(TermNotInMenu)"),
        ("bond_create_hidden_term_differs", "refused:Stake(TermNotInMenu)"),
        ("bond_exit_ok", "ok:"),
        ("bond_exit_before_unlock", "refused:Stake(ExitBeforeUnlock)"),
        ("attestation_ok", "ok:"),
        ("attestation_before_activation", "refused:Stake(NotActive)"),
        ("attestation_claim_plus_one", "refused:Stake(ClaimAmountMismatch)"),
        ("attestation_claim_minus_one", "refused:Stake(ClaimAmountMismatch)"),
        ("attestation_double_same_epoch", "ok:"),
        ("attestation_equivocation", "ok:"),
        ("attestation_next_epoch", "ok:"),
    ];
    for (name, prefix) in expected_outcomes {
        let v = vectors.iter().find(|v| v["name"] == name).unwrap_or_else(|| panic!("missing {name}"));
        let got = evaluate(v);
        assert_eq!(got, v["expect"], "{name}: stored outcome");
        assert!(got.starts_with(prefix), "{name}: {got}");
    }

    // Deterministic derivations from fixed seeds.
    let stored = vectors.iter().find(|v| v["name"] == "derivations").unwrap();
    let fresh = derivations();
    for (key, value) in &fresh {
        assert_eq!(&stored[key], value, "derivation {key}");
    }

    // Double attestation: same vote nullifier, so the ledger's used set refuses the second.
    let first = statement(&vectors, "attestation_ok");
    let double = statement(&vectors, "attestation_double_same_epoch");
    assert_eq!(first.vote_nullifier, double.vote_nullifier);
    assert_eq!(hex(&first.vote_nullifier), stored["vote_nullifier_e30"]);

    // Equivocation: the stored pair reveals the stored stake secret and exit tag.
    let conflicting = statement(&vectors, "attestation_equivocation");
    let evidence = extract_equivocation_key(&first, &conflicting).unwrap();
    assert_eq!(hex(evidence.stake_secret().export_backup().as_ref()), stored["stake_secret"]);
    assert_eq!(hex(&evidence.exit_tag()), stored["exit_tag"]);
    assert_eq!(
        hex(&evidence.vote_nullifier(ATTEST_EPOCH + 1, &checkpoint_duty_id())),
        stored["vote_nullifier_e31"]
    );
    let exit_statement = {
        let v = vectors.iter().find(|v| v["name"] == "bond_exit_ok").unwrap();
        BondExitStatement::from_bytes(&unhex(&v["statement_hex"])).unwrap()
    };
    assert_eq!(exit_statement.exit_tag, evidence.exit_tag());

    // Linkage: epochs 30 and 31 of one bond share no bond-specific public field.
    let next = statement(&vectors, "attestation_next_epoch");
    assert_ne!(first.vote_nullifier, next.vote_nullifier);
    assert_ne!(first.equivocation_tag, next.equivocation_tag);
    assert_ne!(first.session_public_key, next.session_public_key);
    assert_ne!(first.claim.capability, next.claim.capability);
    assert_ne!(first.claim.serial, next.claim.serial);
    assert_ne!(first.claim.blinding, next.claim.blinding);
    assert_eq!(hex(&next.vote_nullifier), stored["vote_nullifier_e31"]);
}
