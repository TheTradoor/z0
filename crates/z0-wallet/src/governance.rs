//! Offline registry updates (docs/governance.md): key generation, building an update, signing
//! it with one governance key, and showing it. Nothing here talks to a node: an update file
//! (the update as hex) moves between key holders, then `submitregistryupdate` sends it.

use z0_crypto::{AuthorizationKey, Context};
use z0_ledger::governance::payload::{encode_entry, encode_set_treasury, TreasuryTarget};
use z0_ledger::governance::{decode_key_set, encode_key_set, key_fingerprint, ActionKind, RegistryUpdate};
use zeroize::Zeroizing;

/// A fresh governance key: (seed as hex, keep it secret and offline; public key as hex).
pub fn new_key() -> Result<(Zeroizing<String>, String), String> {
    let k = AuthorizationKey::generate().map_err(|e| e.to_string())?;
    let seed = Zeroizing::new(hex::encode(k.export_backup_seed().as_slice()));
    Ok((seed, hex::encode(k.public_key())))
}

/// A governance key from its seed file text (64 hex characters).
pub fn key_from_seed_hex(text: &str) -> Result<AuthorizationKey, String> {
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| "seed: not hex".to_string())?);
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "seed: 32 bytes expected".to_string())?;
    AuthorizationKey::from_backup_seed(Zeroizing::new(seed)).map_err(|e| e.to_string())
}

/// What `governance new` builds.
#[derive(Clone, Debug, Default)]
pub struct UpdateSpec {
    pub sequence: u64,
    pub activation_height: u64,
    /// set_treasury, add_chain, disable_entry, enable_entry, rotate_keys, cancel.
    pub action: String,
    /// set_treasury: sha256d, quantus or anchor.
    pub target: Option<String>,
    /// set_treasury anchor, disable_entry, enable_entry: the chain id.
    pub chain: Option<u8>,
    /// set_treasury: the script (or Quantus preimage) as hex.
    pub script: Option<String>,
    /// add_chain: the chain spec (JSON, `anchoring.chains` format).
    pub spec: Option<Vec<u8>>,
    /// rotate_keys: the new public keys (hex) and threshold.
    pub keys: Vec<String>,
    pub threshold: Option<u8>,
    /// cancel: the sequence to cancel (`activation_height` is the including block's height).
    pub cancel: Option<u64>,
}

pub fn build(s: &UpdateSpec) -> Result<RegistryUpdate, String> {
    let kind = ActionKind::from_name(&s.action).ok_or_else(|| format!("unknown action `{}`", s.action))?;
    let need_chain = || s.chain.ok_or_else(|| format!("{} needs --chain", s.action));
    let payload = match kind {
        ActionKind::SetTreasury => {
            let bytes = hex::decode(s.script.as_deref().ok_or("set_treasury needs --script")?.trim()).map_err(|_| "--script: not hex")?;
            let target = match s.target.as_deref() {
                Some("sha256d") => TreasuryTarget::Sha256d,
                Some("quantus") => TreasuryTarget::Quantus,
                Some("anchor") => TreasuryTarget::Anchor(need_chain()?),
                _ => return Err("set_treasury needs --target sha256d|quantus|anchor".into()),
            };
            encode_set_treasury(target, &bytes)
        }
        ActionKind::AddChain => s.spec.clone().ok_or("add_chain needs --spec")?,
        ActionKind::DisableEntry | ActionKind::EnableEntry => encode_entry(need_chain()?),
        ActionKind::RotateKeys => {
            let keys = s.keys.iter().map(|k| hex::decode(k.trim()).map_err(|_| "--key: not hex".to_string())).collect::<Result<Vec<_>, _>>()?;
            let threshold = s.threshold.unwrap_or(if keys.len() > 1 { 2 } else { 1 });
            let p = encode_key_set(&keys, threshold);
            decode_key_set(&p).ok_or("rotate_keys: 1 to 5 distinct ML-DSA-87 keys and a threshold up to their number")?;
            p
        }
        ActionKind::Cancel => s.cancel.ok_or("cancel needs --cancel <sequence>")?.to_be_bytes().to_vec(),
    };
    if payload.len() > z0_ledger::governance::MAX_ACTION_PAYLOAD_BYTES {
        return Err("payload too large".into());
    }
    Ok(RegistryUpdate::new(s.sequence, s.activation_height, kind, payload))
}

pub fn parse(text: &str) -> Result<RegistryUpdate, String> {
    let bytes = hex::decode(text.trim()).map_err(|_| "update: not hex".to_string())?;
    RegistryUpdate::from_bytes(&bytes).ok_or_else(|| "update: not a registry update".to_string())
}

pub fn to_text(u: &RegistryUpdate) -> String {
    hex::encode(u.to_bytes()) + "\n"
}

/// The signing context from a node's `getinfo` values (hex chain id and validation tag).
pub fn context(chain_id: &str, protocol_version: u32, validation_tag: &str) -> Result<Context, String> {
    let id: [u8; 32] = hex::decode(chain_id.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("--chain-id: 32 bytes of hex")?;
    let tag: [u8; 32] = hex::decode(validation_tag.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("--validation-tag: 32 bytes of hex")?;
    Ok(Context { chain_id: id, protocol_version, output_tag: tag })
}

/// Add the signature of `key` as key `index` of the set, checking it verifies.
pub fn sign(u: &mut RegistryUpdate, key: &AuthorizationKey, index: u8, ctx: &Context) -> Result<(), String> {
    if index as usize >= z0_ledger::governance::MAX_GOVERNANCE_KEYS {
        return Err("--index is 0 to 4".into());
    }
    let message = u.signing_bytes();
    let sig = key.sign(ctx, &message).map_err(|e| e.to_string())?;
    z0_crypto::verify_authorization(&key.public_key(), ctx, &message, &sig).map_err(|e| e.to_string())?;
    u.add_signature(index, sig);
    Ok(())
}

/// The update as JSON (what `governance show` prints).
pub fn show(u: &RegistryUpdate) -> serde_json::Value {
    serde_json::json!({
        "sequence": u.sequence,
        "activation_height": u.activation_height,
        "action": u.kind.name(),
        "payload_hex": hex::encode(&u.payload),
        "signed_by": u.signatures.iter().map(|(i, _)| i).collect::<Vec<_>>(),
    })
}

/// Fingerprint of a public key (hex), as `getregistry` lists the key set.
pub fn fingerprint(public_key_hex: &str) -> Result<String, String> {
    Ok(hex::encode(key_fingerprint(&hex::decode(public_key_hex.trim()).map_err(|_| "not hex")?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_ledger::governance::{dev_key, AnyPayload, GovernanceParams, GovernanceState};

    #[test]
    fn built_and_signed_offline_then_accepted_by_the_ledger_rules() {
        let ctx = context(&"35".repeat(32), 1, &"46".repeat(32)).unwrap();
        let spec = UpdateSpec {
            sequence: 0,
            activation_height: 30,
            action: "set_treasury".into(),
            target: Some("sha256d".into()),
            script: Some(format!("a914{}87", "5c".repeat(20))),
            ..Default::default()
        };
        let mut u = build(&spec).unwrap();
        // Two holders sign in turn through the file text.
        sign(&mut u, &dev_key(0), 0, &ctx).unwrap();
        let mut u = parse(&to_text(&u)).unwrap();
        sign(&mut u, &dev_key(2), 2, &ctx).unwrap();
        let u = parse(&to_text(&u)).unwrap();
        assert_eq!(show(&u)["signed_by"], serde_json::json!([0, 2]));
        let params = GovernanceParams { keys: (0..3).map(|i| dev_key(i).public_key()).collect(), threshold: 2, delay: 20 };
        let r = GovernanceState::default().check(&params, &ctx, &AnyPayload, 10, &u.to_bytes(), &[]).unwrap();
        assert_eq!(r.activation_height, 30);
        // A seed round trip gives the same key.
        let (seed, public) = new_key().unwrap();
        assert_eq!(hex::encode(key_from_seed_hex(&seed).unwrap().public_key()), public);
        assert!(build(&UpdateSpec { action: "set_supply".into(), ..Default::default() }).is_err());
    }
}
