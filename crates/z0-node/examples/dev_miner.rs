//! dev_miner: a CPU miner for DEV networks (z0d `getblocktemplate` / `submitblock` over the RPC).
//!
//! Usage:
//!   cargo run --release -p z0-node --example dev_miner -- --rpc 127.0.0.1:29930 \
//!       --token-file <data_dir>/rpc-token --payout z0dev1... [--interval 5] [--until H | --blocks N]
//!
//! It mines the SHA256d AuxPoW family with a synthetic parent coinbase (eCash layout, paying the
//! network's SHA256d treasury script), as the in-process tests do. No parent chain is involved:
//! z0 consensus checks the AuxPoW structure, the parent header's work against the z0 target and
//! the treasury output, never that the parent block exists elsewhere. Only for networks with
//! anchoring OFF (an anchored template would need relayed parent headers).
//!
//! Timestamps (`--schedule-time`, the default): each block is stamped the previous block time
//! plus the family spacing in force (`getinfo` `family_spacing_seconds`), capped at the node's
//! template time and kept above the previous block. With a genesis back-dated by D seconds, up
//! to D / spacing blocks can then be mined at full speed while the ASERT target stays at its
//! initial value, so reward maturity and epochs can be tested in hours. `--no-schedule-time`
//! uses the template time unchanged.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_ledger::{decode_block_body, encode_block_body};
use z0_mining::header::ChildHeader;
use z0_mining::miner::mine_with;
use z0_mining::parents::{build_coinbase, ECASH};
use z0_mining::{Seal, U320};

struct Args {
    rpc: String,
    token: String,
    payout: String,
    interval: f64,
    until: Option<u64>,
    blocks: Option<u64>,
    schedule_time: bool,
    quiet: bool,
}

fn usage() -> ! {
    eprintln!("usage: dev_miner --rpc host:port --token-file FILE --payout ADDRESS [--interval SECS] [--until HEIGHT | --blocks N] [--no-schedule-time] [--quiet]");
    std::process::exit(2);
}

fn args() -> Args {
    let mut a = Args { rpc: "127.0.0.1:29930".into(), token: String::new(), payout: String::new(), interval: 0.0, until: None, blocks: None, schedule_time: true, quiet: false };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().unwrap_or_else(|| usage());
        match k.as_str() {
            "--rpc" => a.rpc = v(),
            "--token-file" => a.token = std::fs::read_to_string(v()).expect("read token file").trim().to_string(),
            "--payout" => a.payout = v(),
            "--interval" => a.interval = v().parse().unwrap_or_else(|_| usage()),
            "--until" => a.until = Some(v().parse().unwrap_or_else(|_| usage())),
            "--blocks" => a.blocks = Some(v().parse().unwrap_or_else(|_| usage())),
            "--no-schedule-time" => a.schedule_time = false,
            "--quiet" => a.quiet = true,
            _ => usage(),
        }
    }
    if a.token.is_empty() || a.payout.is_empty() {
        usage();
    }
    a
}

/// One JSON-RPC call over plain HTTP/1.1 (localhost only).
fn call(a: &Args, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"method": method, "params": params}).to_string();
    let mut s = TcpStream::connect(&a.rpc).map_err(|e| format!("connect {}: {e}", a.rpc))?;
    s.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        a.rpc,
        a.token,
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    // Read the headers, then exactly Content-Length bytes (the server may keep the socket open).
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    let (head_end, len) = loop {
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before the answer".into());
        }
        out.extend_from_slice(&buf[..n]);
        if let Some(p) = out.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&out[..p]).to_ascii_lowercase();
            let len = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()));
            let chunked = head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
            break (p + 4, if chunked { None } else { len });
        }
    };
    // Large answers (a template carrying payments) come chunked: read to the last-chunk marker.
    while match len {
        Some(l) => out.len() < head_end + l,
        None => !out[head_end..].ends_with(b"0\r\n\r\n"),
    } {
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let body = if len.is_none() { dechunk(&out[head_end..])? } else { out[head_end..].to_vec() };
    let json = String::from_utf8_lossy(&body);
    let v: Value = serde_json::from_str(json.trim()).map_err(|e| format!("bad JSON answer: {e}: {}", &json[..json.len().min(200)]))?;
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        return Err(e.to_string());
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

/// Decode an HTTP/1.1 chunked body.
fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
        let size_text = String::from_utf8_lossy(&b[..eol]).to_string();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            return Err("short chunk".into());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

fn hexf(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or_else(|| panic!("{k} missing"))).expect("hex")
}

fn main() {
    let a = args();
    let info = call(&a, "getinfo", json!({})).unwrap_or_else(|e| panic!("getinfo: {e}"));
    let genesis = info["genesis_time"].as_u64().expect("genesis_time");
    let families = info["family_blocks"].as_array().map_or(2, Vec::len) as u64;
    let spacing = 60 * families;
    let aux_chain_id = info["aux_chain_id"].as_u64().expect("aux_chain_id") as u32;
    let script = hexf(&info, "sha256d_treasury_script");
    let start = info["height"].as_u64().unwrap();
    eprintln!("dev_miner: network {} height {} genesis {} spacing {} s; payout {}", info["network"], start, genesis, spacing, &a.payout[..a.payout.len().min(24)]);
    let mut prev_time = {
        let b = call(&a, "getblocks", json!({"from": start, "count": 1})).expect("getblocks");
        b["blocks"].as_array().and_then(|l| l.first()).and_then(|x| x["time"].as_u64()).unwrap_or(genesis)
    };
    let t0 = Instant::now();
    let mut mined = 0u64;
    let mut errors = 0u32;
    loop {
        if errors >= 30 {
            eprintln!("dev_miner: 30 consecutive errors, giving up");
            std::process::exit(1);
        }
        let info = call(&a, "getinfo", json!({})).unwrap_or_else(|e| panic!("getinfo: {e}"));
        let height = info["height"].as_u64().unwrap();
        if a.until.is_some_and(|u| height >= u) || a.blocks.is_some_and(|n| mined >= n) {
            break;
        }
        // Spacing in force for sha256d: block spacing x active families (older z0d: all families).
        let spacing_now = info["family_spacing_seconds"][0].as_u64().unwrap_or(spacing);
        let t = match call(&a, "getblocktemplate", json!({"family": "sha256d", "payout": a.payout})) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("dev_miner: getblocktemplate: {e}");
                errors += 1;
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let mut no_relay = Vec::new();
        z0_mining::relay::encode_batches(&[], &mut no_relay);
        if t["relay_hex"].as_str().unwrap_or("") != hex::encode(&no_relay) || t["anchors"].as_array().is_some_and(|a| !a.is_empty()) {
            panic!("this node wants anchored templates (relay headers); dev_miner is for networks with anchoring OFF");
        }
        let mut header = ChildHeader::from_bytes(&hexf(&t, "header_hex")).expect("header");
        let (mut body, stake) = decode_block_body(&hexf(&t, "body_hex")).expect("body");
        if a.schedule_time {
            // Never later than the node's own (wall clock) template time, always above the parent.
            let scheduled = prev_time + spacing_now;
            let time = scheduled.min(header.time).max(prev_time + 1);
            if time != header.time {
                header.time = time;
                body.header_commitment = header.commitment();
            }
        }
        let target = U320::from_le_bytes(&header.target);
        let script = script.clone();
        let seal = Seal::AuxPow(mine_with(header.aux_hash(), aux_chain_id, &target, None, 1, move |root, size, nonce| {
            build_coinbase(&ECASH, 1, root, size, nonce, &[(100, script.clone())], b"").expect("coinbase")
        }));
        let r = call(
            &a,
            "submitblock",
            json!({"header_hex": hex::encode(header.to_bytes()), "seal_hex": hex::encode(seal.to_bytes()), "body_hex": hex::encode(encode_block_body(&body, &stake))}),
        );
        match r {
            Ok(v) => {
                mined += 1;
                errors = 0;
                prev_time = header.time;
                let txs = body.payments.len() + stake.len();
                if !a.quiet || txs > 0 || (height + 1) % 500 == 0 {
                    let rate = mined as f64 / t0.elapsed().as_secs_f64().max(1e-3);
                    eprintln!("dev_miner: height {} {} payments {} stake {} time {} ({rate:.1} blocks/s)", height + 1, v, body.payments.len(), stake.len(), header.time);
                }
            }
            Err(e) => {
                eprintln!("dev_miner: submitblock at {}: {e}", height + 1);
                errors += 1;
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if a.interval > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(a.interval));
        }
    }
    eprintln!("dev_miner: mined {mined} blocks in {:.1} s", t0.elapsed().as_secs_f64());
}
