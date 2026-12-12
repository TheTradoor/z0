#!/bin/bash
# Pool revenue share from public chain data (docs/POOL-OPERATORS.md section 15).
#
#   scripts/pool-share.sh --token-file <z0 data dir>/rpc-token [--z0 http://127.0.0.1:9930]
#       [--from H] [--to H] [--pool ADDRESS]
#       [--dgb http://127.0.0.1:14022] [--doge http://127.0.0.1:22555]
#       [--ltc http://127.0.0.1:9332] [--qtc http://127.0.0.1:9944]
#       [--dgb-cookie FILE] [--doge-cookie FILE] [--ltc-cookie FILE]
#       [--bps 0] [--dgb-maturity 100] [--doge-maturity 240] [--ltc-maturity 100] [--json]
#       [--days N] [--status-out FILE]
#   scripts/pool-share.sh --rows rows.json ...      rows saved from getpoolshare
#   scripts/pool-share.sh --replies DIR ...         parent answers from files, no parent node
#
# --days N reads only the z0 blocks of the last N days. --status-out FILE writes the status of
# every parent block (status, confirmations, maturity, amount) for the explorer pool pages
# (docs/explorer.md "Pool share"). Parent blocks matured in an earlier FILE are not asked again.
#
# Reads the getpoolshare rows, asks each parent node whether the parent block is on its main
# chain and mature, and sums per pool and parent chain the treasury amount of the matured
# blocks and the share: floor(treasury * bps / 10000), in the parent chain's base units.
# DigiByte, Dogecoin and Litecoin: getblockheader, matured at `confirmations >= maturity`, orphaned when
# the block is unknown or off the main chain (confirmations -1). Quantus: chain_getBlockHash at
# the block number must be the block, matured once finalized. A Quantus block's reward is not
# in z0 data: QTC_AMOUNT_CMD, when set, is run with the block hash and number and prints the
# reward in planck. Without it the block counts under pending_amount.
# Needs python3 (standard library only).
set -euo pipefail
exec python3 - "$@" <<'PY'
import base64, json, os, subprocess, sys, time, urllib.request

args = sys.argv[1:]
opt = {"z0": "http://127.0.0.1:9930", "bps": "0", "dgb-maturity": "100", "doge-maturity": "240", "ltc-maturity": "100"}
flags = set()
while args:
    a = args.pop(0)
    if a == "--json":
        flags.add("json")
    elif a.startswith("--") and args:
        opt[a[2:]] = args.pop(0)
    else:
        sys.exit("unknown argument: " + a)
bps = int(opt["bps"])
maturity = {"DGB": int(opt["dgb-maturity"]), "DOGE": int(opt["doge-maturity"]), "LTC": int(opt["ltc-maturity"])}

def post(url, body, headers):
    auth = None
    if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
        scheme, rest = url.split("//", 1)
        cred, host = rest.split("@", 1)
        url, auth = scheme + "//" + host, cred
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **headers})
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)

def z0(method, params):
    token = os.environ.get("Z0_RPC_TOKEN") or open(opt["token-file"]).read().strip()
    r = post(opt["z0"], {"method": method, "params": params}, {"Authorization": "Bearer " + token})
    if "error" in r and r["error"]:
        sys.exit("z0: " + str(r["error"]))
    return r["result"]

def parent(chain, method, params):
    if "replies" in opt:
        name = "-".join([chain, method] + [str(p) for p in params]) + ".json"
        path = os.path.join(opt["replies"], name)
        return json.load(open(path)) if os.path.exists(path) else {"result": None, "error": {"message": "no reply"}}
    key = chain.lower()
    if key not in opt:
        sys.exit("no --%s node given" % key)
    headers = {}
    if key + "-cookie" in opt:
        headers["Authorization"] = "Basic " + base64.b64encode(open(opt[key + "-cookie"]).read().strip().encode()).decode()
    body = {"jsonrpc": "2.0" if chain == "QTC" else "1.0", "id": 1, "method": method, "params": params}
    return post(opt[key], body, headers)

if "rows" in opt:
    rows = json.load(open(opt["rows"]))["rows"]
else:
    rows, h = [], int(opt.get("from", 1))
    while True:
        p = {"from_height": h}
        if "to" in opt:
            p["to_height"] = int(opt["to"])
        if "pool" in opt:
            p["pool"] = opt["pool"]
        if "days" in opt:
            p["from_time"] = int(time.time()) - int(opt["days"]) * 86400
        r = z0("getpoolshare", p)
        rows += r["rows"]
        if r["next_height"] is None:
            break
        h = r["next_height"]

known = {}
if "status-out" in opt and os.path.exists(opt["status-out"]):
    try:
        known = json.load(open(opt["status-out"])).get("parents", {})
    except ValueError:
        known = {}

qtc_final = None
def check(row):
    global qtc_final
    chain, h = row["parent_chain"], row["parent_hash"]
    if chain in ("DGB", "DOGE", "LTC"):
        r = parent(chain, "getblockheader", [h])
        if not isinstance(r, dict):
            return {"status": "waiting"}
        error = r.get("error")
        if error is not None:
            # getblockheader uses -5 for a missing block. A node in warmup cannot answer yet.
            missing = isinstance(error, dict) and error.get("code") == -5
            return {"status": "orphaned" if missing else "waiting"}
        header = r.get("result")
        c = header.get("confirmations") if isinstance(header, dict) else None
        if type(c) is not int or c < -1:
            return {"status": "waiting"}
        if c == -1:
            return {"status": "orphaned"}
        return {"status": "matured" if c >= maturity[chain] else "waiting", "confirmations": c, "maturity": maturity[chain]}
    if chain == "QTC":
        n = row["parent_height"]
        got = parent(chain, "chain_getBlockHash", [n]).get("result")
        if got is None:
            return {"status": "waiting"}
        if got.lower().removeprefix("0x") != h.lower():
            return {"status": "orphaned"}
        if qtc_final is None:
            head = parent(chain, "chain_getFinalizedHead", []).get("result")
            hdr = parent(chain, "chain_getHeader", [head]).get("result") if head else None
            qtc_final = int(hdr["number"], 16) if hdr else -1
        if n > qtc_final:
            return {"status": "waiting", "finalized": False}
        cmd = os.environ.get("QTC_AMOUNT_CMD")
        if cmd:
            out = subprocess.run(cmd + " %s %d" % (h, n), shell=True, capture_output=True, text=True, check=True)
            return {"status": "matured", "finalized": True, "amount": int(out.stdout.strip())}
        return {"status": "matured", "finalized": True}
    return {"status": "unknown chain"}

def status(row):
    old = known.get(row["parent_hash"])
    if old and old.get("chain") == row["parent_chain"] and old["status"] == "matured" and (row["parent_chain"] != "QTC" or old.get("amount") is not None):
        return old
    e = check(row)
    e["chain"] = row["parent_chain"]
    return e

pools = {}
report = []
for row in rows:
    e = status(row)
    st, amount = e["status"], e.get("amount")
    if row["treasury_amount"] is not None:
        amount = row["treasury_amount"]
    if row["parent_chain"]:
        known[row["parent_hash"]] = {**e, "amount": amount}
    report.append({**row, "status": st, "treasury_amount": amount})
    if st != "matured":
        continue
    pool = row["pool_address"] or "(no pool note)"
    t = pools.setdefault(pool, {}).setdefault(row["parent_chain"], {"blocks": 0, "treasury": 0, "pending": 0})
    t["blocks"] += 1
    if amount is None:
        t["pending"] += 1
    else:
        t["treasury"] += amount

out = {}
for pool, chains in pools.items():
    for chain, t in chains.items():
        e = {"blocks": t["blocks"], "treasury": t["treasury"], "share": t["treasury"] * bps // 10000}
        if t["pending"]:
            e["pending_amount"] = t["pending"]
        out.setdefault(pool, {})[chain] = e

if "status-out" in opt:
    path = opt["status-out"]
    with open(path + ".tmp", "w") as f:
        json.dump({"updated": int(time.time()), "share_bps": bps, "parents": known}, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)

if "json" in flags:
    print(json.dumps({"share_bps": bps, "rows": report, "pools": out}, indent=1))
    sys.exit(0)
for r in report:
    amount = "-" if r["treasury_amount"] is None else str(r["treasury_amount"])
    print("%8d %-7s %-5s %-8s %-13s %s %s %s" % (r["height"], r["family"], r["parent_chain"] or "?", r["position"], r["status"], amount, r["parent_hash"], r["pool_address"] or "-"))
print()
print("share %d bps" % bps)
for pool, chains in out.items():
    for chain, e in chains.items():
        extra = " (%d without amount)" % e["pending_amount"] if "pending_amount" in e else ""
        print("%s %s blocks %d treasury %d share %d%s" % (pool, chain, e["blocks"], e["treasury"], e["share"], extra))
PY
