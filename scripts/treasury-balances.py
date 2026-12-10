#!/usr/bin/env python3
"""Parent-chain treasury balances for the explorer and the website.

Usage: treasury-balances.py [--js] [--qtc-rpc URL | --qtc-file PATH]

DigiByte, Litecoin and Dogecoin come from public block explorers. Quantus comes from a local
Quantus node (System.Account storage of the treasury account) or from a file another host
writes with --qtc-only. Prints JSON, or with --js a script that sets window.Z0_TREASURY.
A chain that cannot be read has a null balance.
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.request

DGB = "dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9"
LTC = "ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv"
DOGE = "DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj"
QTC_ACCOUNT = "3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb"
SYSTEM_ACCOUNT = "26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9"


def get(url, body=None):
    headers = {"User-Agent": "z0-treasury-balances", "Content-Type": "application/json"}
    with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=20) as r:
        return json.load(r)


def esplora(base, addr):
    s = get("%s/api/address/%s" % (base, addr))
    total = 0
    for k in ("chain_stats", "mempool_stats"):
        total += s[k]["funded_txo_sum"] - s[k]["spent_txo_sum"]
    return total / 1e8


def doge():
    return float(get("https://dogechain.info/api/v1/address/balance/" + DOGE)["balance"])


def qtc_rpc(url):
    acc = bytes.fromhex(QTC_ACCOUNT)
    key = "0x" + SYSTEM_ACCOUNT + hashlib.blake2b(acc, digest_size=16).hexdigest() + acc.hex()
    body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": "state_getStorage", "params": [key]})
    v = get(url, body.encode())["result"]
    if not v:
        return 0.0
    return int.from_bytes(bytes.fromhex(v[2:])[16:32], "little") / 1e12


def qtc_file(path):
    with open(path) as f:
        d = json.load(f)
    if time.time() - d["updated"] > 3600:
        raise ValueError("older than an hour")
    return float(d["balance"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--js", action="store_true")
    ap.add_argument("--qtc-rpc")
    ap.add_argument("--qtc-file")
    ap.add_argument("--qtc-only", action="store_true", help="print {balance, updated} for QTC only")
    a = ap.parse_args()

    if a.qtc_only:
        print(json.dumps({"balance": qtc_rpc(a.qtc_rpc or "http://127.0.0.1:9945"), "updated": int(time.time())}))
        return

    sources = {
        "DGB": lambda: esplora("https://digiexplorer.info", DGB),
        "LTC": lambda: esplora("https://litecoinspace.org", LTC),
        "DOGE": doge,
    }
    if a.qtc_rpc:
        sources["QTC"] = lambda: qtc_rpc(a.qtc_rpc)
    elif a.qtc_file:
        sources["QTC"] = lambda: qtc_file(a.qtc_file)

    chains = {}
    for sym, f in sources.items():
        try:
            chains[sym] = {"balance": round(f(), 8)}
        except Exception as e:
            print("%s: %s" % (sym, e), file=sys.stderr)
            chains[sym] = {"balance": None}
    out = json.dumps({"updated": int(time.time()), "chains": chains}, sort_keys=True)
    print("window.Z0_TREASURY = %s;" % out if a.js else out)


if __name__ == "__main__":
    main()
