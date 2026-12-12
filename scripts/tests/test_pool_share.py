import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "pool-share.sh"
MATURITY = {"DGB": 100, "DOGE": 240, "LTC": 100}


class ParentHeaderStatus(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.rows = []

    def add_row(self, chain):
        block_hash = f"{len(self.rows) + 1:064x}"
        self.rows.append({"parent_chain": chain, "parent_hash": block_hash,
                          "pool_address": "pool", "treasury_amount": 60})
        return self.root / f"{chain}-getblockheader-{block_hash}.json"

    def report(self):
        rows = self.root / "rows.json"
        cache = self.root / "status.json"
        rows.write_text(json.dumps({"rows": self.rows}))
        out = subprocess.check_output(["bash", SCRIPT, "--rows", rows, "--replies",
                                      self.root, "--status-out", cache, "--json"])
        report = json.loads(out)
        parents = json.loads(cache.read_text())["parents"]
        for row in report["rows"]:
            self.assertEqual(row["status"], parents[row["parent_hash"]]["status"])
        return report

    def test_warmup_then_recovery(self):
        replies = {chain: self.add_row(chain) for chain in MATURITY}
        for stage, expected in [("immature", "waiting"), ("warmup", "waiting"), ("mature", "matured")]:
            for chain, path in replies.items():
                if stage == "warmup":
                    reply = {"result": None, "error": {"code": -28, "message": "Loading block index"}}
                else:
                    count = MATURITY[chain] - 1 if stage == "immature" else MATURITY[chain]
                    reply = {"result": {"confirmations": count}, "error": None}
                path.write_text(json.dumps(reply))
            report = self.report()
            self.assertEqual([r["status"] for r in report["rows"]], [expected] * len(replies), stage)
            if stage != "mature":
                self.assertEqual(report["pools"], {})
            else:
                for chain in replies:
                    self.assertEqual(report["pools"]["pool"][chain]["treasury"], 60)

    def test_orphan_requires_a_definitive_reply(self):
        cases = [
            ({"result": None, "error": {"code": -5, "message": "Block not found"}}, "orphaned"),
            ({"result": {"confirmations": -1}}, "orphaned"),
            ({"result": {"confirmations": 0}}, "waiting"),
            (None, "waiting"),  # Missing recorded parent reply.
            ({"result": {}}, "waiting"),
            ({"result": {"confirmations": None}}, "waiting"),
            ({"result": {"confirmations": "100"}}, "waiting"),
            ({"result": {"confirmations": -2}}, "waiting"),
            ({"result": None, "error": {"code": -32603, "message": "Internal error"}}, "waiting"),
        ]
        expected = []
        for chain in MATURITY:
            for reply, status in cases:
                path = self.add_row(chain)
                if reply is not None:
                    path.write_text(json.dumps(reply))
                expected.append(status)
        report = self.report()
        self.assertEqual([r["status"] for r in report["rows"]], expected)
        self.assertEqual(report["pools"], {})


if __name__ == "__main__":
    unittest.main()
