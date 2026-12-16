import tempfile
import unittest
from pathlib import Path

from segcheck import core
from segcheck.cli import main

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "examples" / "policy.yaml"
OBSERVED = ROOT / "examples" / "observed.csv"


class PolicyTest(unittest.TestCase):
    def test_parse(self):
        p = core.parse_policy(POLICY)
        self.assertIn("ot", p["zones"])
        self.assertEqual(len(p["rules"]), 3)
        self.assertEqual(p["rules"][0].decision, "allow")
        self.assertEqual(p["rules"][2].port, "*")


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.policy = core.parse_policy(POLICY)
        self.flows = core.load_observed(OBSERVED)
        self.findings = core.check(self.policy, self.flows)

    def test_states(self):
        s = core.summary(self.findings)
        self.assertEqual(s["kanit"], 2)
        self.assertEqual(s["uygunsuz"], 1)
        self.assertEqual(s["bilinmiyor"], 2)

    def test_denied_flow_reason(self):
        bad = [f for f in self.findings if f.state == "uygunsuz"][0]
        self.assertEqual((bad.src, bad.dst, bad.port), ("ot", "it", "3389"))

    def test_unknown_zone(self):
        unknown = [f for f in self.findings if f.src == "ot" and f.dst == "historian"][0]
        self.assertIn("zone", unknown.reason)

    def test_reports_have_hash_and_disclaimer(self):
        with tempfile.TemporaryDirectory() as td:
            md, js = core.write_reports(self.findings, POLICY, OBSERVED, td)
            text = md.read_text(encoding="utf-8")
            self.assertIn("sha256", text)
            self.assertIn("sızma testi", text)
            self.assertTrue(js.exists())

    def test_exit_code_on_violation(self):
        with tempfile.TemporaryDirectory() as td:
            rc = main(["--policy", str(POLICY), "--observed", str(OBSERVED), "--out", td])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
