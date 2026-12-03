import json, unittest
from pathlib import Path
from quantum_advisories.osv import Advisory, affects, dedupe, fixed_in, parse, vkey

FX = json.loads((Path(__file__).parent / "fixtures" / "qiskit_osv.json").read_text())


class T(unittest.TestCase):
    def setUp(self):
        self.a1, self.a2 = parse("qiskit", FX)

    def test_parse(self):
        self.assertEqual(self.a1.severity, "CRITICAL"); self.assertEqual(self.a1.cves, ["CVE-0000-0001"])

    def test_last_affected(self):
        self.assertTrue(affects(self.a1, "0.46.3")); self.assertTrue(affects(self.a1, "0.20"))
        self.assertFalse(affects(self.a1, "0.17.9")); self.assertFalse(affects(self.a1, "1.0.0"))

    def test_multiple_intervals(self):
        self.assertTrue(affects(self.a2, "1.4.5")); self.assertFalse(affects(self.a2, "1.4.6"))
        self.assertFalse(affects(self.a2, "1.9")); self.assertTrue(affects(self.a2, "2.3.0"))
        self.assertFalse(affects(self.a2, "2.4.2")); self.assertTrue(affects(self.a2, "9.9.9"))
        self.assertEqual(fixed_in(self.a2), ["1.4.6", "2.4.2"])

    def test_versions_order(self):
        self.assertLess(vkey("2.4.0rc1"), vkey("2.4.0")); self.assertLess(vkey("2.4.0"), vkey("2.4.0.post1"))
        self.assertLess(vkey("2.4.0.dev1"), vkey("2.4.0rc1")); self.assertLess(vkey("1.10"), vkey("1.11.0"))

    def test_dedupe(self):
        a = Advisory("GHSA-1", "qiskit", "x", ["CVE-1", "PYSEC-1"], "HIGH")
        b = Advisory("PYSEC-1", "qiskit", "x", ["CVE-1"], "UNKNOWN")
        c = Advisory("GHSA-2", "cirq", "y", ["CVE-1"], "LOW")  # other package stays separate
        out = dedupe([b, a, c])
        self.assertEqual(len(out), 2); self.assertEqual(out[0].severity, "HIGH")


if __name__ == "__main__":
    unittest.main()
