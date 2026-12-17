import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
AS_OF = "2026-12-16T10:00:00Z"


class ReviewCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = json.loads((ROOT / "review.example.json").read_text())
        self.fixture = Path(self.temp.name) / "review.json"

    def invoke(self, *, as_of=AS_OF, fmt="json", raw=None):
        self.fixture.write_text(json.dumps(self.data) if raw is None else raw, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "indicator_review.py"), str(self.fixture),
             "--as-of", as_of, "--format", fmt],
            check=False, capture_output=True, text=True, timeout=10,
        )

    def rows(self, **kwargs):
        res = self.invoke(**kwargs)
        self.assertEqual(res.returncode, 0, res.stderr)
        return {row["value"]: row for row in json.loads(res.stdout)["indicators"]}

    def reject(self, message, **kwargs):
        res = self.invoke(**kwargs)
        self.assertEqual(res.returncode, 2)
        self.assertIn(message, res.stderr)
        self.assertEqual(res.stdout, "")

    def test_example(self):
        res = self.invoke()
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["counts"], {
            "allowlist_conflict": 1, "prioritize": 1, "review": 1, "inactive": 2,
        })

    def test_canonical_names_and_evidence(self):
        row = self.rows()["relay-test.example"]
        self.assertEqual(row["status"], "prioritize")
        self.assertEqual(row["max_active_confidence"], 92)
        self.assertEqual(row["active_sources"], ["simulated-mail", "simulated-proxy"])
        self.assertEqual([o["id"] for o in row["observations"]], ["LAB-001", "LAB-002"])

    def test_same_source_is_not_corroboration(self):
        row = self.rows()["192.0.2.24"]
        self.assertEqual(row["status"], "review")
        self.assertEqual(row["active_sources"], ["simulated-edge"])
        self.assertEqual(len(row["observations"]), 2)

    def test_boundaries_and_utc_offset_equivalence(self):
        rows = self.rows(as_of="2026-12-16T14:00:00+04:00")
        self.assertEqual(rows["2001:db8::20"]["observations"][0]["state"], "expired")
        self.assertEqual(rows["later.example"]["observations"][0]["state"], "future")
        self.assertEqual(rows["2001:db8::20"]["status"], "inactive")

    def test_expired_exception_is_not_a_conflict(self):
        rows = self.rows(as_of="2026-12-16T11:00:00Z")
        self.assertEqual(rows["healthcheck.example"]["status"], "review")
        self.assertIsNone(rows["healthcheck.example"]["allowlist_reason"])
        self.assertEqual(rows["later.example"]["observations"][0]["state"], "active")

    def test_allowlist_override_does_not_suppress(self):
        self.data["observations"][4]["value"] = "RELAY-TEST.example"
        self.data["allowlist"][0]["value"] = "relay-test.example."
        row = self.rows()["relay-test.example"]
        self.assertEqual(row["status"], "allowlist_conflict")
        self.assertEqual(len(row["active_sources"]), 3)

    def test_sha256_casefolding(self):
        self.data["observations"][0].update(kind="sha256", value="A1"*32)
        self.assertIn("a1"*32, self.rows())

    def test_invalid_confidence_and_unknown_offset(self):
        self.data["observations"][0]["confidence"] = True
        self.reject("confidence must be an integer")
        self.reject("known UTC offset", as_of="2026-12-16T10:00:00-00:00")

    def test_reject_nonfixture_domain_and_ip(self):
        self.data["observations"][0]["value"] = "example.org"
        self.reject("synthetic .example")
        self.data["observations"][0].update(kind="ip", value="10.0.0.20")
        self.reject("documentation IP")

    def test_duplicate_rows_fields_and_normalized_exceptions(self):
        self.data["observations"][1]["id"] = self.data["observations"][0]["id"]
        self.reject("duplicate observation id")
        self.reject("duplicate JSON key", raw='{"observations":[],"observations":[],"allowlist":[]}')
        self.data["observations"] = []
        self.data["allowlist"].append(self.data["allowlist"][0] | {"value": "healthcheck.example"})
        self.reject("duplicate normalized allowlist value")

    def test_text_output(self):
        res = self.invoke(fmt="text")
        self.assertEqual(res.returncode, 0)
        self.assertIn("Review as of 2026-12-16T10:00:00Z", res.stdout)
        self.assertIn("exception: Approved exercise heartbeat", res.stdout)


if __name__ == "__main__":
    unittest.main()
