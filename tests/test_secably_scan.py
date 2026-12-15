"""Offline tests for the action script: no network, the API is stubbed."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import secably_scan as s  # noqa: E402

SCAN = {
    "id": "0b8f6c0e-1111-2222-3333-444455556666",
    "tool": "website_scanner",
    "status": "completed",
    "result": {
        "scan_depth": "quick",
        "vulnerabilities": [
            {"title": "Missing Security Headers", "severity": "medium", "description": "HSTS"},
            {"title": "CORS allows any origin", "severity": "high", "description": "*"},
        ],
        "dns": {"security_issues": [{"title": "Missing SPF Record", "severity": "medium"}]},
        "ssl": {"security_issues": [{"title": "TLS 1.0 enabled", "severity": "low"}]},
    },
}


class FindingsTest(unittest.TestCase):
    def test_collect_sorted_by_severity(self):
        found = s.collect_findings(SCAN)
        self.assertEqual(len(found), 4)
        self.assertEqual(found[0]["severity"], "high")
        self.assertEqual(found[-1]["severity"], "low")
        self.assertEqual({f["source"] for f in found}, {"web", "dns", "ssl"})

    def test_counts(self):
        counts = s.count_by_severity(s.collect_findings(SCAN))
        self.assertEqual(counts, {"critical": 0, "high": 1, "medium": 2, "low": 1})

    def test_gate_levels(self):
        found = s.collect_findings(SCAN)
        self.assertEqual(len(s.gate(found, "critical")), 0)
        self.assertEqual(len(s.gate(found, "high")), 1)
        self.assertEqual(len(s.gate(found, "medium")), 3)
        self.assertEqual(len(s.gate(found, "low")), 4)
        self.assertEqual(len(s.gate(found, "none")), 0)

    def test_summary_escapes_pipes(self):
        scan = json.loads(json.dumps(SCAN))
        scan["result"]["vulnerabilities"][0]["description"] = "a|b"
        md = s.summary_markdown("example.com", scan, s.collect_findings(scan),
                                {"critical": 0, "high": 1, "medium": 2, "low": 1}, "high", True)
        self.assertIn("a\\|b", md)
        self.assertIn("Secably scan: Failed", md)


class PollTest(unittest.TestCase):
    def test_polls_until_completed(self):
        replies = [{"id": SCAN["id"], "status": "pending"}, {"status": "running"}, SCAN]
        with mock.patch.object(s, "request", side_effect=replies) as req:
            out = s.run_scan("https://secably.com", "k", "website_scanner", "example.com",
                             {}, 60, poll=1, sleep=lambda _: None)
        self.assertEqual(out["status"], "completed")
        self.assertEqual(req.call_count, 3)

    def test_failed_scan_raises(self):
        replies = [{"id": "x"}, {"status": "failed", "error": "unreachable"}]
        with mock.patch.object(s, "request", side_effect=replies):
            with self.assertRaises(s.ScanError):
                s.run_scan("u", "k", "website_scanner", "t", {}, 60, sleep=lambda _: None)

    def test_timeout_raises(self):
        with mock.patch.object(s, "request", side_effect=[{"id": "x"}] + [{"status": "running"}] * 5):
            with self.assertRaises(s.ScanError):
                s.run_scan("u", "k", "website_scanner", "t", {}, 2, poll=1, sleep=lambda _: None)


class MainTest(unittest.TestCase):
    def _run(self, fail_on, tmpdir):
        out = os.path.join(tmpdir, "out")
        summ = os.path.join(tmpdir, "summary.md")
        env = {
            "INPUT_API_KEY": "k", "INPUT_TARGET": "example.com", "INPUT_FAIL_ON": fail_on,
            "INPUT_REPORT_PATH": os.path.join(tmpdir, "r.json"),
            "GITHUB_OUTPUT": out, "GITHUB_STEP_SUMMARY": summ,
        }
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(s, "run_scan", return_value=SCAN):
            rc = s.main()
        with open(out) as fh:
            outputs = dict(line.strip().split("=", 1) for line in fh if "=" in line)
        return rc, outputs, open(summ).read()

    def test_main_fails_on_high(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rc, outputs, md = self._run("high", d)
        self.assertEqual(rc, 2)
        self.assertEqual(outputs["status"], "failed")
        self.assertEqual(outputs["high"], "1")
        self.assertIn("| 0 | 1 | 2 | 1 | 4 |", md)

    def test_main_passes_on_critical(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rc, outputs, _ = self._run("critical", d)
        self.assertEqual(rc, 0)
        self.assertEqual(outputs["status"], "passed")

    def test_missing_key(self):
        with mock.patch.dict(os.environ, {"INPUT_API_KEY": "", "SECABLY_API_KEY": "",
                                          "INPUT_TARGET": "x"}):
            self.assertEqual(s.main(), 1)


if __name__ == "__main__":
    unittest.main()
