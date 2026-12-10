import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phish_analyzer import analyze, levenshtein  # noqa: E402

SAMPLES = ROOT / "samples"


class TestHelpers(unittest.TestCase):
    def test_levenshtein(self):
        self.assertEqual(levenshtein("wareville", "warevile"), 1)
        self.assertEqual(levenshtein("same", "same"), 0)


class TestAnalyzer(unittest.TestCase):
    def test_phishing_email_is_high_risk(self):
        report = analyze((SAMPLES / "wareville_phish.eml").read_text(), ["wareville.thm"])
        categories = {f.category for f in report.findings}
        self.assertIn("typosquat", categories)
        self.assertIn("link_mismatch", categories)
        self.assertIn("auth_fail", categories)
        self.assertTrue(report.verdict.startswith("HIGH"))

    def test_legitimate_email_is_low_risk(self):
        report = analyze((SAMPLES / "legit_newsletter.eml").read_text(), ["wareville.thm"])
        self.assertTrue(report.verdict.startswith("LOW"), report.findings)

    def test_ip_link_detected(self):
        raw = "From: a@example.com\nTo: b@example.com\nSubject: hi\n\nGo to http://192.168.1.5/login"
        report = analyze(raw)
        self.assertIn("ip_url", {f.category for f in report.findings})


if __name__ == "__main__":
    unittest.main()
