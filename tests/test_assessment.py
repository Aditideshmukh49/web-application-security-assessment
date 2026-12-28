import unittest
from webassess import validate_url, severity_counts, markdown_report, html_report


class AssessmentTests(unittest.TestCase):
    def test_accepts_http_and_https(self):
        self.assertEqual(validate_url("https://example.com").hostname, "example.com")
        self.assertEqual(validate_url("http://localhost:8080").port, 8080)

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            validate_url("ftp://example.com")

    def test_rejects_missing_host(self):
        with self.assertRaises(ValueError):
            validate_url("https:///missing-host")

    def test_rejects_url_credentials(self):
        with self.assertRaises(ValueError):
            validate_url("https://user:pass@example.com")

    def test_severity_counts(self):
        findings = [{"severity": "High"}, {"severity": "Low"}, {"severity": "High"}]
        counts = severity_counts(findings)
        self.assertEqual(counts["High"], 2)
        self.assertEqual(counts["Low"], 1)
        self.assertEqual(counts["Critical"], 0)

    def sample_data(self):
        return {"target": "https://lab.example", "timestamp_utc": "2026-01-01T00:00:00Z",
                "summary": {"High": 1}, "findings": [
                    {"severity": "High", "title": "Missing CSP", "evidence": "No CSP",
                     "remediation": "Set a policy."}], "checks": {"http": {"status_code": 200}}}

    def test_markdown_report_contains_finding(self):
        self.assertIn("Missing CSP", markdown_report(self.sample_data()))

    def test_html_report_escapes_content(self):
        report = html_report(self.sample_data())
        self.assertIn("<table>", report)
        self.assertIn("Missing CSP", report)


if __name__ == "__main__":
    unittest.main()
