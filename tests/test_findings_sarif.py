import unittest

from paratz.findings import Finding, Severity, Status, max_severity
from paratz.sarif import to_sarif


class TestFindingsSarif(unittest.TestCase):
    def _exploited(self, sev=Severity.HIGH):
        return Finding(
            title="SQL injection",
            severity=sev,
            target="https://app.test.internal/api",
            cwe="CWE-89",
            status=Status.EXPLOITED,
            confidence=0.99,
            description="Proven SQLi",
        )

    def test_only_exploited_is_reportable(self):
        candidate = Finding("x", Severity.HIGH, "t", status=Status.CANDIDATE)
        self.assertFalse(candidate.is_reportable)
        self.assertTrue(self._exploited().is_reportable)

    def test_max_severity_ignores_unproven(self):
        findings = [
            Finding("a", Severity.CRITICAL, "t", status=Status.UNVERIFIED),
            self._exploited(Severity.MEDIUM),
        ]
        self.assertIs(max_severity(findings), Severity.MEDIUM)

    def test_max_severity_none(self):
        self.assertIsNone(max_severity([]))

    def test_sarif_excludes_unproven(self):
        findings = [
            Finding("a", Severity.CRITICAL, "t", status=Status.CANDIDATE),
            self._exploited(),
        ]
        sarif = to_sarif(findings)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "CWE-89")
        self.assertEqual(sarif["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
