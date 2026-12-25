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

    def _result(self, target, **kw):
        finding = self._exploited()
        finding.target = target
        for key, value in kw.items():
            setattr(finding, key, value)
        return to_sarif([finding])["runs"][0]["results"][0]

    def test_location_is_a_relative_uri(self):
        # Code scanning rejects an upload whose locations are http(s) URLs.
        for target, uri in {
            "https://app.test/api/users?id=1": "api/users",
            "https://app.test/": "(root)",
            "https://app.test": "(root)",
            "https://app.test/../../etc/./x": "etc/x",
            "https://app.test/a:b/c d": "a%3Ab/c%20d",
            "https://app.test/a%20b": "a%20b",
        }.items():
            with self.subTest(target):
                result = self._result(target)
                where = result["locations"][0]["physicalLocation"]
                self.assertEqual(where["artifactLocation"]["uri"], uri)
                self.assertEqual(where["region"], {"startLine": 1})
                self.assertEqual(result["properties"]["target"], target)

    def test_fingerprint_identifies_the_flaw_not_the_scan_or_host(self):
        def fingerprint(host, param):
            url = f"https://{host}/item"
            r = self._result(url, signature=f"sqli:{url}:query:{param}")
            return r["partialFingerprints"]["primaryLocationLineHash"]

        self.assertEqual(fingerprint("pr-1.test", "id"), fingerprint("pr-2.test:8443", "id"))
        self.assertNotEqual(fingerprint("pr-1.test", "id"), fingerprint("pr-1.test", "name"))

    def test_rule_carries_the_worst_severity_of_its_findings(self):
        found = [self._exploited(s) for s in (Severity.LOW, Severity.CRITICAL, Severity.MEDIUM)]
        rules = to_sarif(found)["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual([r["properties"]["security-severity"] for r in rules], ["9.5"])
        for required in ("shortDescription", "fullDescription", "help"):
            self.assertTrue(rules[0][required]["text"])


if __name__ == "__main__":
    unittest.main()
