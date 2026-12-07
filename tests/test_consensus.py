"""Unit tests for consensus and de-duplication.

Both mechanisms only ever filter or merge findings a deterministic validator
already proved; neither can turn a candidate into a finding. These tests pin
the quorum arithmetic, the runs==1 fast path, and the IDOR-style merge.
"""

import unittest

from paratz.consensus import (
    ConsensusPolicy,
    dedup,
    run_with_consensus,
    signature_of,
)
from paratz.findings import Evidence, Finding, Severity, Status


def _finding(sig: str, *, severity=Severity.HIGH, confidence=0.9, evidence=None):
    return Finding(
        title=f"flaw {sig}",
        severity=severity,
        target="http://localhost/x",
        cwe="CWE-89",
        status=Status.EXPLOITED,
        confidence=confidence,
        signature=sig,
        evidence=evidence or [Evidence(description=f"ev {sig}")],
    )


class TestConsensusPolicy(unittest.TestCase):
    def test_rejects_zero_runs(self):
        with self.assertRaises(ValueError):
            ConsensusPolicy(runs=0)

    def test_rejects_out_of_range_threshold(self):
        with self.assertRaises(ValueError):
            ConsensusPolicy(runs=3, threshold=4)
        with self.assertRaises(ValueError):
            ConsensusPolicy(runs=3, threshold=0)

    def test_default_threshold_is_strict_majority(self):
        self.assertEqual(ConsensusPolicy(runs=1).resolved_threshold, 1)
        self.assertEqual(ConsensusPolicy(runs=3).resolved_threshold, 2)
        self.assertEqual(ConsensusPolicy(runs=5).resolved_threshold, 3)

    def test_explicit_threshold_wins(self):
        self.assertEqual(ConsensusPolicy(runs=5, threshold=5).resolved_threshold, 5)


class TestRunWithConsensus(unittest.TestCase):
    def test_single_run_is_fast_path(self):
        calls = {"n": 0}

        def detect():
            calls["n"] += 1
            return [_finding("sqli:a")]

        out = run_with_consensus(detect, ConsensusPolicy(runs=1))
        self.assertEqual(calls["n"], 1)  # ran exactly once
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].occurrences, 1)

    def test_unanimous_agreement_kept_with_full_confidence(self):
        out = run_with_consensus(
            lambda: [_finding("sqli:a")], ConsensusPolicy(runs=3)
        )
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].occurrences, 3)
        self.assertAlmostEqual(out[0].confidence, 1.0)

    def test_flaky_finding_below_quorum_dropped(self):
        seq = iter(
            [
                [_finding("sqli:a")],  # run 1: present
                [],                    # run 2: absent (flaky target)
                [],                    # run 3: absent
            ]
        )
        out = run_with_consensus(lambda: next(seq), ConsensusPolicy(runs=3))
        self.assertEqual(out, [])  # 1/3 < majority

    def test_quorum_met_confidence_is_fraction(self):
        seq = iter([[_finding("sqli:a")], [_finding("sqli:a")], []])
        out = run_with_consensus(lambda: next(seq), ConsensusPolicy(runs=3))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].occurrences, 2)
        self.assertAlmostEqual(out[0].confidence, 2 / 3)


class TestDedup(unittest.TestCase):
    def test_distinct_signatures_preserved_in_order(self):
        a, b = _finding("x:1"), _finding("y:2")
        self.assertEqual(dedup([a, b]), [a, b])

    def test_same_signature_merged(self):
        a = _finding("idor:/p:id", evidence=[Evidence(description="alice->bob")])
        b = _finding("idor:/p:id", evidence=[Evidence(description="bob->alice")])
        out = dedup([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].occurrences, 2)
        self.assertEqual(len(out[0].evidence), 2)

    def test_merge_keeps_highest_severity(self):
        a = _finding("s", severity=Severity.LOW)
        b = _finding("s", severity=Severity.CRITICAL)
        out = dedup([a, b])
        self.assertEqual(out[0].severity, Severity.CRITICAL)

    def test_merge_drops_duplicate_evidence(self):
        ev = Evidence(description="same")
        out = dedup([_finding("s", evidence=[ev]), _finding("s", evidence=[ev])])
        self.assertEqual(len(out[0].evidence), 1)


class TestSignatureOf(unittest.TestCase):
    def test_explicit_signature_wins(self):
        self.assertEqual(signature_of(_finding("abc")), "abc")

    def test_fallback_from_cwe_and_target(self):
        f = Finding(title="t", severity=Severity.LOW, target="http://h/p", cwe="CWE-1")
        self.assertEqual(signature_of(f), "CWE-1|http://h/p")


if __name__ == "__main__":
    unittest.main()
