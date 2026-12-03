# ADR-0006: Findings model with a prove-before-report rule, and SARIF output

- Status: Accepted
- Date: 2026-12-03

## Context
Trust is the product. The market consensus is to report only what is proven, and
to have deterministic checks confirm exploitability. CI and GitHub code scanning
expect SARIF.

## Decision
A `Finding` carries a `Status`; only `EXPLOITED` findings are **reportable**.
`max_severity` and the SARIF export consider reportable findings only. Emit
**SARIF 2.1.0**, and a severity gate in the CLI (`--fail-on`) exits non-zero when
a proven finding reaches the chosen severity.

## Consequences
- The "no exploit, no report" rule (Shannon) is enforced by the data model, not
  convention.
- Fits CI: a proven high/critical fails the build; mapping-only runs (v0.1) pass.
- Candidate/unverified findings are retained internally (for debugging and the
  validation pipeline) but never reported.
