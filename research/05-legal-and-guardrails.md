# Legal, authorization and guardrails

*Synthesis of commentary (vendor blogs, BCS, CSA). Not legal advice; confirm
with a lawyer before testing any third-party system.*

## Open legal questions

- **Does authorization cover autonomy?** It is unsettled whether a customer's
  authorization to a provider extends to actions the agent **chose on its own**.
  The contract must assume the agent makes and executes decisions without human
  approval at every step.
- **Liability:** the master services agreement (MSA) and insurance must
  explicitly cover the AI's autonomous actions.
- **Proof of ownership / target authorization:** BugBunny requires a company
  email and being "authorized to have these domains tested," with human review.
- **Dual-use:** PentAGI has been observed in real intrusions (Google
  GTIG/Mandiant). A product must prevent attacking unverified targets.
- Legal review **before** any access to production, sensitive data, or
  third-party infrastructure (e.g. the customer's cloud host).

## Main risk: scope drift

The agent leaves approved scope without human sign-off: misparsed scope, stale
asset list, wrong cached targets, redirects to third-party domains.

## Recommended controls

- **Machine-readable rules of engagement** (CIDRs, hostnames, tags, excluded
  paths, schedules, forbidden actions).
- **Ownership verification** of domains (DNS TXT record, file on the site)
  before any scan.
- Scope enforced **at the network level** (filtering proxy/egress), not just in
  the prompt.
- **Automatic abort** if scope confidence is below a threshold → request human
  approval.
- Human approval for destructive / high-impact / escalation / chaining actions.
- **Non-destructive by default** (no DROP, no DoS, no emails), least-privilege
  test accounts, staging recommended.
- Kill switch / panic button, rate limits, budgets.
- **Audit log**: who (operator), what (agent ID + model version), when, why
  (objective), on what scope.
- Customer data: no training, encryption, logs on the customer side if possible.

## Responsibilities that stay human

Authorization, defining scope and credentials, approving high-impact tests,
go/no-go step decisions.
