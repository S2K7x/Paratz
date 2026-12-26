# Threat model of Paratz itself

An offensive tool is dangerous if misused or subverted. This models threats to
Paratz and the controls that mitigate them. (Separate from the vulnerabilities
Paratz looks for in targets.)

## Assets
- The operator's credentials and target data.
- The authorization boundary (scope).
- The machine Paratz runs on and its network position.

## Threats and mitigations

| # | Threat | Mitigation (status) |
|---|---|---|
| T1 | Testing an unauthorized target (scope drift, stale asset list, cached target) | Mandatory RoE with deny-by-default allow list; scope checked in code before any action; audit log. **(v0.1: done for URLs.)** Egress filtering at the sandbox. *(later)* |
| T2 | Destructive action (data change/deletion, DoS, sending email) | Non-destructive by default (`allow_destructive` off); impact levels; a test that changes data needs a second opt-in per endpoint, works on the test account's own object only and puts the value back (ADR-0009) **(done)**; discovered requests with a state-changing name get no session. Command checker / safety judge before execution. *(later)* |
| T3 | Prompt injection from the target (a page tells the agent to attack elsewhere / exfiltrate) | Scope check is in code, not the prompt, so injected instructions can't widen scope; names in a target's GraphQL schema are checked before they enter a query, so it cannot add a mutation; agents get only the tools their mission needs; actions audited. **(scope gate: done)** |
| T4 | Sandbox escape / host compromise via a tool | Ephemeral container, no host Docker socket, least privilege, isolated browser. *(Docker sandbox later; v0.1 runs nothing — NoopSandbox)* |
| T5 | Secret leakage (creds in logs/reports, or sent to an LLM provider) | Keep secrets out of reports; redact logs; local models option; document data handling. *(ongoing)* |
| T6 | Supply-chain compromise of Paratz or its deps | Minimal deps; pinned/locked deps; signed releases + SBOM + SLSA at 1.0; dependency scanning in CI. *(planned)* |
| T7 | Runaway cost / infinite loops | Per-run budgets, rate limits, hard tool-call limits (PentAGI-style), kill switch. *(RoE carries rate limit; enforcement later)* |
| T8 | Weakened safety controls by a fork/contributor | Controls documented as invariants; CODEOWNERS/review on safety modules; tests assert deny-by-default. **(scope tests: done)** |
| T9 | A CI job is hijacked or leaks (target text read as a workflow command, an input pasted into a script, a module planted in the checkout, flaws shown in a public log) | Workflow commands are off while the scan prints; inputs travel as environment variables; the checkout is not on the import path; the summary has counts only and the report is never uploaded. **(done)** Who may edit the workflow and the RoE is up to the repository's review rules. |
| T10 | A saved proof file is tampered with or leaked | It cannot widen anything: scope, impact level, `allow_destructive`, accounts and owned object ids come from the RoE at replay time; payloads are rebuilt from a whitelisted shape; the file has no session, password or private text. **(done)** It can still name any in-scope URL and form values, and it says where the target is vulnerable: keep it private and replay only files you trust. |
| T11 | A hostile or careless source tree (code that runs when read, links out of the folder, patterns that never finish, hidden routes that delete data) | The source is parsed, never imported or run; symbolic links are not followed; files, routes, inputs and nesting are bounded, and route patterns that could backtrack without end are refused; every URL is built on the target and passes the scope check; routes whose name suggests a change of data are not added to the tests; the authorization matrix requests a route with a privileged session only if it is a `GET` under an access rule the operator wrote and neither its name, its handler nor the functions that handler calls appear to change data, and it never takes a text value from a crawled link for it. **(done)** Those checks are heuristics: `denied_paths` is the real protection. |

## Invariants (must always hold)
- No target is touched unless it passes the in-code scope check.
- No finding is reported unless proven (`Status.EXPLOITED`).
- Every scope decision and action is recorded in the audit log.
- Destructive behavior is impossible without explicit, logged sign-off.
