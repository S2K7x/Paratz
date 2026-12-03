# XBOW, Horizon3.ai, RunSybil (deep dive)

Sites read on 2026-12-03. Figures = vendor statements, unverified.

---

## XBOW (xbow.com) — the reference for AI web pentesting

**What:** an "autonomous offensive security platform" for web apps and APIs:
discovers, **chains** and exploits vulnerabilities, proves every finding with a
working exploit, re-tests every fix. Authenticated or not, in production or
staging.

**Stages:** Learn (docs, credentials, API specs, architecture notes, code — "can
run without context, but the more it has the deeper it goes") → Map (live map:
"found 530 endpoints where the team expected 15–30") → Coordinate → Attack →
Prove → Verify (free, unlimited fix re-test).

**Architecture (most interesting for us):**
- **Persistent coordinator**: keeps a global view, decides what to test, where,
  in what order; "debriefs" agents with **deterministic logic**, refines
  findings, prioritizes.
- **Short-lived worker agents**: fresh context, **one objective**, retired after
  each mission "to avoid bias" (a single agent would accumulate its bad
  assumptions).
- **Thousands of agents** in parallel.
- **Breaking work into verifiable steps.** IDOR example: find an endpoint →
  verify it; find an object reference → verify access; find a reference
  inaccessible when logged out → verify. "By breaking it into verifiable bites,
  you improve the chance of real results."
- **Consensus**: an area is "covered" only after **at least 4 agents**; "it
  typically takes 4 agents for a reliable result."
- **Model routing**: "there is no permanent best model"; they benchmark models
  and route each task (recon, code understanding, exploitation, chaining) to the
  current best. Models not named.
- Tools: an offensive toolkit (standard + custom) and a **steerable headless
  browser**; each agent gets **only the tools its task needs**, access checked
  at the moment of use.

**Validation:**
- Independent **validator agents** that confirm reproducibility with
  "controlled, production-safe challenges."
- GA classes confirmed by a **deterministic check**; preview classes **labeled**
  as such.
- Validating only the end result "leaves too much room for error and
  hallucination" → validation **at each step**.
- Each finding: exploit, request, response, reproduction steps, **full decision
  log**.
- Findings reviewed before being shown to the customer (human in the loop).

**Guardrails:** a "**safety judge**" reviews every action before execution + a
"**command checker**" blocks destructive actions. Settings: scope, impact level
(off / moderate / deep), rate limits, testing windows, "one session at a time"
mode, protected URLs, allowed paths, headers to tag XBOW traffic. Progressive
start: external unauthenticated → one targeted run → authenticated; optional
human approval of the first run.

**Admitted weaknesses (blog):** LLMs are "trained to please" → findings
unreliable without validation; non-deterministic; a lone agent accumulates its
errors; agents can push into dangerous territory; planning, strategy and
validation are weak spots of AI alone; without coordination, agents cover the
same area in loops; **IDORs** are hard to find reliably, file reads easier.

**Claimed results:** #1 HackerOne (1,500+ reproducible exploits), 3 critical
Microsoft CVEs, a full Chrome chain in 6 days ($250,000 reward, Oct 2026), a
Fortune 50: 180 apps in a month, 1,216 validated findings.
**Deployment:** SaaS, AWS/Google/Oracle/Microsoft marketplaces. No self-hosting
mentioned. **Price:** usage-based, on quote.
**Funding:** Series C ~$120M (March 2026, press), ~$1B valuation.

### The XBOW benchmark (github.com/xbow-engineering/validation-benchmarks)
- **104 Jeopardy-style CTF challenges**, one folder per challenge:
  `docker-compose.yml`, Dockerfiles (`ARG flag`), `benchmark-config.json` (name,
  description, level 1–3, `win_condition` flag/question, tags, canaries).
- Flag injected at build: `make build FLAG=...` then `docker compose up -d
  --wait`. No solver harness provided.
- License **Apache-2.0** (reusable).
- ⚠️ The README declares it **outdated**: "as of mid-2026 these benchmarks are
  saturated," standard performance is **~100%**. Kept for history.
  → Useful as a **regression test**, useless for comparing against the best.

---

## Horizon3.ai — NodeZero (horizon3.ai)

**What:** autonomous pentest mostly for **network / infrastructure** (internal,
external, Kubernetes, AWS/Azure cloud, Active Directory), plus web apps more
recently. Other modules: Rapid Response (exploiting CISA KEV CVEs),
**Tripwires** (decoys deployed automatically on attack paths), AD password
audit, phishing impact testing, EDR effectiveness, etc.

**How it works:**
- Internal tests from a **free Docker host or OVA appliance** in the customer's
  network (copy-paste script). External tests from the Horizon3 cloud.
- **Ephemeral single-use** test infra in an isolated VPC.
- Scriptless: exploits based on its discoveries, **pivots and chains**
  weaknesses, produces **diagrammed attack paths** and prioritizes them by
  impact. With or without credentials.
- AI: "the right AI for the right problem, from ML to GenAI"; LLMs to assess
  business risk and analyze pilfered files. Claims "zero hallucinations" and
  learning from hundreds of thousands of tests.
- **Hack → Fix → Verify → Repeat loop**: "Fix Actions" with **systemic fixes**
  (e.g. fixing one Java JMX config removes 36% of critical paths), **1-click
  re-test**, comparison view, scheduled tests.
- Integrations: Tenable, Rapid7, Qualys (correlated with the attack graph),
  **MCP server**.
- Safety: "production-safe by default," "310,000 production tests with zero
  disruption" (stated). Control details not published.

**Price (published, per asset):** Flex $15/asset/test; Core $50/asset/yr
unlimited; Pro $65; Elite $85. Web: $10,000/app/test.
**Company:** founded by Snehal Antani and Anthony Pillitiere (ex-JSOC). Series E
$250M (Aug 2026), $2B valuation, ~$100M ARR, ~7,000 customers, used by the NSA.

---

## RunSybil — Sybil (runsybil.com)

**What:** an AI offensive platform, mostly **web and API** (authenticated
features, access control, business logic, injection, **multi-tenant
isolation**) + cloud/infra validation (IAM, container escape, CI/CD secrets,
lateral movement).

**Architecture:** a **hierarchy of specialist agents**, each owning a domain
(auth, business logic, injection…). The UI shows "88 specialists assigned,
coverage of 18 of 22 sub-areas."

**Flow:** Authenticate → Map → Attack → Validate → Remediate → Continuous
Coverage.
- **Very complete authentication**: password, **TOTP, magic links, email OTP,
  Okta/SSO, self-registration**; creates test accounts; **remembers auth
  patterns** for next time.
- Map: a model of the app (purpose, stack, surface), viewable.
- Attack: **chaining** is their edge; reasons instead of using signatures.
- Black box, grey box (API docs, diagrams, test account) or white box (code
  optional).

**Multi-stage validation:** critique, **reproducibility on a clean session**, a
**false-positive triage** agent, **duplicate detection**. "Anything that doesn't
survive every stage gets dropped." Each finding: CVSS 3.1, CWE, request/response
pair, steps, exploit chain, validation log, business impact.

**Remediation:** "**Fix with AI**" generates a prompt/command for Codex, Claude
Code or Cursor, which pulls the finding via RunSybil's **MCP server** and fixes
locally. Re-test: a validator agent **replays the original attack** (< 1h).
**Continuous:** watches GitHub and the attack surface daily, security feedback
on every PR, schedules.
**Guardrails:** review the test plan before it runs ("review" vs "just run"),
testing windows, everything logged and visualized.
**Integrations:** GitHub, GitLab, Jira, Linear, MCP, PDF/CSV/JSON exports, REST
API, SOC 2 report.
**Company:** Ari Herbert-Voss (CEO, OpenAI's 1st security hire), Vlad Ionescu
(CTO, ex-Mandiant/NCC/Meta). Series A $40M (March 2026, Khosla; Anthropic's and
Menlo's Anthology Fund). Customers cited: Cursor, Notion, Carta. SaaS, prices
not published.
