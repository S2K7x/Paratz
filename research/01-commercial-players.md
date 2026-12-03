# Commercial players

Sites read on 2026-12-03. Metrics = vendor statements, unverified.

---

## Cantina — Apex (cantina.security)

**What:** an "Agentic Security Platform" with a shared memory (the "security
brain") and 4 products: Apex (AI pentest + code security), Clarion (agentic
SOC), Bounties (researcher validation + dedup), Onchain (smart-contract audits
via Spearbit). Also publishes an open-weights model, **Apex Flash-1**.

**How Apex works:**
- First generates a **threat model** (`threat_model.md`) the user can edit:
  attack paths, priority impacts, what to ignore. The agents ("hunters") follow
  it.
- Per-scan budget in **credits** (e.g. stops at 200 credits); a "saturation"
  curve estimates how many bugs remain.
- Black box (live apps/APIs without code) **and** code review / PR scanning.
- Each finding: summary, affected code, **recorded PoC** (code + terminal
  replay), impact, fix, checklist, confidence score (e.g. 0.99).
- States: Verified, Accepted, Pending Merge, Unverified, Invalid/False positive,
  Dismissed.
- **Fix review**: you link a PR, Apex **replays the original PoC** against it.
- Platform: per-action "autonomy policies" (read-only by default, write granted
  per action; human approval via Slack/SMS/call).

**Integrations:** GitHub (`@cantina-apex scan this pr`, PR check), CLI
(`apex scan/status/findings`), export to Linear/Jira, Markdown/CSV, protected
share links.
**Deployment:** SaaS. **Price:** credits, amount not shown.
**Claims:** 97% fewer false positives, 50,000+ vulnerabilities analyzed, 9,000+
researchers, bugs found at GitLab, Anthropic, Apple, Coinbase… Logos:
Mastercard, Coinbase, Robinhood. SOC 2 Type II.
**Differentiator:** closed loop finding → fix verified by PoC replay; memory
shared across products.

---

## BugBunny (bugbunny.ai)

**What:** an "AI security engineer" that tests apps, code and cloud 24/7,
verifies findings and opens fix PRs. Targets: web (sites, APIs, SPAs),
**mobile** (Android/iOS), **binaries/daemons/CLIs**, **smart contracts**,
**blockchain nodes**.

**How it works (4 steps):** Connect (domains, repos, cloud accounts) → Map
(inventory of hosts/endpoints/dependencies, updated on each release) → Find &
prove (checks exploitability, records the proof) → Fix (PR to review).
- Black-box example: IDOR with two test accounts, reproduced 3/3. White box:
  points to the exact line.
- Tests **new CVEs as soon as they are published**.
- Light / aggressive modes. Explicit warning: a scan can change/delete data,
  send emails; "the AI can misinterpret your instructions and act without
  asking." Recommends staging + a test account + backups, and gives a sample
  caution prompt.

**Integrations:** GitHub (PRs), AWS, domains.
**Price (published):** $100/mo platform fee + usage wallet. Scan cost (June
2026, 8,958 scans): median $17.39, mean $32.11, P25 $7.22, P75 $45.80.
Enterprise on quote.
**Claims:** 110 coordinated CVEs across 49 products (UniFi OS, Airflow,
Langflow, React Router, lodash, etcd…), #1 HackerOne Business (March 2026).
**Differentiator:** very low usage-based price, very broad target coverage.

---

## Parameter (parameter.ai) — Y Combinator (Anytool, Inc.)

**What:** AI pentest + continuous security. Modules: Pentesting, Cloud, Supply
chain, **Sentinel** (AI PR review), **Watchtower** (external asset mapping).
**How it works:** Probe (map from code, an OpenAPI spec, or just the URL) →
Exploit ("hundreds of agents" in parallel) → Verify (separate validation pass;
what isn't proven is removed).
- **Pauses on an exploitable finding** and shows the analysis before going
  further; no chaining/escalation without opt-in.
- No destructive actions (no DROP, no DoS), full audit log.
- Coverage: web, infra, APIs (REST/GraphQL/gRPC), auth, AI/LLM apps (prompt
  injection, tool abuse), Android mobile.
- Reports: executive, customer, **auditor (SOC 2 / ISO 27001)**, remediation.
  Fix PR + re-test.

**Integrations:** Linear, fix PRs, a "Copy AI Instructions" button.
**Price:** Single App / Rightsized / Continuous, amounts not shown; "priced to
your app, not per seat."
**Claims:** <1% false positives, first findings in 24h, Top 3 US on HackerOne.
Compares itself to Cobalt, Horizon3, Pentera, XBOW, Aikido.

---

## Tenzai (tenzai.com)

**What:** "AI Hacker for Enterprise." Founded 2025 (Pavel Gurvich, Ariel
Zeitlin, Ofri Ziv, Itamar Tal, Aner Mazur). **$75M seed** (Greylock, Lux,
Battery).
**How it works:**
- An "agentic harness" that uses the **best frontier AND open-weight models per
  task** (GLM 5.2 cited for its HackerOne run).
- Autonomous or **interactive** mode (steer the agent step by step, inject
  business context).
- Focus on **business logic and chaining** ("from the browser to the
  database"); "knowledge pages" documenting business flows.
- **Compounding knowledge** across runs; incremental runs that test only what
  changed.
- Remediation: a **WAF rule** validated as an immediate mitigation, then a
  permanent fix (guide, coding-assistant prompts, ticket), then re-test.
- Domains: web, mobile (Android emulator + static iOS/Android), AI/MCP (tool
  poisoning), API, external network, **internal network** (ATT&CK graph,
  lateral movement, assumed-breach).
- Guardrails: scope enforced **at the network level**, every action checked and
  logged (reasoning, assumptions, evidence).
- Also validates scanner and bug-bounty findings.

**Price:** demo. **Claims:** #1 HackerOne, top 1% across 6 CTF platforms.

---

## Aikido Security — AI Pentest (aikido.dev/attack/aipentest)

**What:** a full AppSec platform (SCA, SAST, secrets, CSPM, IaC, containers,
runtime, AutoFix) in which AI pentest is one module. Multi-agent system
Detect / Fix / Deploy / Verify.

**How it works:** Map (code + API specs, or live app) → Attack ("hundreds of
agents," each on one vector) → Prove (separate validation pass; "unproven issues
are dropped").
- Findings reported **only after successful exploitation against the live
  target**. Re-test agents re-exploit each finding; patch re-test.
- Types: Web/API, Network (from a domain), Mobile, **Agent/MCP** (chats, RAG,
  tools, memory).
- Guardrails: choose attackable domains, **pre-flight checks**, **panic
  button**, pause for human approval before escalation, everything logged.
- White box by default; black/grey **more expensive** ("more agents needed").
  Code "significantly improves results."
- Continuous pentest on each deploy (detects sensitive changes via the repo).
- Repos cloned into temporary per-customer containers, deleted after the scan.
  **On-prem air-gapped GPU server** version ("Aikido Machine").

**Reports:** auditor (SOC 2, ISO 27001, HIPAA), management, customer,
post-remediation, **letter of attestation**.
**Price (published):** typical pentest ≈ €3,500 / $4,000 (1 app + APIs, white
box, "depth of a 2-week manual pentest," free re-tests for 6 months).
"Rightsized" €45 → €25,000+. Free start (high/critical unlocked on payment).
**Claims:** Series C $370M, $4B valuation, 99% fewer FPs, CREST accredited,
FedRAMP Moderate. Customers: Revolut, Deel, Visma, Toyota…

---

## AWS Continuum (ex-AWS Security Agent)

The FR page still describes "AWS Security Agent"; the EN page now calls it
**AWS Continuum** ("Security Agent, now part of AWS Continuum," per a customer
quote).

**What:** an autonomous security service: discovers, prioritizes, validates and
fixes. Modules: code vulnerabilities (GA), **penetration testing (GA)**, supply
chain (preview), agents/shadow agents (gated preview), threats (gated preview).
**Original use cases:** design review (architecture docs vs best practices),
code review (PRs), **on-demand pentest**.

**How it works:**
- "Specialized AI agents"; "**agent spaces**" (one per application) configured
  by an admin.
- Starts from the OWASP Top 10 then customizes from the docs and code; an attack
  plan that adapts to responses.
- Multi-step scenarios, business logic, reproducible exploit paths, impact
  analysis, ready-to-apply fixes, fix PRs.
- **Model-agnostic**: several frontier models, each on what it does best.
- Targets: AWS, on-prem, hybrid, other clouds. Auth via static credentials, IAM,
  API keys, Secrets Manager, Lambda (dynamic credentials).
- Data: no training on customer data, KMS encryption, logs in the customer's
  CloudWatch.

**Price:** pentest **$50/task-hour** (billed per second, parallel tasks); 2-month
trial up to 400 task-hours/mo; 3 free revalidations per finding. Code:
$100–200/M lines/mo + $10 per inference unit.
**Customer claims:** test time cut by 90% (HENNGE), hours instead of days
(SmugMug).

---

## Bishop Fox (bishopfox.com)

**What:** a long-standing offensive consultancy (20+ years), now also a managed
service. **Not an autonomous tool**: AI assists the experts.
- **Continuous Security Testing** ("A managed service, not another tool"):
  Attack Surface Discovery, Attack Surface Testing (proof of exploitability),
  Emerging Threat Testing. Framed as **CTEM** (Gartner) delivered as a service.
  Portal, Jira, ServiceNow, API, read-only AI assistant.
- **AI Security**: testing of LLM apps and agents (prompt injection, excessive
  agency…). Integrates OpenAI's "Daybreak Blue/Red" cyber models via the Trusted
  Access for Cyber program.
- Open source: **Sliver** (red-team C2), **AIMap** (discovery of exposed AI
  endpoints).
- Positioning: "AI can generate findings at scale. That isn't the goal." — every
  result is confirmed by a human.
**Claims:** 1,800+ customers, 70% of the Fortune 10.

---

## FlySec (flyseccorp.com)

**Not an AI product.** A Vietnamese team (Ho Chi Minh City) of about ten human
bug hunters, founded in 2020, named FlySec in 2023. Works via HackerOne,
Bugcrowd, Intigriti, Immunefi, Synack, YesWeHack. Claims "1000+ programs with
valid reports" (52 listed). Relevance to us: a reference for the **human
know-how** to encode into agents (race conditions, cache poisoning, leaks via
the Wayback Machine…), and a potential partner / human validator.
