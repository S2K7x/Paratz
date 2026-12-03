# Merge: what we take from each project

Validated principle: **don't reinvent the wheel**. We take the best features,
architectures and logic from existing projects, and assemble / optimize them in
Paratz.

Two ways to "take":
- **Reuse code**: only from **open-source** projects whose license allows it
  (Strix, PentAGI, Shannon, Cairn, the XBOW benchmark…).
- **Take an idea**: for **closed** products (XBOW, Cantina, Aikido, RunSybil…),
  we don't copy code (we don't have access), we reimplement the publicly
  described idea.

---

## 1. License: the constraint that decides everything

| Source | License | Can we put its code in Paratz? |
|---|---|---|
| Strix | Apache-2.0 | Yes (keep notices + NOTICE file) |
| PentAGI | MIT (+ separately-licensed cloud/enterprise parts) | Yes for the MIT part |
| Shannon | **AGPL-3.0** | Yes **only if Paratz is AGPL-3.0** (or GPL-3.0) |
| Cairn | AGPL-3.0 (personal/educational; commercial on request) | Same condition as Shannon, to verify |
| XBOW benchmark | Apache-2.0 | Yes |
| CAI | To verify | — |

**Recommendation: publish Paratz under AGPL-3.0.**
- It is the only option that legally combines Apache code (Strix), MIT (PentAGI)
  **and** AGPL (Shannon). Permissive → copyleft works; the reverse does not.
- The AGPL requires anyone offering a modified fork **as an online service** to
  publish their code: this prevents a company from taking Paratz and making a
  closed SaaS of it.
- Reused files keep their original license and copyright notices (`NOTICE` /
  `THIRD_PARTY.md`).

**⚠️ "Non-commercial":** no official (OSI) open-source license forbids
commercial use. To actually *forbid* others from selling Paratz we'd need a
"source-available" license (e.g. PolyForm Noncommercial). But that would be
**incompatible** with Shannon's AGPL code (the AGPL forbids adding
restrictions). → Our reading: "we don't commercialize it" + AGPL = the right
compromise. Confirmed (see `DECISIONS.md`).

*Not legal advice.*

---

## 2. Merge matrix

### Architecture and orchestration
| Feature | Source | How we take it |
|---|---|---|
| Persistent coordinator + ephemeral agents with fresh context, one objective each | XBOW | Idea → core of our orchestrator |
| Breaking an attack into **verifiable** steps one by one | XBOW | Idea → each "mission" = a sequence of steps with verification |
| Consensus (≥ N agents before declaring an area covered) | XBOW | Idea, N configurable |
| Hierarchy of specialists per domain (auth, business logic, injection…) + per-sub-area coverage map | RunSybil | Idea |
| Graph of agents sharing discoveries and chaining vulnerabilities | Strix | Code + idea |
| Blackboard of **confirmed facts / intents to explore** | Cairn | Idea (code if AGPL OK) |
| Anti-loop mentor, step planning, hard tool-call limits | PentAGI | Code (MIT) |
| **Per-task** model routing + internal model benchmark | XBOW, AWS, Tenzai | Idea; via LiteLLM |
| No imposed model, local possible (Ollama/vLLM) | Strix, PentAGI, Shannon | Code |

### Context and mapping
| Feature | Source | |
|---|---|---|
| **Code + live app** pipeline with reconciliation of the two candidate streams | Shannon | Code (AGPL) |
| Threat model generated then **human-editable** before the scan | Cantina | Idea |
| Inputs: URL, repo, OpenAPI, Postman, credentials | Strix, XBOW | Code (Strix) |
| Advanced auth: TOTP, magic link, email OTP, SSO, test-account creation, remembering auth patterns | RunSybil, Shannon | Idea + Shannon code |
| Business-flow knowledge pages, compounding knowledge, incremental runs on the diff | Tenzai, Strix | Idea |
| Vector memory + knowledge graph | PentAGI (pgvector, Graphiti) | Code (MIT) |

### Tools wired to agents
| Tool | Source |
|---|---|
| Caido HTTP proxy, Playwright browser, Python PoC runtime, Nuclei, recon | Strix |
| nmap, sqlmap, Metasploit, exploit search (Sploitus), isolated scraper | PentAGI |
| Tools exposed via **MCP** | HexStrike, Strix, Horizon3 |
| An agent gets only its mission's tools | XBOW |

### Validation (priority #1)
| Feature | Source |
|---|---|
| "No exploit, no report": every undemonstrated candidate dropped | Shannon (code) |
| **Deterministic** validators per vulnerability class; uncovered classes labeled "preview" | XBOW (idea) |
| Multi-stage validation: critique → reproducibility on a clean session → FP triage → dedup | RunSybil (idea) |
| IDOR proven with 2 accounts, reproduced N times | BugBunny, XBOW |
| Confidence score, states (verified / unverified / false positive…) | Cantina |
| Benchmarks: XBOW (104, Apache), BountyBench, CyberGym | — |

### Security and guardrails
| Feature | Source |
|---|---|
| **Safety judge** before each action + anti-destruction **command checker** | XBOW |
| Impact levels (off / moderate / deep), rate limits, testing windows, protected URLs | XBOW, BugBunny |
| Pause before escalation / chaining, human approval | Parameter, Aikido |
| Pre-flight checks, **panic button** | Aikido |
| Per-action autonomy policies (read-only by default) | Cantina |
| Review the test plan before execution | RunSybil |
| Scope enforced **at the network level** | Tenzai |
| Ephemeral container, read-only repo, no host Docker socket | Shannon, PentAGI, Aikido |
| Full decision log (reasoning, assumptions, evidence) | XBOW, Tenzai |
| Headers to tag our traffic | XBOW |

### Remediation and follow-up
| Feature | Source |
|---|---|
| Re-test by **replaying the original PoC** against the fix PR | Cantina, RunSybil |
| "Fix with AI": a prompt for Claude Code / Codex / Cursor + an MCP server exposing findings | RunSybil |
| **Systemic** fixes (one fix that removes many paths) | Horizon3 |
| WAF rule as an immediate mitigation | Tenzai |
| Reports: technical, executive, auditor (SOC 2 / ISO 27001), SARIF | Aikido, Parameter, Shannon |

### Integration and operations
| Feature | Source |
|---|---|
| Headless CLI (exit code ≠ 0 if vuln), GitHub Action on PR scoped to the diff | Strix, Shannon |
| SARIF to GitHub code scanning, severity gate on exploited findings only | Shannon |
| Skills for Claude Code / Cursor / Codex | Strix |
| Interactive installer, Docker Compose | PentAGI |
| LLM observability (Langfuse, OpenTelemetry) | PentAGI |
| Internal Docker/OVA runner to test an internal network | Horizon3 (later) |
| Decoys / tripwires | Horizon3 (out of initial scope) |

---

## 3. Possible starting base (decided)

| Option | + | − |
|---|---|---|
| **Start from Strix** (Python, Apache, the most popular) and graft the rest | Community, tools already integrated, multi-target | Validation less strict than Shannon |
| **Start from Shannon** (TypeScript, AGPL) | The most rigorous validation pipeline, CI/SARIF | Web only, 5 classes, external contributions not accepted upstream |
| **Start from PentAGI** (Go, MIT) | Memory, UI, observability, network | No validation gate, heavy stack |
| **New skeleton** importing modules from all three | Clean architecture (XBOW coordinator) | More work, a mix of languages to manage |

Decision (see ADR-0001): **new Python skeleton** (the language of Strix and the
security ecosystem), XBOW-style coordinator/worker architecture, a Shannon-style
validation gate (reimplemented or ported), tools and sandbox reused from Strix,
memory and supervision inspired by PentAGI.
