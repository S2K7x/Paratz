# Open-source projects

Read on 2026-12-03. GitHub stars at time of reading.

| | Strix | PentAGI | Shannon |
|---|---|---|---|
| License | Apache-2.0 | MIT (+ cloud/enterprise licensed) | **AGPL-3.0** (commercial license available) |
| Stars | ~78.9k | ~35.6k | ~52.6k |
| Language | Python | Go + React/TS | TypeScript / Node 22 |
| Target | Code, apps, APIs, domains, IPs | General pentest (network + web) | Web apps / APIs, **white box** |
| Validation | Working PoC required | Methodology guidance only | Strict "no exploit, no report" gate |
| Memory | Not documented | pgvector + Graphiti/Neo4j (optional) | Not documented |
| CI | GitHub Action | No | GitHub Action + GitLab CI, SARIF |

---

## Strix (github.com/usestrix/strix, strix.ai)

- **Architecture:** a "Graph of Agents" — specialist agents (recon,
  exploitation, post-exploitation) that share discoveries and chain
  vulnerabilities, in parallel.
- **LLM:** any provider via a LiteLLM-style string (`STRIX_LLM`): OpenAI,
  Anthropic, Google, Bedrock, Azure, DeepSeek, Kimi, OpenRouter, local (Ollama,
  LM Studio). Sign-in with a ChatGPT subscription possible. **Recommended model:
  GLM-5.3 (Z.ai)**.
- **Sandbox:** Docker required (sandbox image pulled on first run). Results in
  `strix_runs/`.
- **Tools:** **Caido** HTTP proxy, automated browser (Playwright), shell, Python
  runtime to write PoCs, recon/OSINT, SAST+DAST, CVSS/OWASP knowledge base,
  **Nuclei**. MCP servers attachable.
- **Inputs:** local directory, GitHub repo, URL, OpenAPI/Swagger, Postman
  collections, credentials (grey box).
- **CI:** headless mode `-n` (exit code ≠ 0 if vuln); example GitHub Action on
  PR in `--scan-mode quick` scoped to changed files.
- **Skills** installable for Claude Code / Cursor / Codex
  (`npx skills add usestrix/strix`).
- **Commercial:** free OSS; Pro $29/dev/mo (50 PR reviews included, $1 after);
  "rightsized" pentest $100–400; Enterprise (VPC/on-prem, BYOK, SSO).
- Caveat: writable mount of the local directory (risk noted by a comparison).

## PentAGI (github.com/vxcontrol/pentagi)

- **What:** a **self-hosted** multi-agent system; the user describes a target
  and goal, the agents plan and run 20+ tools (**nmap, Metasploit, sqlmap**…) in
  a Docker sandbox.
- **Stack:** Go backend (REST + GraphQL), React/TS frontend, **PostgreSQL +
  pgvector**, Redis, async task queue, optional Graphiti/Neo4j.
- **Agent roles:** generator, refiner, adviser (mentor/planner), coder,
  installer, pentester, searcher, enricher, reflector, memorist, reporter,
  planner…
- **Memory:** long-term (vectors), working, episodic, knowledge base, chain
  summarization for context.
- **Supervision (beta):** execution monitoring (a mentor intervenes on loops) +
  task planning (3–7 steps); claimed "2× quality" but 2–3× tokens/time. Hard
  tool-call limits (100 / 20).
- **Sandbox:** isolated Docker containers; in production, a separate worker node
  with Docker-in-Docker over TLS. The README **warns** that mounting the Docker
  socket grants host access. A scraper container = isolated browser.
- **Web search:** DuckDuckGo, Google CSE, Tavily, Firecrawl, Perplexity,
  **Sploitus**, SearXNG.
- **LLM:** 10+ providers (OpenAI, Anthropic, Gemini, Bedrock, Ollama, DeepSeek,
  GLM, Kimi, Qwen, Mistral, Grok, vLLM…).
- **Observability:** Langfuse, OpenTelemetry, Grafana, VictoriaMetrics, Jaeger,
  Loki.
- **Reports:** web, Markdown, PDF.
- **Limits:** no strict PoC validation gate; no CI/repo integration.
- ⚠️ Google GTIG/Mandiant (2026-10-30, cited via Stingrai) observed PentAGI used
  in **real intrusions** — a reminder of the dual-use nature.

## Shannon (github.com/KeygraphHQ/shannon) — Keygraph

*The shannon-ai.com/pentest-ai page returned HTTP 403; details taken from the
GitHub README.*

- **What:** an autonomous AI pentester for web apps and APIs that **reads the
  source code** then attacks the running app. Motto: **"No exploit, no
  report."**
- **6-stage pipeline:**
  1. Recon + vulnerability analysis on the live app, tied to the code (Injection,
     XSS, SSRF, Authn, Authz agents)
  2. Agentic code analysis (architecture, trust boundaries, data flows)
  3. **Reconciliation**: merge/dedup the two candidate streams → exploitation
     queue
  4. Exploitation agents (real PoCs)
  5. **Validation**: every candidate not demonstrated is dropped
  6. Report: PDF / Markdown / JSON / **SARIF 2.1.0**
- **Sandbox:** ephemeral Docker container per scan, repo mounted **read-only**,
  resumable workspaces.
- **LLM:** Anthropic, OpenAI, Bedrock, + any provider via the "Pi" harness, local
  (Ollama, vLLM). Note: xAI unsupported (models refusing cyber tasks);
  Anthropic/OpenAI have cyber safeguards that can interrupt a scan.
- **Tools:** browser automation (Playwright CLI), CLI tools.
- **Deliberately narrow scope:** 5 classes (authn, authz, injection, XSS, SSRF);
  no dependency/config findings.
- **Authenticated testing:** login, TOTP, email auth, rules of engagement.
- **CI:** GitHub Action (`fail-on-severity`, SARIF upload to code scanning),
  GitLab CI component. The severity gate counts only `status: exploited`
  findings.
- **Duration:** ~1–1.5h per full run. "Do not run against production."
- **Commercial:** Pro $50/dev/mo (black box, SCA, secrets, fix PRs, Jira, SSO);
  Enterprise self-hosted/air-gapped; free for nonprofits and startups ≤ 20 devs.
- **Benchmark (self-reported):** 96.15% (100/104) on a hint-free white-box
  variant of the XBOW benchmark (not comparable to XBOW's ~85% black box).

---

## Other OSS projects spotted (not deep-dived)

- **PentestGPT** (GreyDGL) — interactive assistant, human in the loop, good for
  CTF / learning.
- **CAI** (aliasrobotics) — a framework to build cyber agents, 300+ model
  backends, Phoenix tracing, the CAIBench meta-benchmark.
- **Cairn** (oritera) — a goal-directed search engine over a **blackboard** of
  facts/intents; workers are Claude Code / Codex / Pi; 54/54 at the Tencent
  Cloud hackathon.
- **HexStrike AI** — an **MCP** server exposing 150+ security tools (plumbing,
  not an agent).
- **VulnBot** — planner/executor with a Penetration Task Graph.
- **CHECKMATE** — the LLM writes **PDDL** for a classical planner (+20% vs native
  agent).
- **D-CIPHER** — a swarm with an auto-prompter that rewrites other agents'
  instructions.
- **VulnHuntr** — traces call chains input → output (reachability).
- **Big Sleep** (Google) — verification under a debugger + AddressSanitizer,
  "make verification perfect" principle.
- Others: Zen-AI-Pentest, BlacksmithAI, Pentest Swarm AI, AutoPentest-AI, Raptor,
  HackSynth, hackingBuddyGPT, NeuroSploit…
- March 2026 census: ~70 open-source offensive agents.
