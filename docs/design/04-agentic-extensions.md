# Design: agentic extensions — tools, providers, skills, MCP

- Status: **Proposal** (design recorded; provider expansion partly built)
- Date: 2026-12-14
- Related: ADR-0004 (model-agnostic), ADR-0007 (routing), ADR-0008 (MCP surface),
  `research/09-artex.md`, `docs/architecture.md`

This doc turns five requested capabilities into a concrete, safety-gated design
for Paratz, drawing on the ARTEX study (`research/09-artex.md`) and the existing
open-source landscape (Strix, Shannon, PentAGI — `research/02-open-source.md`).

## The one rule that governs all five

Every capability below is an **input of ideas or reach**, never a new path to a
reported finding and never a way around scope. The invariants from ADR-0008 hold
for all of them:

1. **Scope is enforced in code, below every interface** (`Scope.authorize`). A
   tool, an MCP server, a skill, or a model can *propose* a target; only the RoE
   on disk can *authorize* one. No tool argument, model output, or MCP response
   widens scope, authorization, or impact level.
2. **Prove-before-report is untouched.** New tools and models widen *where we
   look* and *what we try*; a deterministic validator still proves every finding.
   A nuclei hit or a model's claim is a **lead**, not a finding.
3. **Everything is audited**, including which tool/skill/MCP/model produced each
   action, and who approved any escalation.
4. **Offline-first survives.** Each feature is an optional extra; with nothing
   configured, Paratz still runs the offline stub with no network and no keys.

The rest of this doc is organized so the **backbone** (a gated tool-using
worker) comes first, because tools, skills and MCP all plug into it.

---

## 1. Backbone — a generic tool-using worker + attack graph

Today's workers (`agents/sqli.py`, `xss.py`, `idor.py`) are hard-coded per vuln
class and deterministically driven. That is great for precision but does not
scale to recon, content discovery, or breadth scanning. ARTEX's answer (and
Strix's "graph of agents") is a **generic worker that executes an intent by
calling tools**, with the coordinator replanning from results.

### 1.1 Attack graph (borrow ARTEX's dual graph)

Introduce an explicit state model, replacing the ad-hoc `endpoints`/`findings`
lists on `RunResult`:

- **Asset graph** (per run, could later be shared): `host / service / app /
  endpoint / parameter`, each carrying scope status.
- **Exploration graph**: `goal → intent → fact → finding`, with typed edges
  (`spawns`, `derived_from`, `yields`, `proves`). A `finding` node exists only
  with a `proves` edge from a validator result.

New module `src/paratz/graph.py` (pure data + JSON persistence, stdlib only). The
coordinator reads/writes it; the UI "Live run" screen already follows the audit
log and can render coverage from the graph. This makes chaining, dedup
(`consensus.py` already does some), and coverage reporting first-class.

### 1.2 Tool interface

New package `src/paratz/tools/` with a small, typed registry:

```python
@dataclass(frozen=True)
class ToolSpec:
    name: str                       # "nmap", "nuclei", "http_fetch", ...
    kind: str                       # "command" | "http" | "mcp" | "builtin"
    summary: str                    # shown to the model (progressive disclosure)
    requires: tuple[str, ...] = ()  # binaries/keys that must exist to enable it
    impact: str = "recon"           # "recon" | "active" | "exploit" — gates it
    egress: bool = True             # does it leave the sandbox? (→ scope filter)

class Tool(abc.ABC):
    spec: ToolSpec
    @abc.abstractmethod
    def run(self, ctx: AgentContext, **kwargs) -> ToolResult: ...
```

`ToolResult` carries stdout/stderr/structured output **plus provenance** (tool
name, exact argv/URL, duration) for the audit log and evidence binding. The
worker's LLM call advertises only the `summary` of **enabled** tools (ones whose
`requires` are satisfied and whose `impact` ≤ the RoE impact level). The worker
proposes a tool call; the **gates in §6 run before execution**.

### 1.3 Worker loop

A new `agents/explorer.py` (generic) sits beside the class-specific agents:

```
intent ─▶ worker: pick tool ─▶ [gate: scope + impact + command check]
          ▲                               │
          └──── replan (coordinator) ◀── record fact/lead ──┘
```

Leads that look like a known vuln class are **handed to the existing proven
workers** (sqli/xss/idor) rather than judged by the model — so the validator
stays the only road to a finding. This keeps v0.2–v0.4's guarantees intact while
adding ARTEX-style breadth.

> Build order: ship §6 (gates) **before** §1.3 can shell out. A tool-using
> worker without the command checker and untrusted-output boundary is exactly
> the ARTEX failure mode.

---

## 2. External tools (nuclei, nmap, recon) + OSINT APIs (Shodan/FOFA)

The user's ask: give the AI the top offensive tools, plus Shodan/FOFA via API
key. These become `Tool` implementations in `src/paratz/tools/`.

### 2.1 Tool catalog (what to integrate, by phase)

Grounded in the 2026 open-source tooling landscape and ARTEX's own image:

| Phase | Tool | `impact` | Notes |
|---|---|---|---|
| Passive recon | **subfinder** (ProjectDiscovery) | recon | subdomain enumeration (breadth) |
| Passive recon | **Shodan** / **FOFA** / **Censys** (API) | recon | **no packets to target**; needs API key (§2.2) |
| Liveness | **httpx** (ProjectDiscovery) | recon | which hosts/ports are live (triage) |
| Port/service | **nmap** / **naabu** | active | service + version; **noise-governed** |
| Content disc. | **katana** (crawl), **ffuf** (fuzz) | active | feeds the asset graph / injection points |
| Breadth vuln | **nuclei** (ProjectDiscovery) | active | 3000+ templates; **leads, not findings** |
| Targeted | **dalfox** (XSS), **sqlmap** | exploit | only at exploit impact + per-finding; still re-proven by our validator |

Principle: ProjectDiscovery's chain (`subfinder → httpx → katana → nuclei`) is
the de-facto agent-friendly pipeline (clean stdin/stdout, `-json` output). Wrap
each with a parser that emits **graph facts**, not prose.

**nuclei specifically**: run with `-json`, parse each hit into a `lead` node.
A lead of class `sqli`/`xss`/… is routed to the matching proven worker for
deterministic confirmation before it can become a reported finding. Templates
are pinned (a `requires` on a vetted template dir) — never auto-pull-and-run
arbitrary community templates inside scope without review.

### 2.2 API-key tools (Shodan, FOFA, …)

Same secret model as LLM keys (ADR-0007): **keys read from the environment at
call time, never stored in config.** A tool declares the env var it needs:

```json
// paratz.tools.json  (optional; absent = only always-safe builtins)
{
  "shodan": { "enabled": true, "api_key_env": "SHODAN_API_KEY" },
  "fofa":   { "enabled": true, "api_key_env": "FOFA_KEY_ENV" },
  "nuclei": { "enabled": true, "templates": "./nuclei-templates", "impact_max": "active" },
  "nmap":   { "enabled": true }
}
```

`paratz doctor` reports which tools are **available** (binary on PATH / key in
env) vs **enabled**, exactly as it already does for models and Ollama. Shodan/
FOFA are `recon`/no-egress-to-target, so they're usable even at low impact — but
their *results* still can't push the scan off-scope (a Shodan-discovered host is
a candidate the user must add to the RoE, never an auto-authorized target).

### 2.3 Installation

Mirror ARTEX's "tools in the image" but **opt-in**: a documented
`paratz.tools.json` + a helper (`paratz tools --install`, later) that fetches
pinned versions into the sandbox image, never the host. Until the Docker sandbox
lands (roadmap, required before 1.0), tools run via the `Sandbox` interface
(currently `noop`) so there is one choke point for egress = scope.

---

## 3. More model providers (DeepSeek, z.ai, OpenRouter, DeepInfra, Groq, …)

**Status: partly built this session.** Because the LLM layer is already
LiteLLM-backed (ADR-0004/0007), "add all the big providers" is mostly key-env
inference + docs, not new code.

### 3.1 Done now

`src/paratz/llm/config.py` `_KEY_ENV_BY_PREFIX` now auto-detects:
`anthropic`, `openai`, `gemini`, `vertex_ai`, `xai`, `mistral`, `cohere`,
`openrouter`, `deepseek`, `groq`, `deepinfra`, `together_ai`, `fireworks_ai`,
`cerebras`, `perplexity`, `zai` (Z.ai/Zhipu GLM), `bigmodel`. Each maps to the
env var LiteLLM reads. Covered by `tests/test_llm_routing.py`.

So "power up with DeepSeek / Groq / Z.ai" is now one line:

```bash
export DEEPSEEK_API_KEY=...   # or GROQ_API_KEY, ZAI_API_KEY, OPENROUTER_API_KEY…
export PARATZ_COORDINATOR_MODEL=deepseek/deepseek-reasoner
export PARATZ_WORKER_MODEL=groq/llama-3.3-70b-versatile
```

### 3.2 Any OpenAI-compatible endpoint (no built-in prefix needed)

For a provider not in the table (a new relay, a self-hosted gateway, z.ai's
coding endpoint), the generic path already works:

```json
{ "model": "openai/<name>", "api_base": "https://host/v1", "api_key_env": "MY_KEY" }
```

### 3.3 Proposed next (small)

- **Ordered failover** (ARTEX "profiles"): let a role list several specs; on a
  provider error, try the next. A `FailoverProvider` wrapping N sub-providers;
  pure plumbing, offline-testable with stubs.
- **Per-role worker rotation** (optional): alternate worker intents across two
  specs for resilience/diversity. Off by default.
- Extend `paratz models` / `init-models` to show and template these providers.
- Doc page: "choosing models" with the Strix finding that **GLM (Z.ai)** is a
  strong, low-cost head; our default stays local Qwen, hosted is an upgrade.

---

## 4. User-defined skills

The user's ask: let users author their own skills for the AI. Adopt the
**Anthropic Agent Skills** shape (a `SKILL.md` folder with YAML frontmatter and
progressive disclosure) because it is a small, well-understood standard and
Paratz already has the same idea internally (`src/paratz/knowledge/` methodology
briefs). Skills are the **user-extensible** version of `knowledge/`.

### 4.1 Format

```
skills/
  my-graphql-authz/
    SKILL.md          # required: name + description frontmatter, then body
    references/       # optional: extra docs loaded on demand
    scripts/          # optional: helper scripts (run only via the gated toolset)
```

```markdown
---
name: graphql-authz-probe
description: >
  How to probe a GraphQL endpoint for broken object/field authorization.
  Use when the target exposes /graphql and two accounts are available.
impact: active        # Paratz extension: caps what the skill may drive
---
# GraphQL authorization probing
<playbook body: methodology, what to look for, which proven worker confirms it>
```

### 4.2 Loading (progressive disclosure)

At startup Paratz loads only each skill's `name` + `description` (cheap
metadata). When the coordinator judges a skill relevant to the current
goal/intent, it loads the body into that worker's context. `references/` load
only if the body points to them. This mirrors Claude's loader and keeps context
small.

### 4.3 Safety

- A skill is **context, not authority** — identical to the `knowledge/` rule. It
  can shape *what the model proposes*; it cannot authorize a target, relax the
  validator, or run a command directly. Any `scripts/` it bundles execute **only
  through the gated toolset** (§6), never by the model shelling out freely.
- Skills declare an `impact` ceiling; a skill can never drive above the RoE
  impact level.
- Skills are **untrusted input**: their text is wrapped in the untrusted-output
  boundary (§6.2) when shown to the model, so a malicious skill can't
  prompt-inject the coordinator into going off-scope (defense-in-depth; scope is
  still enforced in code regardless).
- `paratz skills` lists discovered skills and their availability, like `models`.

New module: `src/paratz/skills.py` (discovery + metadata parse, stdlib + a tiny
frontmatter reader). Ship 2–3 first-party skills as examples, built from our own
`knowledge/` briefs.

---

## 5. MCP — Paratz as client *and* as server

Two independent directions. ADR-0008 already covers the **server** side; the
user's ask adds the **client** side ("AI can use MCPs") and "create our own MCP".

### 5.1 Paratz as an MCP **client** (AI uses external MCP tools) — new

An MCP server is just another source of `Tool`s (§1.2). Add an `MCPTool` adapter
and a config:

```json
// paratz.mcp.json  (optional)
{
  "servers": [
    { "name": "my-recon", "transport": "http", "url": "https://host/mcp",
      "auth_env": "MY_MCP_TOKEN", "impact": "recon" },
    { "name": "local-fs", "transport": "stdio", "command": "uvx some-mcp" }
  ]
}
```

Implementation: use the official **`mcp` Python SDK** (client side) behind the
optional `[mcp]` extra, imported lazily (same pattern as LiteLLM) so the core
stays dependency-free and offline. At startup Paratz lists each server's tools
and registers them as `Tool`s with a declared `impact` and `egress=True`.

**Non-negotiables for MCP-as-client** (this is where ARTEX is loosest):
- Every MCP tool call passes the **same gates** as a native tool: scope check,
  impact ceiling, command checker (for anything that executes), and the
  untrusted-output boundary on **every MCP response** (MCP tool output is
  remote, untrusted data — never instructions).
- MCP tokens read from env, never stored. Egress from MCP tools is subject to
  the scope filter like any other.
- An MCP server can offer a tool; it can **never** authorize a target or raise
  impact. The tool catalog is capability; the RoE is authority.

### 5.2 Paratz as an MCP **server** (drive Paratz from Claude) — ADR-0008

Already designed in ADR-0008 (read-mostly, scope below the boundary, audited,
off-by-default, separate `[mcp]` extra). Build after routing stabilizes. The
server **wraps the CLI/coordinator**; it is a thin adapter, not a second brain.
Tools exposed: `list_runs`, `get_findings`, `get_poc`, and a `scan` that still
requires a valid RoE on disk. Nothing destructive or scope-changing is exposed.

### 5.3 "Create our own MCP"

Two senses, both supported by the above:
- **Expose Paratz's capabilities as an MCP server** → §5.2 (ADR-0008). This is
  "our own MCP server" for others/Claude to call.
- **Author a custom MCP server for a bespoke tool** (e.g. a company's internal
  scanner) and point `paratz.mcp.json` at it → §5.1. Document a minimal example
  server (Python `mcp` SDK, ~30 lines) in `docs/` so users can wrap any internal
  tool as an MCP and have Paratz consume it under the gates.

Keep client and server **decoupled** (ADR-0008): routing is *who thinks inside a
run*; MCP-client is *what tools a run can reach*; MCP-server is *who starts a
run*. Bundling them would entangle the offline guarantee with a network surface.

---

## 6. Cross-cutting safety (build these first)

These are the brakes ARTEX makes optional and Paratz makes mandatory. They gate
**all** of §1–§5 and most are prerequisites, not follow-ups.

### 6.1 Command checker (interception gate)

Copy ARTEX's **argv-prefix** semantics for the required-before-1.0 command
checker: a rule is a JSON array of 1–8 tokens matching a **single simple
command's** parsed prefix; **no** pipes, lists, redirections, subshells,
substitutions, or wrapper programs match; flags are ignored by construction.
Record the decider (`human/rule/model/system`). Default policy: an allowlist of
known-safe recon tools auto-approved at `recon` impact; everything else prompts
or is denied. New module `src/paratz/sandbox/command_check.py`.

### 6.2 Untrusted-output boundary

Wrap **all** tool/MCP/skill/HTTP-body output shown to a model in nonce-tagged
markers so the model treats it as data, not instructions. Default **on**, and
(unlike ARTEX) not disable-able on the offensive paths. New helper in
`src/paratz/llm/` applied by `AgentContext.ask` when a message carries tool
output.

### 6.3 Noise governor

Per-host req/s caps with jitter and 429/503 backoff honouring `Retry-After`;
profiles `quiet/balanced/aggressive`. Applies to Paratz HTTP, proxied commands,
and MCP egress. Even "best-effort" (ARTEX's words) it limits blast radius and is
polite to authorized targets.

### 6.4 Budgets

Per-run and per-worker token/turn caps with a forced wrap-up near the limit.
Cheap, and it caps both cost and runaway agent loops.

### 6.5 Sandbox + egress = scope

The roadmap's Docker sandbox (ephemeral, egress filtered to scope, no host
socket, repo read-only) is the enclosure all tools run inside. Until it lands,
the `Sandbox` interface is the single choke point; `noop` today, real later.

---

## 7. Recommended sequencing

Each slice is independently shippable and keeps every invariant green.

1. **Providers** (§3) — *mostly done*; add failover, extend `models`/docs. Lowest
   risk, immediate user value.
2. **Safety primitives** (§6.1–6.4) — command checker, untrusted boundary, noise
   governor, budgets. **Prerequisite** for everything that shells out.
3. **Tool interface + attack graph** (§1) — the backbone, with 2–3 read-only
   recon tools (httpx, Shodan) as the first `Tool`s (no exploit risk).
4. **Tool catalog** (§2) — nmap/katana/ffuf, then nuclei (leads → proven
   workers), then the exploit-impact tools behind per-finding gating.
5. **Skills** (§4) — small, high user value, low risk (context only).
6. **MCP client** (§5.1) — once the tool interface + gates exist, MCP tools are
   just another gated source.
7. **MCP server** (§5.2 / ADR-0008) — last, after routing + tools stabilize.

The throughline: Paratz gains ARTEX's **reach** (tools, providers, MCP, skills)
while keeping the brakes ARTEX left optional **on and in code** — deterministic
proof, scope below every interface, gated escalation, offline-first.
