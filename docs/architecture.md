# Architecture

This is the target design. v0.2 implements the spine (coordinator, ephemeral
workers, scope, an HTTP tool, a deterministic validator, reporting) with the
SQL-injection class wired end to end; later versions fill in the rest.
Rationale and sources are in `research/03-architecture-and-techniques.md` and
`research/08-project-merge.md`.

## Shape

```
          rules of engagement (scope, impact, authorization)
                              │
                     ┌────────▼─────────┐
                     │   Coordinator    │  persistent; holds the global view,
                     │  (decision loop) │  prioritizes, dispatches, de-dups,
                     └───┬─────────┬────┘  requires consensus (XBOW-style)
         dispatch │     │         │     │ debrief (deterministic)
                  ▼     ▼         ▼     ▼
             short-lived worker agents (one objective each, fresh context)
             recon/map │ exploit:IDOR │ exploit:SQLi │ exploit:XSS │ ...
                  │           │            │             │
                  ▼           ▼            ▼             ▼
                    Tools (in the Sandbox): HTTP proxy, headless
                    browser, HTTP client, PoC runtime — via MCP
                              │
                   ┌──────────▼───────────┐
                   │  Validators (per class)  deterministic proof:
                   │  OOB canary, A/B accounts, known-value extraction
                   └──────────┬───────────┘
                              ▼
            Findings (only EXPLOITED are reported) → Report + SARIF
                              │
                         Audit log (every decision/action)
```

## Components (map to the code in `src/paratz/`)

- **Coordinator** (`coordinator.py`): persistent orchestrator. Authorizes the
  target, maps the surface, spawns one ephemeral worker per injection point (and
  per consensus run), runs each detection stage through consensus, de-dups, and
  collects proven findings.
- **Consensus and de-dup** (`consensus.py`): consensus runs a detection
  `consensus_runs` times (RoE; default 1 = no-op) and keeps a finding only on a
  quorum, yielding `confidence = agreements / runs`; de-dup merges findings that
  share a signature into one (e.g. both directions of one IDOR endpoint),
  recording `occurrences`. Neither can create a finding — both only filter or
  merge findings a deterministic validator already proved.
- **Worker agents** (`agents/`): short-lived, single objective, fresh context,
  retired after the mission — so bad assumptions don't accumulate (XBOW).
  `MapperAgent` (surface), `SqliAgent` (one injection point).
- **HTTP client** (`http.py`): the tool workers use to reach a target. The live
  client tags its traffic and honours the RoE rate limit; an in-process client
  lets the suite drive a worker against a fixture with no sockets.
- **API specification import** (`openapi.py`, v0.5): turns a local OpenAPI /
  Swagger file into `DeclaredPoint`s on the `CrawlResult`, so declared inputs
  follow the same path as crawled ones (plan, coordinator, validators). It sends
  nothing, and the spec cannot choose the host.
- **White-box** (v0.7): `source.py` reads the routes of a local Flask source tree
  with `ast`, without importing or running it, and notes whatever it cannot read
  for certain. `whitebox.py` compares them with the crawl and the specifications
  and adds only unknown inputs, as `DeclaredPoint`s, using a live URL of the route
  as the baseline if there is one. The source is a hint about where to look; the
  validators still prove every finding live. `guards.py` reads which check protects
  a route and whether a `GET` appears to change data. `GET` routes become
  `SourcePage`s; `access.py` adds those an access rule covers to the authorization
  matrix, unless they are held back. A recognised check never stops a test (it may be
  the wrong one), and a missing one is only a suggestion.
- **Authorization matrix** (`access.py`, v0.5): turns account roles and the RoE's
  `access_rules` into (page, role) checks for `AccessAgent` / `AccessValidator`,
  and drops IDOR probes the declared policy allows. A rule with a
  `restricted_text` also tests `anonymous`, a request without credentials
  (`AnonymousAccessValidator`, CWE-306). The operator states what is
  *intended*; the validator establishes what the application *does*. Paratz never
  infers the intended policy.
- **IDOR on discovered query parameters** (v0.5): a page number and an object
  reference behave alike, so the probe carries the victim account's declared
  `private_text` and `IdorValidator` requires it in the reply. Without one the
  parameter is reported as not tested.
- **Mass assignment** (`massassign.py`, v0.5): the only stage that changes data.
  `mass_plan` turns the RoE's `mass_assignment` entries into probes, only with
  `allow_destructive`. `MassAssignmentValidator` writes one field of the account's
  own object, proves the change by a separate read and restores it. It runs last
  and once. See ADR-0009.
- **GraphQL** (`graphql.py`, `graphql_plan.py`, v0.5): the first reads a schema
  (untrusted input: only plain GraphQL names survive) and builds `query`
  operations; the second turns it and the RoE's `graphql` entries into probes.
  Object probes reuse `IdorValidator` through `GraphqlSpec`, a `RequestSpec` that
  compares the data of a reply, because a refusal is an HTTP 200.
  `GraphqlFieldValidator` compares a restricted field per object between roles.
- **Validators** (`validators/`): deterministic, non-LLM experiments that
  confirm a candidate is really exploitable — the core trust mechanism.
  `SqliValidator` uses a reproducible boolean-based differential oracle.
- **Sandbox** (`sandbox/`): isolated execution for tools. Target: ephemeral
  Docker container, repo mounted read-only, no host Docker socket, egress
  filtered to scope. v0.1: `NoopSandbox` (runs nothing).
- **LLM provider** (`llm/`): model-agnostic interface with **per-task routing**
  (ADR-0007). A `RoutingProvider` sends each task role to its own model — a
  strong model such as Claude as the *head* (coordinator), cheaper local models
  as the *workers* — resolving exact role → family → default. A LiteLLM-backed
  provider (lazy-imported) reaches any model; keys come from the environment, not
  the config. The default is the offline `StubProvider`, so the core still runs
  with no API key. See `llm/config.py` (`build_provider`).
- **Scope / RoE** (`scope.py`, `roe.py`): deny-by-default authorization enforced
  in code.
- **GitHub Action** (`action.yml`, `ci.py`, v0.6): a thin composite action; the
  logic is Python so the suite can test it. The scan step always succeeds, the
  SARIF upload follows, and the last step fails the job. Only a completed scan that
  tested something is uploaded, because code scanning closes unlisted alerts.
- **Fix re-test** (`proofs.py`, `retest.py`, v0.6): a finding carries `replay`
  steps, plain data that says how to repeat its experiment. `proofs.json` stores
  them without sessions, private texts or payloads. `Retester` rebuilds each probe
  from the current RoE and runs the original worker, so *still there* is proven as
  usual. *Fixed* needs a positive control per class; otherwise it raises
  `Undecided`, which the run counts as an error. The coordinator replays only what
  the scan did not prove itself, and proofs that change data last.
- **Findings / SARIF / report / audit** (`findings.py`, `sarif.py`,
  `report.py`, `audit.py`).

## Key principles

1. **Prove before report.** Only `Status.EXPLOITED` findings are reported.
2. **Break work into verifiable steps**, each checked (XBOW).
3. **Deterministic validation**, not an LLM, confirms exploitability.
4. **Scope enforced in code**, before any agent acts — not just in a prompt.
5. **Model-agnostic**; local open-weight models must work. A stronger hosted
   model (the "head") is an **optional** upgrade routed per task, never required
   — the core runs offline on the stub.
6. **Everything audited** (the model routing included).

## Model routing: the "head" and the "departments"

The enterprise analogy maps directly onto the components above:

```
   coordinator  = the head of the agency   -> role "coordinator"  (put Claude here, optionally)
   worker:sqli  = the SQLi department       -> role "worker:sqli"
   worker:idor  = the IDOR department       -> role "worker:idor"  (falls back to "worker")
   validators   = QA that signs off         -> deterministic, no model
```

Agents reach the routed model through `ctx.ask(messages, role=...)`, which tags
the call with the agent's role so routing picks the right model. The model
**proposes, code disposes**, two ways so far:

- `MapperAgent` (recon) asks for extra paths, but **every suggestion passes the
  deny-by-default scope check in code** before it is kept — a model can never
  widen scope (principle #4).
- `SqliAgent` asks which injection *context shapes* to try, grounded in a cited
  methodology brief (`knowledge/sqli.py`, from OWASP WSTG / PortSwigger /
  HackTricks / PayloadsAllTheThings). The model only picks a (boundary,
  terminator) shape from a whitelist; **Paratz builds the probe**, always the
  non-destructive `1=1`/`1=2` boolean differential. So the model can prioritize
  real techniques, but cannot emit destructive SQL, and the deterministic oracle
  still does all the proving — the model cannot manufacture a false positive.
- The IDOR stage (in the coordinator) asks which parameters look like *object
  references* worth probing (`knowledge/idor.py`, from OWASP WSTG/BOLA /
  PortSwigger / HackTricks / PayloadsAllTheThings). The model only names
  parameters; **Paratz probes them with the real object ids the authorized
  accounts own** and the cross-account oracle proves any finding. This lets the
  model recover a reference the URL did not expose (e.g. `id`), yet it cannot
  forge a victim id, create a finding, or exclude a real candidate.
- `XssAgent` asks which injection *contexts* to try (`knowledge/xss.py`, from
  OWASP WSTG / PortSwigger / HackTricks / PayloadsAllTheThings). The model only
  names contexts; **Paratz builds the payloads** from fixed templates that call
  only a unique marker, and a `BrowserProbe` proves XSS by **execution** — the
  marker firing in a real headless browser, reproduced with a fresh nonce — not
  by reflection. No model output becomes script.

The XSS stage uses a **headless-browser probe** (`browser/`): the real
`PlaywrightBrowserProbe` for live scans, a deterministic `InProcessBrowserProbe`
stand-in for offline tests, and a `NoopBrowserProbe` default so the stage is
inert until a browser is enabled — mirroring how the sandbox and HTTP client have
real and in-process forms.

The same probe drives the **JS-aware part of the crawl** (v0.4):
`BrowserProbe.render` loads a page that carries a script and reports the links
present after it ran and the XHR/fetch calls it made, which the crawler turns
into ordinary discovered links and forms. The real probe intercepts every
request: anything out of scope is aborted, and any non-`GET`/`HEAD` call is
recorded and aborted, so discovery stays read-only. Offline, a literal-only
script model (`browser/scriptmodel.py`) stands in for the JS engine.

This is the trust split that lets a cheap local model be useful safely: it
widens and orders the search; code bounds it and validators prove it. See
[methodology-sources.md](methodology-sources.md).

The head plans and judges; the departments grind one objective each. Because a
**deterministic validator** proves every finding, a cheap local worker is safe to
use — a weak idea simply fails to prove. Routing is pure config:

- Fully offline (default): nothing set → the deterministic stub, no API key.
- Power up the head: `PARATZ_COORDINATOR_MODEL=anthropic/claude-...` (workers stay
  local/offline).
- Full control: a `paratz.models.json` file mapping each role to a model.

See `paratz models` for the live routing and ADR-0007 for the rationale. Driving
Paratz *from outside* over MCP is a separate, proposed surface (ADR-0008).
