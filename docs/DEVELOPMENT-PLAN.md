# Paratz development plan

Applies the professional lifecycle (see `research/07-development-lifecycle.md`)
to Paratz: an open-source, non-commercial AI pentester built by **merging** the
best existing projects (`research/08-project-merge.md`). No calendar dates;
we advance phase by phase. Each phase has an **exit gate**.

**Positioning (D10):** open-source, local-first, evidence-driven. The niche we
aim to be best at is **authorization and business-logic flaws in web apps and
APIs** (IDOR/BOLA, privilege escalation, multi-role access), each one proven
deterministically. We do not try to match commercial platforms feature for
feature.

```
Phase 0  Idea                      [done]
Phase 1  Discovery / research      [done]  -> research/
Phase 2  Validation (PoC, go/no-go)[next: baseline first]
Phase 3  Scoping (PRD, MVP)        [done]  -> docs/PRD.md
Phase 4  Design (arch, ADRs, threat model) [done] -> docs/
Phase 5  Project setup (repo, CI, governance) [done]
Phase 6  Iterative build -> MVP (v0.x) [in progress: v0.7]
Phase 7  Tests & benchmark bench
Phase 8  Alpha -> Beta -> RC
Phase 9  Launch 1.0
Phase 10 Operations (community)
Phase 11 Maintenance
Phase 12 Evolution (v2: internal network, ...)
Phase 13 End of life
```

Note: Phases 3–5 were done alongside starting the v0.1 build, because the
decisions were already clear from the research. Phase 2 (comparing the existing
tools hands-on) remains, and will confirm or adjust D4–D7.

## Phase 0 — Idea [done]
"An open-source AI pentester that finds, proves, and helps fix vulnerabilities,
reusing the best of what exists."

## Phase 1 — Discovery [done]
14 players studied; techniques, market, legal (`research/`).
Gate: we know the landscape and what to reuse. Met.

## Phase 2 — Validation [next: baseline first]
Confirm the approach holds, and measure where Paratz actually stands.

**Step 1 — Paratz baseline (now, before v0.4).** Run Juice Shop and crAPI
locally, scan them with Paratz v0.3 as it is, and record what it finds and what
it misses (expected: most of the surface, because the mapper does not crawl and
only query parameters are tested). Deliverable: `research/09-baseline.md` with
the Phase 7 metrics. This baseline is what v0.4 and v0.5 must beat.

**Step 2 — side-by-side comparison.**
- Stand up a lab of vulnerable apps (Juice Shop, DVWA, crAPI, plus small
  in-house apps with IDOR/BOLA and business-logic flaws) + XBOW benchmarks.
- Run Strix, Shannon, PentAGI side by side; compare findings, false positives,
  token cost, runtime, code quality.
- Try 2–3 models (one closed, one local) to see which accept offensive tasks.
- Confirm D4–D7.
- Use the same targets, model and limits for every tool, and publish the
  results (Paratz vs Strix vs PentAGI) — honest numbers, including where we lose.
- Deliverable: `research/09-hands-on-comparison.md`.
- Gate: go/no-go + what to port decided.

## Phase 3 — Scoping [done]
PRD, MoSCoW, MVP defined in `docs/PRD.md`. Roadmap in `ROADMAP.md`.

## Phase 4 — Design [done]
`docs/architecture.md`, ADR-0001..0006, `docs/threat-model.md`.

## Phase 5 — Project setup [done]
Repo, AGPL-3.0, governance (`CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY`,
`MAINTAINERS`, `RESPONSIBLE_USE`, `THIRD_PARTY`), issue/PR templates, CI
(unittest on 3.11–3.13 + ruff). Gate: a hello-world passes CI. Met (v0.1 tests).

## Phase 6 — Iterative build -> MVP
Small increments, each runnable. Order:

| Version | Content | Reuses |
|---|---|---|
| **v0.1** [done] | CLI + RoE + deny-by-default scope + findings model + SARIF + audit + coordinator + mapper; safe stubs (offline) | Strix, PentAGI, XBOW idea, Shannon rule |
| **v0.2** [done] | Real coordinator + ephemeral workers; SQLi end to end with a deterministic boolean-differential validator; HTTP client (tagged, rate-limited); report. Tested offline against an in-process vulnerable fixture | XBOW (idea), Shannon |
| **v0.3** [done] | IDOR (A/B accounts) + XSS (headless browser); consensus; dedup | RunSybil, BugBunny, XBOW |
| **v0.4** [done] | **Discovery & sessions**: crawler (links, forms — **done**; JS routes, captured XHR/fetch calls via the headless browser — **done**); request bodies (form — **done** for SQLi, IDOR and XSS; JSON — **done** for SQLi and IDOR; JSON is not an XSS surface) and path segments (**done** for SQLi, IDOR and XSS) become test inputs for SQLi/XSS/IDOR; scripted login per account (form or JSON, cookie or bearer token) with session refresh — **done**; the threat-model plan covers the new inputs (opt-in read-only discovery crawl at plan time; logins are plan rows) — **done** | Strix, Shannon, RunSybil |
| **v0.5** [done] | **API engine**: OpenAPI/Swagger import — **done**; authorization matrix of N roles × endpoints, proven by a differential validator — horizontal BOLA/IDOR and vertical privilege escalation — **done for `GET`**, including `anonymous` as a tested role; IDOR through discovered query parameters — **done**; mass assignment — **done for `PATCH`**; GraphQL (introspection, per-field/per-object authorization) — **done for queries** | Escape, RunSybil, XBOW |
| **v0.6** [done] | GitHub Action, severity gate — **done** (no XSS in the action yet); fix re-test by replaying the PoC (regression: a fixed finding is re-checked on every later scan that is given its proof file) — **done** | Shannon, Strix, Cantina |
| v0.7 | White-box: source analysis + reconciliation with live — **routes, inputs and access checks done for Flask** (e.g. a mapped `/api/users/{id}` is traced to its controller, a missing authorization check becomes a test the validator proves) | Shannon, Aikido |
| v0.8 | Advanced auth (TOTP/OTP/SSO), memory across runs (endpoints, stack, roles, what was tested) | RunSybil, PentAGI |

**Tool-execution guardrails — gated on the first shell tool, not on a version.**
Today no agent executes a command: everything goes through the scoped
`HttpClient` and the headless browser, and `NoopSandbox` runs nothing. The real
sandbox therefore lands **in the same change as the first agent that runs an
external tool** (sqlmap, nuclei, a PoC script, ...), never after it:
ephemeral Docker container per run, CPU/RAM/time limits, network egress
filtered to the authorized scope, no host Docker socket, source repo read-only,
and a command checker that denies destructive or noisy commands by default.
Required before 1.0 (PRD "Must"). The guardrails that protect HTTP testing
already exist: deny-by-default scope, impact levels, stop/kill, rate limiting,
audit log, plan approval.

Every version is scored on the bench (Phase 7); never regress.

**v0.3 shipped (0.3.0).** All four slices landed and are proven offline and
deterministically: (1) IDOR with A/B accounts — a cross-account differential
validator (CWE-639), an ephemeral `IdorAgent`, an `Account` model in the RoE,
per-request auth headers on the `HttpClient`, and coordinator wiring that probes
attacker/victim object pairs when two or more accounts are authorized; (2)
reflected XSS proven by **execution** in a headless browser (CWE-79) with an
in-process `BrowserProbe` stand-in so the suite needs no browser, plus an opt-in
real-Chromium integration test; (3) multi-agent **consensus** (quorum over
repeated runs, `confidence = agreements / runs`); and (4) cross-source
**de-duplication** by finding signature. An optional per-task model head
(ADR-0007) and model-guided detection steps for recon/SQLi/IDOR/XSS landed
alongside — each one can only *suggest*, with deterministic validators still
doing all the proving, so the model can never create a false positive. Offline
stub behaviour is unchanged.

**Reprioritized after v0.3 (D9).** v0.4 was planned as "full guardrails", but
most of it already shipped with v0.3 and the UI (impact levels, stop, rate
limiting, scope, plan approval), and the rest (command checker, Docker sandbox)
protects command execution that does not exist yet — so it moves to the first
shell tool (see above). The biggest gap is elsewhere: the mapper uses a fixed
path list plus model hints and only query parameters are tested, so on a real
application most of the surface is never reached. Validators cannot prove what
discovery never finds. Hence **v0.4 = discovery & sessions**, **v0.5 = API
engine** (our niche), white-box moves to v0.7 where it is worth more once the
surface is mapped. Attack graphs / chaining stay in v2.

**v0.4 in progress.** Discovery & sessions, scored against the Phase 2 baseline.
First slice shipped: an **HTML crawler** (`discovery.py`) that follows in-scope
links and reads forms, turning the application's own pages into injection points
for SQLi and reflected XSS — coverage a flat scan of the entry URL could not
reach. Read-only (GET), bounded, and scope-checked before every fetch, so it
cannot leave the authorized target. It is not a JS engine; JavaScript routes and
captured XHR/fetch calls are the next crawler slice, using the headless browser.
Discovery runs on the `paratz scan` path and only when exploitation is allowed;
under a reviewed plan it is off (nothing is attacked that the user did not see).
Second slice shipped: **request-body injection for SQLi** — a parameter
discovered as a POST form field is tested in a form-encoded request body via a
new `RequestSpec` (query vs body) that keeps the validators transport-agnostic,
and the boolean-differential oracle proves it unchanged. A scan from a
parameter-less page now crawls to a POST form and proves SQL injection in a body
field no query-string request could reach. The crawl is still GET-only; a POST
is sent only by a validator, against a discovered field, after the scope check.
Third slice shipped: **path-segment injection for SQLi** — an identifier-shaped
path segment a link exposes (the `1` in `/product/1`) becomes a test input via a
new `path` location on `RequestSpec`, which substitutes that one URL-encoded
segment while keeping the rest of the request; the crawler surfaces them through
`CrawlResult.path_input_points()`, testing only numeric or hex/UUID-shaped tokens
so static route words (`product`, `api`) are never probed, and the
boolean-differential oracle proves it unchanged. A scan from a parameter-less
page now proves SQL injection in a REST-style path id no query or body request
could reach.
Fourth slice shipped: **path-segment IDOR** — the cross-account authorization
oracle now reaches an object reference carried in a **URL path segment** (the
`42` in `/api/profile/42`), the REST/BOLA shape that is the project's niche, not
only one in a query parameter. The `IdorValidator` became transport-agnostic
over the same `RequestSpec` the SQLi validator uses (defaulting to the v0.3
query shape), so the victim-self / attacker-self / attacker-cross differential —
with the public-page and ownership guards intact, reproduced once — runs
unchanged while the tested id is substituted into one path segment. The crawler's
`path_input_points()` become attacker/victim probes with each account's real
owned ids via `coordinator.path_idor_probes()`, and the location is folded into
the finding signature so a path IDOR and a query IDOR on the same URL stay
distinct. A scan from a parameter-less page now proves an unauthorized
cross-account read through a REST-style path id (`CWE-639`), while the
ownership-enforcing endpoint stays negative.
Fifth slice shipped: **path-segment reflected XSS** — the in-browser execution
oracle now reaches a value carried in a **URL path segment** (the `1` in
`/page/1`), not only one in a query parameter, the same REST-style surface the
path-SQLi and path-IDOR slices reach. The `XssValidator` became
transport-agnostic over the same `RequestSpec` the other validators use
(defaulting to the v0.3 query shape), and a new `RequestSpec.browser_target()`
turns a payload into the exact URL the headless browser must navigate —
substituting one URL-encoded path segment for a `path` spec, merging the tested
parameter for a `query` one, and refusing a `form` body (not reachable by a
navigation). The proof is unchanged (a marker-only payload must actually fire,
reproducibly — execution, not reflection), so the escaping route stays negative.
`XssPoint` gained a `path` location + `segment_index`, the coordinator folds the
crawler's `path_input_points()` into the XSS stage, and the location is folded
into the finding signature so a path XSS and a query XSS on the same URL stay
distinct. A scan from a parameter-less page now proves reflected XSS in a
REST-style path id (`CWE-79`) no query request could reach, while the
escaping path route stays negative.
Sixth slice shipped: **request-body IDOR** — the cross-account authorization
oracle now reaches an object reference carried in a **POST request body** (the
`record` field a discovered form exposes), not only one in a query parameter or
a URL path segment. The `IdorValidator` was already transport-agnostic over
`RequestSpec`, so the victim-self / attacker-self / attacker-cross differential —
public-page and ownership guards intact, reproduced once — runs unchanged while
the tested id is substituted into one form-body field (the form's other fields
replayed as siblings so the baseline stays the real submission). `IdorProbe`
gained a `form` location (+ `siblings`); the crawler's POST-form fields
(`body_input_points()`, already feeding body SQLi) become attacker/victim probes
via `coordinator.body_idor_probes()`, and the location is folded into the finding
signature (`idor:<url>:body:<param>`) so a body IDOR, a path IDOR and a query
IDOR on the same URL stay distinct. A scan from a parameter-less page now proves
an unauthorized cross-account read through a POST body field (`CWE-639`), while
the ownership-enforcing endpoint stays negative.
Seventh slice shipped: **JSON request bodies for SQLi** — a field of a
discovered POST form declaring `enctype="application/json"` is tested inside an
`application/json` object body via a new `json` location on `RequestSpec` (the
form's other fields sent as sibling keys), so an API that answers 415 to a
query or form-encoded request is still reachable. The crawler now records each
form's `enctype` and splits POST forms into form-encoded
(`body_input_points()`) and JSON (`json_input_points()`) points; the
boolean-differential oracle proves them unchanged and the parameterized JSON
endpoint stays negative. Discovery of JSON calls a script makes without such a
form is the headless-browser crawl slice (c); OpenAPI import (v0.5) will feed
the same `json` transport.
Eighth slice shipped: **JSON request bodies for IDOR** — the cross-account
differential oracle now reaches an object reference in one field of an
`application/json` body (the `record` key a JSON-encoded form exposes), via a
`json` location on `IdorProbe` over the same `RequestSpec.json` transport. The
crawler's `json_input_points()` become attacker/victim probes through
`coordinator.json_idor_probes()`, the location is folded into the signature
(`idor:<url>:json:<param>`), and the ownership-enforcing JSON endpoint stays
negative while the same id via query or form-encoded body proves nothing.
Ninth slice shipped: **request bodies for reflected XSS** — a field of a
discovered POST form is proven by in-browser execution through a **browser
form submission** (`BrowserProbe.submit`), since a navigation cannot carry a
body. The tested field carries the marker-only payload and the form's other
fields are replayed; the rendered response must fire the marker, reproducibly.
The Playwright probe rewrites one top-level navigation into that POST and was
verified against real headless Chromium (opt-in test); the escaping endpoint
stays negative and a GET cannot reach the POST-only route. Signature
`xss:<url>:body:<param>`. JSON bodies are deliberately not XSS points: a browser
does not render a JSON reply as a page (DOM XSS from a script consuming JSON
belongs to the headless-browser crawl, (c)). This completes request bodies (a).
Tenth slice shipped: **scripted per-account login with session refresh** (b).
An account in the RoE may carry a `login` block instead of a pasted, expiring
session header: Paratz submits the login form (form-encoded or JSON) to an
in-scope URL, keeps the session the application returns (its `Set-Cookie`
cookies, or a bearer token from the JSON reply), and when a later reply shows
the account logged out (401, a logged-out marker, or a redirect to the login
page) logs in again and retries — bounded per account, and a reply that stays
"logged out" with a fresh session is treated as authorization, not expiry. A
failed login leaves the account out and is reported; a session that cannot be
refreshed makes the run incomplete, never silently "0 findings". Secrets can
come from environment variables and never reach the audit log or report. The
validators are unchanged: the wrapper keeps sessions alive, it proves nothing.
Eleventh slice shipped: **the headless-browser crawl** (c). A page that
carries a script is also rendered by the browser probe; the links present after
its scripts ran (JS-built links, `pushState` routes) are followed, a captured
XHR/fetch `GET` becomes a link (query and path ids become points), and a
captured `POST` with a flat JSON or form-encoded body becomes a discovered form
of that encoding — so a single-page app whose API appears only in its script
is now reachable by the unchanged validators. Rendering stays read-only and
scoped: the real probe aborts every out-of-scope request and records but never
sends any non-`GET`/`HEAD` call. Offline, a literal-only script model stands in
for the JS engine (it can find fewer inputs than a browser, never invent one);
an opt-in test checks the same against real headless Chromium.
Twelfth slice shipped: **discovered inputs and scripted logins in the reviewed
plan** (d). On the Threat model screen the user can first run a read-only
discovery crawl (the same `Crawler`: GET only, scope-checked, bounded, refused
at impact `off`, audited). Every discovered input becomes an approvable row
with a stable id naming its location and URL, and every scripted login is a
row, since it sends credentials. The scan reuses that reviewed crawl and never
crawls again under a plan, so only inputs the user saw and approved are
attacked. An unticked login means that account stays out. Plan and coordinator
share one function for building the points, so the plan cannot promise or hide
a test.

**v0.4 shipped (0.4.0).** All of discovery & sessions landed and is proven
offline. **Blocked:** re-scoring on the Phase 2 baseline (Juice Shop, crAPI)
needs Docker and network access to a lab target, which the automated build
environment does not have. It stays open under Phase 2, step 1.

**v0.5 in progress.** API engine.
First slice shipped: **OpenAPI/Swagger import** (`openapi.py`). A local OpenAPI
3.x or Swagger 2.0 file (`--openapi FILE`, or `api_specs` in the RoE) adds the
inputs an API declares (query, path, form and JSON) to the crawl result, so the
unchanged SQLi/IDOR/XSS stages and the reviewed plan use them like crawled ones.
Importing sends nothing, the spec never chooses the host, every URL passes the
scope check, and `PUT`/`PATCH`/`DELETE` are listed as skipped, never sent. What
was not tested is listed in the report. The same change adds an **anonymous
control** to the IDOR validator: a public catalogue (`/product/{id}`) was
reported as an IDOR because its content differs per id, and importing a spec
would have made that common.

Second slice shipped: **the authorization matrix, `GET` only** (`access.py`).
Accounts carry a `role`; `access_rules` in the RoE say which `roles` may read a
path. The intended policy cannot be observed, so it is declared, never guessed.
Each role a rule leaves out requests each known page under it. The role
differential confirms an escalation (CWE-862) only if that role gets exactly the
allowed account's reply, twice, while an anonymous request and a missing page do
not. Whatever stays open is shown as "not concluded". Pages come from exact rule
paths, spec `GET` operations and the target, never from crawled links, which
must not be followed with an administrator's session. `all_objects` rules settle
limit (d): roles meant to read every object are not probed for IDOR, and accounts
with different roles are probed only where such a rule applies.

Third slice shipped: **`anonymous` as a tested role**, which settles limit (e). A
rule can name a `restricted_text` that only the restricted page contains. The
anonymous differential confirms a missing login check (CWE-306) only if a request
without credentials gets exactly the allowed account's reply, twice, that reply
has the text and no password field, and a missing page lacks the text. Rules
without a text are listed as not tested without logging in. The same change fixes
scripted logins dropping an account's `role`.

Fourth slice shipped: **IDOR through discovered query parameters**, which
narrows limit (a). `?page=2` and `?id=2` cannot be told apart from the replies, so
an account can declare a `private_text` that only its own objects contain. The
cross-account differential then also requires that text in the attacker's copy,
and its absence from the attacker's own object, the anonymous reply and an echo
of the id. Links whose name suggests a change or a logout are not requested in
this stage. Everything left out is listed in the plan and the report.

Fifth slice shipped: **mass assignment** (`massassign.py`, ADR-0009), the first
test that changes data. It needs `allow_destructive` and a `mass_assignment` entry
naming the endpoint, account, field and value. It writes one field of the
account's own object with `PATCH`, proves the change by a separate read and puts
the original value back, or says loudly that it could not. The same change
extends the state-changing name filter of IDOR probes to path ids and body fields.

Sixth slice shipped: **GraphQL** (`graphql.py`, `graphql_plan.py`). The RoE names
the endpoint; the schema comes from a file or one introspection query without
credentials. Per object: the unchanged IDOR validator, on the one field that holds
the victim's `private_text`, so guarded or changing fields cannot hide a leak.
Per field: `restricted_fields` says which roles may read `Type.field`, and a role
that gets the allowed role's value for the same object proves the missing check.
Mutations are never sent.

**v0.5 shipped (0.5.0).** Proven offline only. Re-scoring on the Phase 2 baseline
is still blocked, as for v0.4.

Known limits: (a) discovered and imported **query**
parameters are IDOR probes only against accounts with a `private_text`, and the
proof is as good as that text. The state-changing filter only looks at names,
so `denied_paths` remains the real protection; (b) the
tested value is always sent as a string, so an API that insists on a JSON
integer rejects it (a miss, never a false finding); (c) SQLi and XSS requests
carry no session, so endpoints behind a login are only reached by IDOR; (d)
content every *logged-in* user may read, but anonymous users may not, still
looks like an IDOR to the two-account oracle unless an `all_objects` rule says
so; (e) a restricted page that anyone can read without logging in is proven only
where the rule has a `restricted_text`, and the proof is as good as that text;
(f) role checks compare whole replies, so a page that differs per
reader is "not concluded", and `POST` operations are not role-checked; (g) mass
assignment is tested through `PATCH` with a single-field JSON body only, not
`PUT`, `POST` or a wrapped body; (h) GraphQL: arguments are not tested for SQLi or
XSS, mutations not at all; queries that need another argument besides one object
id, unions and Relay's `node(id)` are misses; objects need a `private_text`.

**v0.6 shipped (0.6.0).** Slice 1: the GitHub Action, the severity gate and a SARIF
file shaped for code scanning. Slice 2: the **fix re-test** (`proofs.py`,
`retest.py`). A scan saves how to repeat each proof; `paratz retest`, or a later
scan, replays it with the accounts and limits of the current rules of engagement.
*Still there* is a normal proven finding. *Fixed* needs the attack refused and a
control that shows the legitimate request still works; everything else is *not
concluded* and makes the run incomplete.

Known limits of v0.6: the action has no browser, so no XSS; it does not store the
proof file between runs; a re-test cannot be pointed at another host (a preview
deployment), nor started from the web UI; a page that was removed on purpose stays
*not concluded* until its entry is deleted.

**v0.7 in progress.** White-box.
First slice shipped: **routes from Flask source** (`source.py`, `whitebox.py`).
`--source DIR`, or `source_dirs` in the RoE, parses a source tree with `ast` and
adds the inputs that neither the crawl nor a specification showed. The report
lists routes only in the source and live paths no route explains. What cannot be
read for certain (computed paths, class-based views, unregistered blueprints) is
listed, never guessed.
Second slice shipped: **login and role checks** (`guards.py`). `GET` routes under an
access rule join the authorization matrix, and the role differential proves a missing
or wrong check. Routes without a recognised check that no rule covers are suggested
to the operator. A route that appears to change data is held back.

Known limits: (a) Flask only; (b) an application served below a path is not
found; (c) inputs read in a helper function, or under a computed name, are missed;
(d) checks and changes of data are recognised by name, so a method such as
`service.refresh()` that writes is not seen; (e) checks on `POST` routes are not
tested; (f) a route with a text variable is requested with a sample value, which
usually ends as *not concluded*.

## Phase 7 — Tests & benchmark bench (continuous from v0.2)
Unit/integration tests; engine bench (vulnerable lab + 104 XBOW challenges, then
BountyBench/CyberGym). Always compare to a same-model generic-coding-agent
**baseline**. Pentest Paratz itself.

Metrics tracked for every release:

| Metric | What it measures |
|---|---|
| True-positive rate | known vulnerabilities found and proven |
| **False-positive rate** | findings reported that are not real (target: zero) |
| Validation rate | candidate findings that reached a valid proof |
| Coverage | endpoints / inputs / roles discovered and tested vs known |
| Time to discovery | time until each finding |
| Cost per finding | tokens and runtime per proven finding |

## Phase 8 — Pre-releases
Alpha (us + trusted testers, labs only) -> public Beta (experimental) -> RC
(feature freeze, bugfix only).

## Phase 9 — Launch 1.0
SemVer tag, `CHANGELOG`, full docs, **signed artifacts + SBOM + SLSA**, announce.

## Phase 10 — Operations (community)
Issue/PR triage, discussions, handle Paratz security reports (`SECURITY.md`),
watch for abuse; ~90-day hardened stabilization after 1.0.

## Phase 11 — Maintenance
Corrective (bugs), adaptive (new LLMs/tools/provider policies), perfective
(speed, cost, UX), preventive (deps via Dependabot/Renovate, tech debt). Track
upstream Strix/Shannon/PentAGI to pull improvements. Re-run the benchmark
regularly — a new model can change everything.

## Phase 12 — Evolution
RFC process for big features; public roadmap. v2: internal network runner
(Horizon3-style), cloud, mobile, AI/MCP targets, web UI, advanced chaining.
Major versions with migration guides and a deprecation policy.

## Phase 13 — End of life
Announce end of support, final release, archive the repo, point to alternatives.

## Next concrete action
1. **Phase 2, step 1**: baseline — scan Juice Shop and crAPI with Paratz v0.3
   and v0.4, write `research/09-baseline.md` with the Phase 7 metrics. Needs
   Docker and a lab network, so it cannot run in the automated daily build.
2. **Phase 6, v0.7, slice 3**: point a proven finding to the code. Name the file
   and line of the route in every finding class and in the SARIF location, so code
   scanning can show it in the source. Then decide whether v0.7 is complete (0.7.0)
   or a second framework comes first.

Phase 2, step 2 (Strix, Shannon, PentAGI side by side) follows, then confirm
D4–D7.
