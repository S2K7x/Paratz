# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **White-box: login and role checks in Flask source (v0.7 slice 2)**. `GET` routes
  of a source tree now join the authorization matrix where an `access_rules` entry
  with `roles` covers them, so `/admin/*` also tests admin pages nothing links to.
  Paratz reads which routes carry a check (decorators, `before_request`, the handler
  itself) and shows it in the plan and the finding, including a check written above
  the route decorator, which Flask never applies. The report and the plan list pages
  without a recognised check that no rule covers; these are suggestions, not findings.
  **These pages are requested with the allowed account's session.** A route whose
  name, handler or called functions suggest a change of data is held back and listed.
- **White-box: routes from Flask source (v0.7 slice 1)**. `paratz scan --source DIR`
  (repeatable), or `source_dirs` in the rules of engagement, parses a local source
  folder without running it. Inputs of routes that the crawl and the API
  specification did not show are tested by the existing SQLi, IDOR and XSS stages
  and listed in the reviewed plan. The report compares the two sides: routes only in
  the source, live paths no route explains, and what could not be read or was not
  tested. Routes whose name suggests a change of data are not added.

## [0.6.0] - 2026-12-25

Phase 6 **v0.6 — CI and re-test**: the GitHub Action with a severity gate, and
replaying a proof to show that a finding is fixed.

### Added
- **Fix re-test (v0.6 slice 2)**. A scan writes `proofs.json`, and `paratz retest`
  replays it: *still there*, *came back*, *fixed* or *not concluded*. *Fixed* needs
  a control that shows the legitimate request still works, so a dead session, a
  removed page, a firewall or an outage is *not concluded*. Later scans into the
  same folder, or with `--retest FILE`, check earlier findings again, fixed ones
  included. An open question makes the scan incomplete (exit code 4). The file
  holds no sessions, passwords or private texts, and no payloads. The action has a
  `retest` input and a `proofs` output.
- **GitHub Action (v0.6 slice 1)**. `uses: S2K7x/Paratz@<ref>` runs `paratz scan`
  on a target in the scope of the checked-in rules of engagement, fails the job at
  the `fail-on` severity, writes a job summary with counts only, and with
  `upload-sarif: "true"` sends the findings to code scanning before it fails the
  job. A scan that was refused, cut short or tested nothing is not uploaded, since
  that would close alerts nobody re-tested. Output that comes from the target
  cannot issue workflow commands. XSS is not tested there (no browser yet).

### Fixed
- **`findings.sarif` is now shaped for code scanning.** Locations were `https://`
  URLs, which code scanning does not accept; they are now the URL's path, with the
  full URL in `properties.target`. Findings also carry a fingerprint that stays the
  same between scans and hosts, and rules a `security-severity` and a help text.

## [0.5.0] - 2026-12-25

Phase 6 **v0.5 — API engine**: OpenAPI import, the authorization matrix, IDOR on
discovered query parameters, mass assignment and GraphQL.

### Added
- **OpenAPI / Swagger import (v0.5 slice)**. `paratz scan --openapi FILE`
  (repeatable), or `api_specs` in the rules of engagement (paths relative to
  that file, also used by the web UI's **Discover inputs**), reads a local
  OpenAPI 3.x or Swagger 2.0 file (JSON; YAML with `paratz[yaml]`). Its query
  and path parameters and its form and JSON body fields become inputs for the
  existing SQLi, IDOR and XSS stages and rows in the reviewed plan. Local
  `$ref`, `allOf` / `oneOf` / `anyOf`, examples, defaults and enums are used to
  build a valid baseline request, with sibling JSON fields in their declared
  types. Importing sends no traffic; remote `$ref`s are not fetched; the host a
  spec names is ignored (URLs are built on the target's origin and pass the
  scope check); `PUT`, `PATCH` and `DELETE` operations are never sent. The
  report lists every operation and input left untested. A file that cannot be
  used stops the CLI with exit code 2 before any traffic. New
  `openapi_import` / `openapi_error` audit records (counts, no example values).

- **Authorization matrix: roles and privilege escalation (v0.5 slice)**. Accounts
  can declare a `role`, and the rules of engagement can declare `access_rules`:
  which `roles` may read a path. Every other declared role then requests each
  page there (`GET` only). A new `AccessValidator` proves an escalation
  (CWE-862) when that role gets exactly what an allowed account gets,
  reproducibly, while an anonymous request and a request for a missing page do
  not. Pages come from exact rule paths, imported API `GET` operations and the
  target URL, never from crawled links. The report has an **Authorization
  matrix** table that also lists what was *denied*, *not concluded* and *not
  tested*. Each check is a row in the reviewed plan and a stage in the live view.
- **`all_objects` access rules**: roles meant to read every object under a path
  are not tested for IDOR there, so content shared between logged-in users is no
  longer reported once declared.

- **`anonymous` as a tested role (v0.5 slice)**. An access rule can name a
  `restricted_text`, a text only the restricted page contains. Paratz then also
  requests the page without credentials, and a new `AnonymousAccessValidator`
  proves a missing login check (CWE-306) when that request gets exactly the
  allowed account's reply, reproducibly, with the text and without a password
  field, while a missing page lacks the text. It is a row in the reviewed plan
  and in the report's matrix. Rules without a text are listed as not tested
  without logging in.

- **IDOR through discovered query parameters (v0.5 slice)**. Query parameters
  found by the crawl or declared by an API specification are now tested for IDOR
  against accounts that declare a `private_text`, a text only that account's own
  objects contain. `?page=2` gives two accounts two different pages just like
  `?id=2`, so the validator also requires that text in the attacker's copy, and
  its absence from the attacker's own object, from the anonymous reply and from
  an echo of the requested id. The text is never written to the audit log or the
  report. Parameters not tested are listed: those without a text, and links whose
  name suggests a change or a logout (`/cart/delete?id=1`), which are never
  requested with an account's session in this stage.

- **Mass assignment (v0.5 slice 5)**. A `mass_assignment` entry in the rules of
  engagement names fields an account must not be able to set on its own object.
  Paratz sends each one in a `PATCH`, and a new `MassAssignmentValidator` proves
  the flaw (CWE-915) only when a separate read shows the value was stored. **This
  test changes data**, so it also needs `allow_destructive: true`, works only on
  the account's own object, writes nothing it could not undo, and puts the
  original value back, also after a network failure or Ctrl-C. A value that could
  not be put back is reported under *Restore by hand*. New `data_write` /
  `data_restore` audit records. See ADR-0009.

- **GraphQL authorization (v0.5 slice 6)**. A `graphql` entry in the rules of
  engagement names an endpoint. Paratz reads its schema, from a saved
  introspection result or with one introspection query without credentials, and
  tests two things. *Objects*: one account asks for another's object through a
  query with an object-id argument; the existing IDOR validator proves the read
  (CWE-639) on the one field that holds the owner's `private_text`. *Fields*:
  `restricted_fields` (`"User.salary": ["admin"]`) are read by every role left out
  and without credentials; a new `GraphqlFieldValidator` proves a missing check
  (CWE-862, CWE-306) only when the same object shows the same value as for the
  allowed role, reproducibly. Up to four query paths to a field are tried. Only
  `query` operations are sent, never a mutation, and names in a schema that are
  not plain GraphQL names are dropped, because the target wrote them. Rows in the
  plan, a stage in the live view, a table in the report, and new
  `graphql_schema` / `graphql_error` audit records.

### Changed
- **IDOR probes on discovered path ids and body fields skip requests that look
  state-changing** (`/item/1/delete`, `POST /orders/cancel`, a form with
  `action=delete`), as query parameters already did. Such a probe carried one
  account's session and another account's object id, so it could have deleted that
  object. The plan and the report list what was skipped.
- IDOR between two accounts with *different* declared roles is tested only where
  an `all_objects` rule applies; the report counts what was left out. Accounts
  without a `role` behave as before.
- A parameterless `GET` operation that is out of scope is now listed among the
  specification's untested operations.
- The web UI accepts up to 5,000 approved tests per launch (was 500) and a 1 MiB
  request body (was 16 KiB), since an imported API can add hundreds of rows.

### Fixed
- **Scripted logins lost the account's `role`**. Such an account was left out of
  the authorization matrix, and an administrator's legitimate read of a user's
  record could be reported as an IDOR.
- **IDOR false positive on public content**. The validator took "each id returns
  different content" as proof that an object is private, so a public catalogue
  (`/product/1`, `/product/2`) was reported as an IDOR. It now also sends the
  request without credentials and reports nothing if that returns the same
  object. An object anyone can read without logging in is therefore no longer
  reported as an IDOR.

## [0.4.0] - 2026-12-19

Phase 6 **v0.4 — discovery & sessions** is complete: an HTML crawler (links +
forms), **request-body injection** for SQLi, **path-segment injection** for
SQLi, **path-segment IDOR** (REST-style object references), **path-segment
reflected XSS**, **request-body IDOR** (object reference in a POST field),
**JSON-body SQLi**, **JSON-body IDOR**, **form-body reflected XSS** (browser
form submission), **scripted per-account login with session refresh**, the
**headless-browser crawl** (JS-built routes, captured XHR/fetch calls) and,
last, **discovered inputs and scripted logins in the reviewed plan**. See D9.
Re-scoring on the Juice Shop / crAPI baseline (Phase 2) still needs Docker and
is not done (see `docs/daily-log/2026-12-19.md`).

### Added
- **Plan — discovered inputs and scripted logins in the reviewed "Threat
  model" (v0.4 slice)**. Until now a web-UI scan ran under a reviewed plan
  that listed only the target URL's own query parameters, and the coordinator
  turned discovery off under a plan. A UI scan of a parameter-less page
  therefore tested nothing the crawler would have found. The plan screen now
  offers **Discover inputs** (`POST /api/scan/discover`, same local-only, token
  and Origin gates as a launch, plus acknowledged authorization). It runs
  `plan.discover_for_plan`: the same read-only `Crawler` (GET only,
  scope-checked, bounded), refused out of scope and at impact `off`, audited
  to `plan-discovery.audit.jsonl` in the runs directory. Every discovered input
  becomes its own approvable row per class, with a stable id naming its
  location and URL (`coordinator.discovered_test_id`, e.g.
  `sqli:form:body@http://host/comment`,
  `idor:form:record:alice>bob@http://host/api/x`). Rows are SQLi on every
  point, IDOR on path, form-body and JSON-body references, and XSS on query,
  path and form-body points. JSON fields get no XSS row. The plan and the
  coordinator build these points with one shared function
  (`discovered_inputs` / `discovered_test_ids`), so they cannot disagree. A
  launch with a plan reuses the reviewed crawl (`Coordinator(discovery=...)`,
  `run_scan(discovery=...)`): the scan **never crawls again** under a plan, and
  only approved discovered inputs are attacked. Unapproved inputs are listed
  in `not_selected`. The `discovery` audit record carries `reviewed: true`. A
  reviewed crawl is tied to the target, impact level, browser choice and a
  hash of the RoE file, and lasts 30 minutes. After that its ids are rejected
  as unknown. **Scripted logins** are plan rows too (`login:<account>`,
  impact "sends this account's credentials"): unticked, the account is not
  logged in and takes no part in authorization testing. Without a plan (the
  CLI) nothing changes. New tests: `tests/test_plan_discovery.py`.
- **Discovery — headless-browser crawl: JS routes and captured XHR/fetch calls
  (v0.4 slice)**. A single-page app whose API appears only in its script
  exposed nothing to the HTML crawler. With a browser probe, the crawler now
  also renders each fetched page that carries a `<script>`
  (`BrowserProbe.render`, new `PageCapture` / `CapturedRequest`): the links
  present after scripts ran (JS-built links, `history.pushState` routes) are
  followed like static ones, a captured `GET` becomes a link (its query and
  path ids become SQLi/IDOR/XSS points), and a captured `POST` with a flat JSON
  or form-encoded body becomes a discovered form of that encoding
  (`DiscoveredForm.source = "browser"`), feeding the existing JSON/body
  validators unchanged. **Read-only and scoped**: the Playwright probe
  intercepts every request, aborts any outside the RoE scope and records but
  aborts every non-`GET`/`HEAD` call, so a POST a page fires on load never
  reaches the target. The offline `InProcessBrowserProbe.render` uses a new
  literal-only script model (`browser/scriptmodel.py`: `fetch`, XHR
  `open`/`send`, `JSON.stringify` / `URLSearchParams` bodies, `pushState`,
  `.href =`) that can only find fewer inputs than a browser, never invent one.
  Bounded (20 renders, 100 captured calls per page); `browser_render` audit
  records carry counts and URLs only, never bodies. `RunResult.rendered_pages`
  / `captured_requests`, on `discovery` and `run_end`, in the report and CLI.
  The no-op probe renders nothing; impact `off` and a reviewed plan render
  nothing. New fixture `tests/fixtures/spa_app.py`; checked against real
  headless Chromium by an opt-in test.
- **Sessions — scripted per-account login with session refresh (v0.4
  slice)**. An authorized account no longer has to be a pasted session header
  that expires mid-scan (after which every later IDOR probe silently ran logged
  out and proved nothing). An account in the RoE may carry a `login` block
  (`url`, `fields`, `fields_from_env`, `encoding` form/json, `token_json_field`
  / `token_header` / `token_prefix` for bearer tokens, `failure_marker`,
  `logged_out_marker`, `max_refreshes`, parsed into the new `LoginSpec`). The
  new `sessions.py` `SessionManager` logs each such account in through the scope
  check (an out-of-scope login URL is refused and never sent), keeps the
  `Set-Cookie` cookies (merged with any static `Cookie`) or the JSON token, and
  leaves an account whose login fails (error status, failure marker, no session
  in the reply, unset environment variable) out of authorization testing with a
  reported error. `SessionRefreshingHttpClient` wraps the scan's client: it
  recognises an account from its session header, upgrades a stale one before
  sending, and on a logged-out reply (401, the marker, or a redirect to the
  login page) logs in again and retries once; a reply still "logged out" with a
  fresh session is treated as authorization, not expiry, and is not refreshed
  again. Hitting `max_refreshes` is reported as a run error. Logins run only
  when exploitation is allowed and never mutate the RoE's own accounts.
  `HttpResponse` gained `set_cookies` (every `Set-Cookie` line, including those
  on followed in-scope redirects — where a login usually sets its session);
  in-process fixtures may return `(status, body, headers)`. New
  `RunResult.accounts_logged_in` / `session_refreshes`, a report and CLI line,
  `login` / `session_refresh` / `sessions` audit records holding only account
  names, outcomes and counts — never a credential or a session value. New
  fixture `login_app.py` issues sessions valid for a few requests only; the
  IDOR on `/profile` is still proven across expiries, the ownership-enforcing
  `/account` stays negative, and with refresh disabled the run proves nothing
  and says so.
- **Request bodies — reflected XSS through a POST form field (v0.4 slice)**.
  The in-browser execution oracle now reaches a value carried in a
  form-encoded **POST body**, which a navigation (a GET) cannot reach. A new
  `BrowserProbe.submit(url, fields, headers, marker)` has the browser submit the
  form — tested field carrying the marker-only payload, the form's other fields
  replayed via the new `RequestSpec.body()` — and watches the rendered response
  for the marker, reproducibly, exactly as for a navigation. Implemented in the
  in-process probe (offline suite), the no-op probe (never fires) and the
  Playwright probe (one top-level navigation rewritten into the form POST via
  request routing; verified against a real headless Chromium in a new opt-in
  test). The base default reports non-execution, so a probe that predates
  `submit` can never yield an unproven finding. `XssPoint` gained a `form`
  location (+ `siblings`); the coordinator turns the crawler's
  `body_input_points()` into XSS points on the exploitation-allowed CLI path
  only. Findings read `Reflected XSS in POST body field '<name>'` with signature
  `xss:<url>:body:<param>`. New `RunResult.xss_body_points_tested`, a report
  line, and `body_points` / `xss_body_points` audit fields. JSON bodies are
  refused by the XSS validator: a browser does not render a JSON reply as a
  page.
- **JSON request bodies — IDOR through an `application/json` body (v0.4
  slice)**. The cross-account authorization oracle now reaches an object
  reference carried in one field of a JSON request body (`{"record": "2"}`), the
  shape an API behind a single-page app takes and one a query or form-encoded
  request cannot reach (the endpoint answers 415). `IdorProbe` gained a `json`
  location whose `spec()` is `RequestSpec.json(...)`; the new
  `coordinator.json_idor_probes()` turns the crawler's `json_input_points()`
  (already feeding JSON SQLi) into attacker/victim probes, on the
  exploitation-allowed CLI path only, ≥2 accounts required. Findings read
  `... via JSON body field 'record'` with signature `idor:<url>:json:<param>`, so
  a JSON, form-body, path and query IDOR on the same URL stay distinct. New
  `RunResult.idor_json_probes_tested`, a report line, and a `json_probes` /
  `idor_json_probes` audit field on the IDOR `stage` and `run_end` records.
  Fixtures: `idor_app.py` gains `/api/profile-fetch` (VULNERABLE) and
  `/api/account-fetch` (SAFE, ownership-enforcing), both 415 on anything but a
  JSON POST; `crawl_json_idor_app.py` reaches them only through two
  JSON-encoded forms. The differential oracle, guards and reproduction are
  unchanged; the ownership-enforcing endpoint stays negative.
- **JSON request bodies — SQLi through an `application/json` body (v0.4
  slice)**. An API behind a single-page app accepts only a JSON body, so neither
  a query parameter nor a form-encoded POST reaches it. `RequestSpec` gained a
  `json` location (`RequestSpec.json(url, param, siblings)`) that sends the
  tested value and its sibling fields as one JSON object; `HttpClient.request`
  gained a keyword-only `json_body` (the urllib client encodes it and forces
  `Content-Type: application/json`, keeping the traffic tag; the in-process
  client hands the fixture the decoded object plus that header). The crawler
  records each form's `enctype`, and a POST form declaring
  `enctype="application/json"` (the declarative hint an SPA form gives its
  script) now yields JSON-body points via `CrawlResult.json_input_points()`
  instead of form-encoded ones. They feed the SQLi stage on the unrestricted
  CLI path only, and the boolean-differential oracle proves them unchanged.
  Findings read `SQL injection in JSON body field 'name'` with signature
  `sqli:<url>:json:<param>`; new `RunResult.json_points_tested`, a report line,
  and a `json_points` audit field on the `discovery`, `stage` and `run_end`
  records. New fixtures: `/api/search` (VULNERABLE) and `/api/lookup` (SAFE,
  parameterized) in `vulnerable_app.py`, both 415 on anything but a JSON POST,
  and `crawl_json_app.py`, whose only route to them is two JSON-encoded forms.
- **Request-body IDOR — cross-account proof over a POST form field (v0.4
  slice)**. The cross-account authorization oracle now reaches an object
  reference carried in a **POST request body** (the `record` field in a
  discovered form), not only one in a query parameter or a URL path segment —
  another shape of the REST/BOLA surface that is the project's niche. The
  `IdorValidator` was already transport-agnostic over `RequestSpec`, so the
  victim-self / attacker-self / attacker-cross differential — with the
  public-page and ownership guards intact, reproduced once — runs unchanged
  while the tested id is substituted into one form-body field (the form's other
  fields replayed as siblings so the baseline stays the real submission).
  `IdorProbe` gained a `form` location (+ `siblings`); the crawler's POST-form
  fields (`body_input_points()`, already feeding body SQLi) become
  attacker/victim probes via `coordinator.body_idor_probes()` (CLI path only,
  exploitation allowed, ≥2 accounts); the agent folds the location into the
  finding title, reproduction and signature (`idor:<url>:body:<param>`), so a
  body IDOR, a path IDOR and a query IDOR on the same URL stay distinct and
  dedup never merges two real flaws. Headline property proven offline: a scan
  from a parameter-less index page crawls to a POST form and **proves an
  unauthorized cross-account read through the body field** (`CWE-639`,
  EXPLOITED), while the ownership-enforcing `/api/account-lookup` stays negative.
  New `RunResult.idor_body_probes_tested` metric (surfaced in the report), new
  audit field `body_probes` on the IDOR `stage` and `run_end` records.
- **Path-segment reflected XSS — execution proof over REST-style ids (v0.4
  slice)**. The in-browser XSS oracle now reaches a value carried in a **URL
  path segment** (the `1` in `/page/1`), not only one in a query parameter —
  the same REST-style surface the path-SQLi and path-IDOR slices reach. The
  `XssValidator` became transport-agnostic: it takes the same `RequestSpec` the
  other validators do (defaulting to the v0.3 query shape), and a new
  `RequestSpec.browser_target()` turns a payload into the exact URL (and params)
  the headless browser must navigate — substituting the one URL-encoded path
  segment for a `path` spec, merging the tested parameter for a `query` one, and
  refusing a `form` body (a POST body is not reachable by a navigation). The
  execution proof is identical whichever location carried the injection: a
  marker-only payload must actually fire in the browser, reproducibly, so a path
  that escapes its segment stays negative — proof is execution, not reflection.
  `XssPoint` gained a `path` location + `segment_index`; the coordinator turns
  the crawler's `path_input_points()` into XSS probes (CLI path only,
  exploitation allowed); the agent folds the location into the finding title,
  reproduction and signature, so a path XSS and a query XSS on the same URL stay
  distinct and dedup never merges two real flaws. Headline property proven
  offline: a scan from a parameter-less index page crawls to a `/page/<id>` link
  and **proves cross-site scripting through the path id** (`CWE-79`, EXPLOITED),
  while the escaping `/safepage/<id>` stays negative. New audit field `location`
  on the XSS `validate` record and `path_points` on the XSS `stage` record.
  Fixtures gained `/page/<id>` (vulnerable) and `/safepage/<id>` (safe) in
  `xss_app` plus a new `crawl_xss_app`, with `tests/test_path_xss.py` (11
  tests). Safety controls unchanged: path points come only from scope-checked
  crawl results, the worker re-authorizes and honours the impact gate before
  testing, the default no-op browser still proves nothing, and the deterministic
  execution oracle does all the proving.
- **Path-segment IDOR — authorization over REST-style ids (v0.4 slice)**. The
  cross-account IDOR oracle now reaches an object reference that lives in a
  **URL path segment** (the `42` in `/api/profile/42`), not only one in a query
  parameter — the shape real REST/BOLA flaws take, and the project's stated
  niche. The `IdorValidator` became transport-agnostic (it takes the same
  `RequestSpec` the SQLi validator does, defaulting to the v0.3 query shape), so
  the differential experiment — victim-self vs attacker-self vs attacker-cross,
  reproduced once, with the public-page/ownership guards intact — runs unchanged
  while the tested id is substituted into one path segment. `IdorProbe` gained a
  `path` location + `segment_index`; a new `coordinator.path_idor_probes()`
  turns the crawler's `path_input_points()` into attacker/victim probes using
  each account's real owned ids; the agent folds the location into the finding
  title, reproduction and signature (so a path IDOR and a query IDOR on the same
  URL stay distinct and dedup never merges two real flaws). Headline property
  proven offline: a scan from a parameter-less index page crawls to an
  `/api/profile/<id>` link and **proves an unauthorized cross-account read
  through the path id** (`CWE-639`, EXPLOITED), while the ownership-enforcing
  `/api/account/<id>` stays negative. `RunResult` gains
  `idor_path_probes_tested`; new audit fields on `validate`, `stage` and
  `run_end`; the report breaks out path-segment IDOR probes. Fixtures gained
  `/api/profile/<id>` (vulnerable) and `/api/account/<id>` (safe) plus a new
  `crawl_idor_app`, with `tests/test_path_idor.py` (11 tests). Safety controls
  unchanged: path points come only from scope-checked crawl results (CLI path
  only, exploitation allowed), the worker re-authorizes before testing, real
  object ids come only from the authorized accounts, and the deterministic
  oracle still does all the proving.
- **Path-segment injection — SQLi over REST-style ids (v0.4 slice)**. A
  resource identifier that lives in a **URL path segment** (the `1` in
  `/product/1`, `/order/00a1b2c3`) is now tested by substituting that one
  segment, not only parameters in a query string or request body — reaching
  identifiers that never appear as a named parameter. `RequestSpec` gained a
  `path` location (one segment of the URL is replaced, URL-encoded so a probe
  cannot spill into the path structure or query), the `SqliValidator`'s
  boolean-differential oracle runs unchanged over it, and the crawler exposes
  identifier-shaped path segments via `CrawlResult.path_input_points()` — only
  numeric or hex/UUID-shaped tokens, so static route words (`product`, `api`)
  are never probed. The coordinator feeds them into the SQLi stage (CLI path
  only, exploitation allowed), de-duplicated by endpoint *shape* so `/item/1`
  and `/item/2` yield one point. Headline property proven offline: a scan from a
  parameter-less page crawls to `/product/1` and **proves SQL injection in the
  path id** (`CWE-89`, EXPLOITED). `RunResult` gains `path_points_tested`; new
  audit fields on `discovery`, `stage` and `run_end`; the report breaks out path
  points. Fixture `/product/<id>` endpoint (vulnerable only via its path
  segment) and `tests/test_path_injection.py` (8 tests), plus a
  `TestPathInputPoints` discovery suite. JSON bodies and body
  injection for XSS/IDOR are later slices. Safety controls unchanged: segments
  come only from scope-checked crawl results, the worker re-authorizes before
  testing, and a probe is confined to its one segment.
- **Request-body injection — SQLi over POST forms (v0.4 slice)**. A parameter
  discovered as a **POST form field** is now tested in a form-encoded request
  body, not only in a query string. The `HttpClient` gained a form-encoded body
  (`request(..., data=...)` / `post(...)`), a new `RequestSpec` captures *where*
  a tested parameter lives (query string vs form body) so every validator stays
  transport-agnostic, and the `SqliValidator`'s boolean-differential oracle runs
  unchanged over the body — same proof, same no-false-positive guarantee. The
  crawler exposes POST-form fields via `CrawlResult.body_input_points()`, and the
  coordinator feeds them into the SQLi stage (CLI path only, exploitation
  allowed). Headline property proven offline: a scan that starts at a
  parameter-less page crawls to a POST form and **proves SQL injection in a body
  field that no query-string request could reach** (`CWE-89`, EXPLOITED).
  `RunResult` gains `body_points_tested`; new audit fields on `discovery`,
  `stage`, `validate` and `run_end`; the report breaks out body points. Fixture
  `/comment` endpoint (vulnerable only via its POST body) and
  `tests/test_body_injection.py` (11 tests). JSON bodies, path segments, and
  body injection for XSS/IDOR are later slices. Safety controls unchanged: the
  crawl is still GET-only; a POST is sent only by a validator, against a field
  the crawl discovered, and the scope check runs before every request.
- **HTML crawler (v0.4, first slice)** — `discovery.py`. Starting from the
  target, Paratz now crawls in-scope pages (following `<a>`/`<area>` links and
  reading `<form>`s) to discover more inputs, instead of testing only the
  parameters on the URL the user passed. Discovered query parameters and
  **GET-form** fields become injection points, so SQLi and reflected-XSS testing
  reach vulnerabilities behind links that a flat scan never saw. The crawl is
  read-only (GET only), bounded (pages, depth, links, forms, body size), and
  every candidate URL passes the deny-by-default scope check *before* it is
  fetched — a target cannot use a link to pull Paratz onto another host or a
  denied path. It is not a JS engine: JavaScript-built routes and captured
  XHR/fetch calls remain a later slice that drives the headless browser (like
  the real browser is ground truth for XSS). POST forms are discovered here and
  their fields are tested as request bodies (see the request-body slice above).
  `RunResult`
  gains `crawled_pages` and `discovered_forms`; the coordinator logs
  `discovery` and the crawler logs `crawl_done`/`crawl_error`; the report and
  CLI now describe the crawl honestly. Discovery runs only on the unrestricted
  `paratz scan` path and only when the impact level permits exploitation — under
  a reviewed plan nothing is attacked that the user did not see, and `impact=off`
  sends no crawl traffic. New offline fixture `tests/fixtures/crawl_app.py` and
  `tests/test_discovery.py` (10 tests). Safety controls unchanged.
- "Threat model" screen in `paratz serve` (`#/plan`), the consent surface
  between New scan and Live run: the plan of every test the scan would run
  (SQL injection and reflected XSS per query parameter, IDOR per parameter and
  account pair), each with why it applies, how it is proven and its impact;
  tests that cannot run are shown with the reason. Untick tests, then
  "Approve & run": only the approved tests run (`Coordinator(approved=...)`,
  new `plan.py`), the choice is recorded in the audit log (`plan_approved`),
  and the model is not asked for extra IDOR parameters the user did not see.
  The launch API checks the approved ids against the plan. `paratz scan` is
  unchanged (no plan: every test runs).
- "Live run" screen in `paratz serve` (`#/live`): the scan in progress, built
  only from its audit log — coverage per class (points tested out of planned),
  the short-lived workers and their outcome, what is proven, still being
  checked (consensus), or dropped. A **Stop scan** button stops the scan after
  the worker in progress; nothing new is sent, the report is still written,
  and the run is recorded as `stopped` (its untested points listed, never
  counted as tested). The coordinator now logs a `stage` event with the number
  of points each class will test, and the dashboard shows the scan being run
  as `running`. Launching from New scan opens this screen.
- "New scan" screen in `paratz serve`: enter a target, see the rules of
  engagement it will run under and whether the target is in scope (checked
  live), optionally lower the impact level, name the output folder, confirm
  authorization, and launch; the scan's progress and result appear on the same
  screen, with a link to its detail view. Launches use the same `Coordinator`
  as `paratz scan` (new `scanning.run_scan`), read the RoE from
  `paratz.roe.json` without ever editing it, can only lower the impact level,
  run one at a time, and always write into a new folder under the runs
  directory. The single write endpoint (`POST /api/scans`) needs a per-server
  token, a JSON body and a matching `Origin`, accepts only local clients, and
  is off when the UI listens beyond 127.0.0.1 or with `paratz serve --read-only`.
- Onboarding. `paratz setup` is a guided, re-runnable first run (checks the
  machine, offers a model that fits it, writes the rules of engagement; never
  overwrites). `paratz doctor [--json]` checks the setup and names the next
  step. `paratz` alone prints a welcome. The dashboard adds a first-visit guide,
  a getting-started checklist derived from the files on disk, contextual tips,
  and a "This machine" card; the CLI prints one rate-limited tip after a scan
  (`PARATZ_NO_TIPS=1` to disable).
- Host-sized models (`hostinfo`, `llm.sizing`): RAM / free memory / GPU memory
  detection (stdlib only) and a model suggestion that never exceeds what the
  machine can hold (CPU capped at 7B; offline below ~2 GB;
  `PARATZ_MODEL_BUDGET_GB` to lower it). `init-models` uses it by default
  (`--model` to choose), and `models`, `doctor` and `scan` warn when a
  configured local model is too big.
- `paratz serve`: a local, read-only web UI (standard library only) with a
  dashboard of past scans read from the output directories (`audit.jsonl`,
  `findings.sarif`) and a detail view per scan. Binds to 127.0.0.1 by default,
  checks the `Host` header (DNS-rebinding defence), serves a fixed set of files
  with a strict Content-Security-Policy, and loads nothing from the internet.

### Security
- Scope could be bypassed: redirects are now followed only to locations the
  RoE authorizes; `denied_paths` matches a normalized path (percent-decoding,
  `//`, `.`/`..`), and `/x/*` also denies `/x`; matching is case-insensitive
  on every OS; allow-list host patterns are limited to an exact host or
  `*.domain`; only `http`/`https` URLs are in scope.
- URLs carrying credentials (`user:pw@host`) are refused: they would end up
  in the audit log and the report. Session headers go in the RoE accounts.
- `paratz serve`: the HTTP handler times out idle connections after 30 s, so
  a client that never sends its body cannot hold a thread.

### Fixed
- A network failure no longer crashes the CLI: the point is recorded, the
  report and SARIF are still written, and `scan` exits **4** (incomplete).
- Malformed RoE files give a clean error (exit 2) instead of a traceback.
- RoE values are validated: `allow_destructive` must be a JSON boolean (the
  string `"false"` used to mean true), `max_requests_per_second` must be a
  finite number > 0 (0 used to disable rate limiting), CIDRs must be valid.
- The unedited `init-roe` template (placeholder authorizer or example
  accounts) is refused instead of scanning.
- Testing one query parameter keeps the request's other parameters (they used
  to be dropped, which could hide an injection), for SQLi, IDOR and XSS.
- Output says "candidate endpoints … not fetched" instead of "mapped": the
  mapper lists paths, it does not crawl yet.
- CI checks formatting (`ruff format --check`, pinned ruff version).
- Honest run statuses (GUI QA pass): a scan at impact level `off` is
  `map-only` (points listed, nothing attacked, "tested 0") instead of
  `complete`; a scan whose approved plan left tests out is `partial`, and the
  report lists them under "Left out of the plan" (`run_end` records
  `exploitation` and `not_selected`).
- `paratz serve` on a fresh project creates the `paratz-out` folder (not in
  read-only mode) instead of refusing to start.
- Live run: the proven count matches the final result once the scan ends
  (proofs of the same flaw are merged, and this is said); a scan started from
  the CLI is picked up while the screen is open; the dashboard reloads when a
  scan finishes.
- The guide and the empty dashboard point to the New scan screen, not only
  the CLI; the plan can be reviewed in read-only mode.
- New scan: targets over 2048 characters are refused in the preview, not only
  at launch; IPv6 targets get an `ipv6-` run name.
- Durations over an hour read `1h05m`; the model column shows `offline` for
  the offline stub; focus moves to the heading on each screen change; long
  paths wrap on small screens.

## [0.3.0] - 2026-12-08

Milestone v0.3 (see `docs/DEVELOPMENT-PLAN.md`): IDOR with A/B accounts, reflected
XSS proven by a headless browser, multi-agent consensus, and cross-source
de-duplication. An optional per-task model "head" (ADR-0007) landed alongside and
powers the model-guided detection steps; Paratz still runs fully offline on the
deterministic stub, and every finding is still proven before it is reported.

### Added
- **Multi-agent consensus and de-duplication** (new `src/paratz/consensus.py`).
  Consensus (an XBOW idea): each detection can run several times and a finding is
  kept only on a quorum (strict majority by default), set per run with
  `consensus_runs` in the rules of engagement (default `1` = a no-op fast path,
  behaviour unchanged). Paratz's validators are deterministic, so this guards
  against *flaky targets* (caching, load balancers, timing) and yields a
  principled `confidence = agreements / runs`. De-duplication merges findings that
  share a *signature* into one, combining evidence, keeping the highest severity,
  and recording `occurrences`; the clearest case is a horizontal IDOR found once
  per attacker/victim direction, which now collapses into a single endpoint
  finding carrying both directions' evidence. Neither mechanism can turn an
  unproven candidate into a finding — both only ever filter or merge findings a
  validator already proved. The coordinator wraps each detection stage (SQLi,
  IDOR, XSS) in `run_with_consensus` (a fresh ephemeral worker per run) and
  de-dups before building the `RunResult`; `Finding` gains `signature` and
  `occurrences`, the Markdown report and SARIF export surface both, and
  consensus/dedup are audited.
- **Reflected XSS, proven by a headless browser** (CWE-79). A new `XssAgent` and
  `XssValidator` prove XSS by **execution, not reflection**: a `BrowserProbe`
  loads the page with a payload that calls a unique marker and reports whether it
  fired. Implementations: `PlaywrightBrowserProbe` (real headless Chromium,
  optional `[browser]` extra) for live scans; `InProcessBrowserProbe`, a
  deterministic offline stand-in that parses HTML to decide whether a browser
  *would* run the marker, so the suite proves the logic with no browser; and
  `NoopBrowserProbe`, the safe default (XSS runs but proves nothing until a real
  browser is supplied, enabled via `build_browser` / the CLI, disabled with
  `scan --no-browser`). A model-guided step (cited brief in `knowledge/xss.py`
  from OWASP WSTG / PortSwigger / HackTricks / PayloadsAllTheThings) chooses which
  injection contexts to try; **Paratz builds every payload from a fixed template
  that only calls the marker**, so no model output becomes script and nothing
  destructive runs. Verified both offline (in-process probe vs a
  vulnerable/escaped/attribute fixture) and against a **real headless Chromium**
  (an opt-in integration test). Coordinator spawns one ephemeral XSS worker per
  injection point; `RunResult.xss_points_tested` added.
- **IDOR with A/B accounts, proven deterministically** (CWE-639). A deterministic
  **cross-account differential validator** proves the flaw only when an attacker
  account reads a victim account's object byte-for-byte while each account's own
  object differs (the per-owner guard keeps public/static pages from being
  flagged), and requires the behaviour to reproduce. Added an ephemeral
  `IdorAgent`, an `Account` model in the rules of engagement (with the `init-roe`
  template documenting it), per-request auth headers on the `HttpClient` (the
  Paratz traffic tag can never be dropped), and coordinator wiring that spawns one
  worker per attacker/victim/object combination when two or more authorized
  accounts are provided. Verified offline against a new in-process account-based
  fixture.
- **Model-guided IDOR reference-parameter step, grounded in methodology.** The
  coordinator's IDOR stage can ask the routed model (idor role) which request
  parameters look like direct object references, using a cited brief in
  `src/paratz/knowledge/idor.py` (OWASP WSTG-ATHZ-04 / API BOLA, PortSwigger,
  HackTricks, PayloadsAllTheThings). This lets Paratz recover a reference the URL
  did not carry (e.g. `id` on a bare `/profile`) and prove the IDOR. **Safety:**
  the model only names parameters (sanitized to safe identifiers, capped); Paratz
  still probes with the **real object ids the authorized accounts own**, sends
  only read-only GETs, and the deterministic cross-account oracle proves every
  finding — so the model cannot forge a victim id, invent a finding, or turn a
  safe endpoint into a false positive (all covered by tests). The model is only
  consulted when two or more accounts make IDOR runnable; offline (empty stub)
  behaviour is unchanged.
- **Model-guided SQLi payload step, grounded in methodology.** The `SqliAgent` can
  ask the routed model (sqli role) which injection *context shapes* to try, using
  a curated best-practice brief in `src/paratz/knowledge/sqli.py` distilled from
  OWASP WSTG, PortSwigger, HackTricks and PayloadsAllTheThings (see
  [docs/methodology-sources.md](docs/methodology-sources.md)). **Safety by
  construction:** the model only picks a (boundary, terminator) shape from a
  whitelist; Paratz builds the probe, always as the non-destructive `1=1`/`1=2`
  boolean differential, so no model output — however adversarial — can introduce
  destructive SQL (verified by a test that feeds a `DROP TABLE` boundary and
  confirms it is dropped). The deterministic oracle still does all proving, so the
  model cannot create a false positive. Defaults always run first, so offline
  behaviour is unchanged.
- **First live model call**: the `MapperAgent` can call `ctx.ask(...)` with the
  recon role to ask the routed model for extra likely paths, proving the routing
  end to end. The model only *suggests*: every suggested path is sanitized (full
  URLs reduced to a path, junk/prose dropped, count capped) and run through the
  deny-by-default scope check in code, so a wrong, confused, or adversarial reply
  can never pull the mapper off-target. A provider error degrades to the
  deterministic default list. Offline (empty stub reply) behaviour is unchanged.
- **Per-task model routing** (ADR-0007). Each task role (coordinator,
  `worker:<class>`, code) can run on its own model: a strong hosted model such as
  Claude as the "head" (coordinator), cheaper local models as the workers. A
  `RoutingProvider` resolves exact role → family → default; a LiteLLM-backed
  provider (lazy-imported, optional `[llm]` extra) reaches any model. Configure
  with a `paratz.models.json` file (`paratz init-models`, `scan --models`) or
  `PARATZ_*` env vars; `paratz models` shows the routing. **API keys are read from
  the environment, never stored in the config.** With nothing configured Paratz
  still runs fully offline on the deterministic stub — powering up with a hosted
  model is strictly optional. The chosen routing is recorded in the audit log.
  Also recorded a proposed MCP control surface (ADR-0008, not yet built).

## [0.2.0]

### Added
- v0.2 exploitation path: a real coordinator that spawns one ephemeral worker
  per injection point, an `HttpClient` abstraction (live `urllib` client that
  tags and rate-limits its traffic, plus an in-process client for offline
  tests), and SQL injection end to end with a **deterministic boolean-based
  differential validator** (no reliance on error strings; the behaviour must be
  reproducible before it is believed). A SQLi finding is born EXPLOITED or not
  at all. Verified offline against an in-process vulnerable fixture, and the
  mapper now maps conventional paths from the host root.

## [0.1.0]

### Added
- v0.1 skeleton: CLI (`version`, `init-roe`, `scan`), rules-of-engagement
  loader, deny-by-default scope authorization, findings model with a
  prove-before-report rule, SARIF 2.1.0 export, Markdown report, append-only
  audit log, and the coordinator / agent / sandbox / LLM interfaces with a
  mapping-only MapperAgent. Runs offline; no API key or Docker required.
- Project foundation: AGPL-3.0 license, governance files, responsible-use
  policy, CI (unittest on Python 3.11–3.13 + ruff), PRD, architecture, ADRs,
  and threat model.
