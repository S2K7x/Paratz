# Paratz

**Open-source, non-commercial AI penetration testing tool.** Paratz runs
autonomous agents that map an authorized target, find vulnerabilities, **prove**
each one with a reproducible proof of concept, and help fix it. It is built by
**merging the best ideas and code from existing projects** rather than
reinventing the wheel.

> Status: early build, **v0.6**. It proves SQL injection, IDOR, reflected XSS,
> privilege escalation, mass assignment and GraphQL authorization flaws, and runs
> offline (no API key, no Docker). So far it is tested against its own fixtures
> only; a baseline on public vulnerable apps is still open.

The project language is **English**.

## Quick start

```bash
# tests (standard library only — nothing to install)
PYTHONPATH=src python -m unittest discover -s tests -v

# first run: checks this machine, suggests a model that fits it, writes the
# rules of engagement (safe to re-run; never overwrites a file)
PYTHONPATH=src python -m paratz setup

# where am I, what's next? (machine, model fit, Ollama, RoE, browser, scans)
PYTHONPATH=src python -m paratz doctor

# scan an AUTHORIZED target, then open the dashboard
PYTHONPATH=src python -m paratz scan --target http://localhost/ --roe paratz.roe.json --out-dir paratz-out/first
PYTHONPATH=src python -m paratz serve
```

The dashboard opens with a short guide (what Paratz does, what "proven" and
each scan status mean, what this machine can run) and a getting-started
checklist that ticks itself off from the files on disk. Tips then appear when
they become relevant (a refused or incomplete scan, several scans sharing a
folder, running in CI). In the terminal, one short tip may follow a scan; set
`PARATZ_NO_TIPS=1` to turn them off (they are always off when `CI` is set).

### GitHub Action

The repository is also an action. It runs `paratz scan`, fails the job when a
proven finding reaches `fail-on`, and can send the findings to code scanning:

```yaml
name: Paratz
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * 1"
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only for upload-sarif
    steps:
      - uses: actions/checkout@v4
      - uses: S2K7x/Paratz@main   # better: pin a commit SHA
        env:
          PARATZ_ALICE_PASSWORD: ${{ secrets.PARATZ_ALICE_PASSWORD }}   # see fields_from_env
        with:
          target: https://staging.example.com/
          roe: paratz.roe.json
          fail-on: high
          upload-sarif: "true"
```

- **The rules of engagement stay the authorization.** The file must be in the
  checkout (keep secrets out of it, use `fields_from_env`), and a target outside
  its scope fails the job. `target` never widens the scope. Whoever can change
  that file or the workflow can change what is scanned, so review such changes,
  and do not run this on pull requests from people you do not trust.
- Other inputs: `openapi` (JSON files, one per line) and `out-dir`. Outputs:
  `exit-code`, `status`, `proven`, and `report`, `sarif` and `proofs` (paths).
- The job also fails when the scan is refused (3) or incomplete (4). Only a scan
  that ran to its end and tested something is uploaded, because code scanning
  closes every alert that a new upload does not list. A closed alert means "not
  proven in the last scan", which is not a proof that it is fixed. To get that
  proof, give the `proofs` output of an earlier run back as the `retest` input: a
  finding that can neither be proven again nor shown to be fixed then makes the
  scan incomplete, so nothing is uploaded. Keep that file somewhere private.
- **Logs and artifacts of a public repository are public.** The job summary has
  counts only, but the log can show URLs that failed. The report is not uploaded;
  if you add that step yourself, remember that it describes how to exploit each
  flaw, and never upload `audit.jsonl` from a public repository.
- XSS is not tested (the action installs no browser), and no AI model is used.
- In code scanning, a finding is filed under the URL's path, such as `api/users`.
  That is not a file in your repository, so no source code is shown.

### Is it fixed? Replaying the proof

Each scan writes `proofs.json` next to its report. After a fix, replay it:

```bash
paratz retest --proofs paratz-out/first/proofs.json --roe paratz.roe.json
```

| Result | Meaning |
|---|---|
| *still there* | the same validator proved the flaw again (*came back* if it had been fixed) |
| *fixed* | the attack is refused **and** the legitimate request next to it still works |
| *not concluded* | neither, with the reason: an expired session, a page that is gone, a firewall, an unreachable server... |

The exit code is 1 when a finding at `--fail-on` is still there, 4 when something
was not concluded, 0 when everything is fixed.

- **Later scans check again.** A scan into the same `--out-dir` replays the
  findings of earlier scans of that target that it did not prove itself, fixed ones
  included. From another folder, name the file: `paratz scan ... --retest FILE`.
  To stop checking a finding (say, its page was removed on purpose), delete its
  entry from the file.
- **Scans started in the web UI do not replay**, because the reviewed plan does not
  list it.
- The file has URLs, parameters, object ids, other form fields and the *names* of
  accounts. Sessions, passwords and private texts are not in it: they come from the
  rules of engagement again, and so do scope, impact level and the permission to
  change data. It does say where the target is vulnerable, so keep it as private as
  the report, and only replay files you trust.
- A role's refusal counts as *fixed* only if its session is shown to be alive. Give
  the account a `login`, or add an access rule for a page that role may read, such
  as `{"path": "/home", "roles": ["admin", "user"]}`.
- *Fixed* means that this proof, and Paratz's standard variants of it, no longer
  work. It does not say that no other attack does.

### Launching a scan from the browser

The **New scan** screen (`#/new`) launches the same scan as `paratz scan`. It
shows the rules of engagement from `paratz.roe.json` (read-only: authorization
stays a deliberate edit of that file), checks the target against the scope as
you type, lets you lower — never raise — the impact level, and writes each scan
into a new folder under the runs directory. Only one scan runs at a time.

Before anything is sent, the **Threat model** screen (`#/plan`) lists every
test the scan would run — per query parameter and, for IDOR, per account pair —
with why it applies and how it is proven. Untick what you don't want, then
approve: only the approved tests run, and the choice is written to the audit
log.

If the target URL carries no parameters (or you want the rest of the app),
click **Discover inputs** first. Paratz runs the same read-only crawl as
`paratz scan`: GET requests only (plus one introspection query per GraphQL
endpoint you name without a schema file), each URL checked against your scope, bounded,
written to `plan-discovery.audit.jsonl` in the runs directory. Every link
parameter, form field, JSON field and REST-style path id it finds becomes its
own row, per test class and account pair. The scan then reuses that reviewed
crawl and does not crawl again, so only inputs you saw and approved are
attacked. Discovery is not offered at impact `off`. A changed RoE, or a crawl
older than 30 minutes, has to be discovered again. Accounts that log
themselves in are rows too, because a login sends credentials. Untick one and
that account does not log in and is left out of the scan.

Once launched, the **Live run** screen (`#/live`) follows the scan from its
audit log: coverage per class, the workers, and what was proven or dropped.
**Stop scan** ends it after the worker in progress; the report is still
written and the scan is marked `stopped`.

Launching is only possible from this machine: the UI must listen on 127.0.0.1
(the default), and each launch carries a per-server token. Start the UI with
`paratz serve --read-only` to turn launching off entirely.

### Testing an API from its specification

An API often has no pages to crawl. Give Paratz its OpenAPI 3.x or Swagger 2.0
file and the declared parameters and body fields are tested too:

```bash
PYTHONPATH=src python -m paratz scan --target https://staging.example.com/ \
  --roe paratz.roe.json --openapi openapi.json
```

For the web UI, name the file in `paratz.roe.json` instead (`"api_specs":
["openapi.json"]`, relative to that file); **Discover inputs** then lists its
inputs too. JSON works out of the box; YAML needs `pip install 'paratz[yaml]'`.

The specification never decides where requests go: the host in its `servers` is
ignored, URLs are built on your `--target`, and each one must be in scope. Only
`GET` operations and `POST` bodies are tested. **A `POST` can create data**, so
list operations you do not want called under `denied_paths`. The report lists
every operation and input that was not tested.

### Using the source code (Flask)

A crawl only finds what the application links to. If you have its source, Paratz
reads the routes and the parameters their handlers use, and tests the ones the
crawl missed:

```bash
PYTHONPATH=src python -m paratz scan --target https://staging.example.com/ \
  --roe paratz.roe.json --source ../shop
```

For the web UI, name the folder in `paratz.roe.json` instead (`"source_dirs":
["../shop"]`, relative to that file).

The code is parsed, never imported or run. It only says where to look: a finding
still has to be proven against the live application. The report lists the routes
found only in the source, live paths no route explains, and everything that could
not be read or was not tested.

- Only Flask is supported: `route` and its shortcuts, `add_url_rule` and
  blueprints, nested ones too. Class-based views and computed paths are listed as
  not read.
- Routes whose path, handler or input name suggests a change of data (`delete`,
  `reset`, `logout`, ...) are left out. That check only looks at names, and **a
  `POST` can create data**, so list what must not be called under `denied_paths`.
- Paratz also looks for a login or role check on each `GET` route: decorators,
  `before_request` functions, tests in the handler. Routes without one are listed as
  *no check recognised*. That is not a finding, since many pages are public. If one
  is not, cover it with `access_rules` (next section), and Paratz tests it.
- An application served below a path (`https://host/shop/`) is not supported yet:
  its routes are looked for at the root of the host.

### Roles: can a user reach the admin pages?

Paratz can check whether a role reads pages meant for others. Only you know who
is *meant* to read what, so declare it in `paratz.roe.json`: a `role` on each
account, and `access_rules`:

```json
{
  "accounts": [
    {"name": "root", "role": "admin", "headers": {"Cookie": "session=..."}},
    {"name": "alice", "role": "user", "headers": {"Cookie": "session=..."}, "owned_object_ids": ["1"]}
  ],
  "access_rules": [
    {"path": "/admin/export", "roles": ["admin"], "restricted_text": "Export of all accounts"},
    {"path": "/admin/*", "roles": ["admin"]},
    {"path": "/news/*", "all_objects": ["user", "admin"]}
  ]
}
```

- `roles`: the only roles meant to read the path. Every other role you declared
  requests each page there, and an escalation is reported only if it gets
  exactly what the allowed account gets, twice, while an anonymous request and a
  request for a page that does not exist do not.
- `restricted_text` (optional, with `roles`): a text that only the restricted
  page contains, as it appears in the page's source. Paratz then also requests
  the page **without logging in**, shown as the role `anonymous`. Pick
  something the login page and the menus do not show: a page open to everyone
  cannot be told from a login page otherwise. A missing login check is reported
  only if the reply is exactly the allowed account's, twice, contains the text
  and has no password field, while a page that does not exist lacks the text.
  Rules without it are listed as not tested without logging in.
- `all_objects`: roles meant to read every object there, whoever owns it. They
  are not tested for IDOR on that path. Two accounts with *different* roles are
  tested for IDOR only where such a rule applies, because an administrator
  reading a user's record is usually legitimate.

The first matching rule wins, separately for `roles` (with its
`restricted_text`) and `all_objects`. Paths match like
`denied_paths`, and a rule never widens the scope. The pages tested are the ones
a rule names exactly, the `GET` operations of an imported API specification, the
`GET` routes of the source code, and the target URL. **They are requested with the
allowed account's session too**, so put any `GET` that changes something under
`denied_paths`. A route from the source is held back if its code appears to change
data, but that check works on names and cannot see everything. Links found by the
crawler are not requested with that session.

The report shows one row per page and role: *escalation proven*, *denied*, *not
concluded* (with the reason) or *not tested*. A page that differs for each
reader, for example one that greets them by name, ends up as *not concluded*.

### Query parameters: object reference or page number?

`/invoice?id=2` and `/news?page=2` look the same from outside: each account gets
a different reply per value. Paratz therefore tests the query parameters it
*discovers* (links, `GET` forms, API specifications) for IDOR only against
accounts that declare a `private_text`:

```json
{"name": "bob", "headers": {"Cookie": "session=..."}, "owned_object_ids": ["2"], "private_text": "bob@corp.example"}
```

Pick a text that only this account's own objects contain, as it appears in the
page's source (at least 4 characters, not part of an object id): an email
address or an IBAN, not a name that a shared page may show. An IDOR is reported
only if the other account gets the owner's exact reply with that text, while its
own object and a request without credentials do not have it. The proof is as
good as the text you give. It is not written to the audit log or the report.

These requests carry the accounts' sessions, so **put any `GET` that changes
something under `denied_paths`**. As a second safeguard, a discovered query
parameter on a URL whose name suggests a change or a logout
(`/cart/delete?id=1`) is not tested for IDOR. The same goes for discovered path
ids and body fields (`/item/1/delete`, a form with `action=delete`). The report
lists what was left out. The check only looks at names, and it does not apply to
parameters in the target URL itself. Path ids, body fields and those parameters
need no `private_text`.

### GraphQL: who can read which object and field?

A GraphQL API is one URL, so name it, and say which fields are reserved:

```json
{
  "graphql": [
    {"path": "/graphql", "restricted_fields": {"User.salary": ["admin"], "Query.auditLog": ["admin"]}}
  ]
}
```

Paratz asks the endpoint for its schema with one introspection query, without
credentials. If introspection is off, save its JSON result elsewhere and add
`"schema": "schema.json"` (relative to the rules file; SDL is not supported).

- **Objects.** For each query that takes an object id (`order(id: ID!)`), one
  account asks for another's objects. As with query parameters, the owner needs
  `owned_object_ids` and a `private_text`; the finding names the field that leaks.
- **Fields.** `restricted_fields` lists the only roles meant to read
  `Type.field`. Every other declared role, and a request without credentials,
  reads it through up to four query paths. A finding needs the same value on the
  same object as the allowed role gets, twice, so a masked value does not count.
  The rule covers an account's own record too: leave a field out if users may
  see their own value.

Only `query` operations are sent, never a mutation. Queries whose name suggests a
change (`deleteUser`) are skipped. **Queries run with the accounts' sessions,
including the allowed role's**, so if a query changes something in your API,
do not name the endpoint. The report lists what was not tested: queries that need
other arguments, unions, and rules no query reaches.

### Mass assignment: can a user promote itself? (changes data)

Some APIs store every field they are sent, so adding `"role": "admin"` to a
profile update makes the user an administrator. This can only be proven by
writing, so **it is off unless you ask for it twice**: `allow_destructive`, and an
entry that names the endpoint, the account and the fields:

```json
{
  "allow_destructive": true,
  "mass_assignment": [
    {"path": "/api/users/{id}", "account": "alice", "fields": {"role": "admin", "is_admin": true}}
  ]
}
```

- `path`: receives a `PATCH` with one field at a time. `{id}` is the first of the
  account's `owned_object_ids`; other ids are refused. A name in the path
  (`/api/users/bob`) cannot be recognised as an id, so check that it is the
  account's own.
- `fields`: what this account must *not* be able to set, and the value to try.
- `read_path` (optional): the `GET` that returns the stored object as JSON, if it
  is not `path`. `object` (optional): where the object is in the reply, for
  example `"data.user"`.

Paratz reads the field, writes the value, reads again, and puts the original
value back. A finding needs the second read to show the new value; the reply to
the `PATCH` is not trusted. If the field cannot be read first, nothing is written.
If the original value cannot be put back, the command prints a warning
and the report has a **Restore by hand** section with the value to set. The original value is also in the audit log.

Use a test system and a throwaway account: emails, webhooks and other side
effects cannot be undone. Updates through `PUT` or `POST` are not tested. See
[ADR-0009](docs/adr/0009-tests-that-change-data.md).

### Test accounts that log themselves in

Authorization tests (IDOR) need two or more accounts in `paratz.roe.json`. An
account can carry a pasted session header, but that expires mid-scan; instead
give it a `login` block and Paratz logs in itself and logs in again when the
session expires (at most `max_refreshes` times, default 3):

```json
{
  "name": "alice",
  "owned_object_ids": ["1"],
  "login": {
    "url": "https://staging.example.com/login",
    "fields": {"username": "alice"},
    "fields_from_env": {"password": "PARATZ_ALICE_PASSWORD"},
    "failure_marker": "Invalid credentials"
  }
}
```

The session is taken from the reply's `Set-Cookie` cookies, or, with
`"encoding": "json"` and `"token_json_field": "data.token"`, from a token in a
JSON reply (sent as `Authorization: Bearer ...`). The login URL must be in
scope, passwords can stay in environment variables, and neither credentials
nor sessions are written to the audit log or report. A failed login leaves that
account out and is reported as an error.

### A model that fits the machine

Paratz never suggests a local model the host cannot run. It measures RAM, free
memory and GPU memory (NVIDIA via `nvidia-smi`, Apple Silicon unified memory),
then picks the largest Qwen2.5-Coder size (1.5B → 32B, 4-bit as Ollama ships
them) whose memory need — download size + ~20% + context — fits the budget:
90% of VRAM on a GPU, or half the RAM on a CPU (capped at 7B there, as bigger
models are too slow on a CPU). Below ~2 GB it stays on the offline engine. Set
`PARATZ_MODEL_BUDGET_GB` to leave memory free for other work. `paratz models`,
`paratz doctor` and `paratz scan` warn if a configured local model is too big.

### Models (optional — runs offline by default)

Out of the box Paratz uses a deterministic offline stub: no API key, nothing to
install. To do real reasoning you route each task to a model. The coordinator is
the **head** (give it a strong model such as Claude if you like); the workers are
the **departments** (cheap local models are fine — a deterministic validator
proves every finding regardless). API keys are read from the environment, never
stored in config.

```bash
# see the current routing (offline stub unless configured)
PYTHONPATH=src python -m paratz models

# simplest "power up": a strong head, workers stay local/offline
export ANTHROPIC_API_KEY=...            # read from the environment, never stored
export PARATZ_COORDINATOR_MODEL=anthropic/claude-opus-4-20250514
PYTHONPATH=src python -m paratz scan --target http://localhost/ --roe paratz.roe.json

# full control: a config file mapping each role to a model
PYTHONPATH=src python -m paratz init-models   # writes paratz.models.json, sized to this machine
PYTHONPATH=src python -m paratz scan --target http://localhost/ --roe paratz.roe.json --models paratz.models.json
```

Install the model backend with `pip install 'paratz[llm]'` (LiteLLM — any
provider, incl. local Ollama/vLLM). See
[docs/adr/0007-model-routing.md](docs/adr/0007-model-routing.md).

### Headless browser (for XSS)

XSS is proven by **execution in a real browser**, not reflection. Install the
browser backend with `pip install 'paratz[browser]'` (Playwright). A scan uses it
automatically; pass `scan --no-browser` to skip XSS. If a Chromium lives outside
the Playwright cache, point at it with `PARATZ_BROWSER_EXECUTABLE=/path/to/chrome`.
Without a browser the XSS stage runs but reports nothing (it never guesses).

Only test systems you are authorized to test — see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).
Paratz refuses to run without a rules-of-engagement file and enforces its scope
(deny-by-default) in code.

## How it is built

| Doc | What |
|---|---|
| [docs/PRD.md](docs/PRD.md) | Product requirements for the 1.0 target |
| [docs/architecture.md](docs/architecture.md) | Coordinator + ephemeral workers + validators |
| [docs/adr/](docs/adr/) | Architecture decisions (base, language, license, models, sandbox, findings) |
| [docs/threat-model.md](docs/threat-model.md) | Threats to Paratz itself and the controls |
| [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md) | The pipeline, phase by phase, with gates |
| [DECISIONS.md](DECISIONS.md) | Project decisions |
| [ROADMAP.md](ROADMAP.md) | High-level direction |

## Research

The `research/` folder holds the market and open-source study Paratz is based on
(competitors, open-source projects, architectures, validation techniques,
market, legal, and the merge matrix). Start with
[`research/00-summary.md`](research/00-summary.md).

## Code layout

```
src/paratz/        core package (coordinator, scope, roe, findings, sarif, audit, http, openapi, source, guards, whitebox, graphql, ci)
  llm/             model-agnostic provider interface: per-task routing (head vs
                   workers), LiteLLM backend, offline stub, config/env builder
  sandbox/         isolated tool execution (+ safe no-op)
  agents/          worker agents (mapper, sqli, idor, access, graphql, xss, massassign)
  validators/      deterministic prove-before-report checks (sqli, idor, access, graphql, xss, massassign)
  browser/         headless-browser probes: XSS proof + JS-aware crawl (playwright + offline stand-in)
  knowledge/       cited methodology briefs that ground the model (sqli, idor, xss)
tests/             standard-library unit tests (+ in-process vulnerable fixture)
action.yml         GitHub Action around `paratz scan`
docs/              PRD, architecture, ADRs, threat model, plan
```

## License

[AGPL-3.0-or-later](LICENSE). See [docs/adr/0003-license-agpl.md](docs/adr/0003-license-agpl.md)
for why, and [THIRD_PARTY.md](THIRD_PARTY.md) for reused code.
