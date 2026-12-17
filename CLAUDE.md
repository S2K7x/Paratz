# CLAUDE.md — working guide for Paratz

Paratz is an open-source (**AGPL-3.0**), non-commercial, **local-first** AI
penetration tester: it maps an authorized target and **proves** each
vulnerability with a deterministic, reproducible proof-of-concept before
reporting it. Orientation lives in `README.md`, `docs/architecture.md`,
`docs/DEVELOPMENT-PLAN.md`, `ROADMAP.md` and `DECISIONS.md`.

## Ground rules — never weaken these

- **Prove before report.** Only `Status.EXPLOITED` findings are reported;
  deterministic validators, not an LLM, confirm exploitability.
- **Scope is deny-by-default, enforced in code.** Never widen scope from a model
  prompt; respect the rules of engagement, impact level and non-destructive
  default.
- **Core stays stdlib-only and runs offline.** Heavy integrations (LiteLLM,
  Playwright, Docker) go behind optional extras.
- **English only** (code, comments, docs, PRs). Keep every version green on the
  test bench; a new slice must never regress the baseline.

## Working routine — run this for every increment

Each time you advance the build by a self-contained slice:

1. Make the smallest runnable change; add tests for the new behaviour.
2. **Verify:** `PYTHONPATH=src python -m unittest discover -s tests` is green,
   and `ruff check .` is clean. Everything offline, deterministic, stdlib-only.
3. Write the daily log `docs/daily-log/YYYY-MM-DD.md` (what shipped, which safety
   rule was preserved, the verification numbers, and what's next).
4. Update `docs/DEVELOPMENT-PLAN.md` (the slice-shipped paragraph) and
   `ROADMAP.md` when the version state changed.
5. **Update the status dashboard** (see below) so it stays true.
6. Commit on the development branch, push, and open or refresh a **draft** PR.

## Status dashboard — update after every run

A Claude artifact mirrors project status for the maintainer to follow at a
glance. Keep it in sync as the last content step of every increment.

- **Title:** Paratz — Project Status
- **Slug:** `6eb097bf-c7ca-41ef-b708-e37b9535bf3c`
- **URL:** https://claude.ai/artifact/EfmfgKJBiAXRrdJo3rL4su

It is a self-contained page whose data lives in **one JSON block**
(`<script id="paratz-status" type="application/json">`). A renderer in the page
draws everything from that JSON, so an update is a small, surgical edit — no
layout changes needed. To update:

1. `mcp__claude-artifacts__get_artifact` with the slug → read the live `version`.
2. `mcp__claude-artifacts__edit_version` with the slug, that `version` as
   `base_version`, and small `old_text` → `new_text` edits **inside the JSON
   block**. The JSON must still parse.

Refresh whatever changed:

- `version`, `versionNote`, `phase`, `phaseNote`.
- `lastUpdated` → today's date; `lastUpdatedBy` → one line on what changed.
- `metrics[]` values: tests passed / skipped, v0.4 slices shipped, open PRs.
- `roadmap[]` `status` fields (`done` | `active` | `planned`).
- `focus.shipped[]` / `focus.remaining[]` (move an item across as it lands).
- `coverage.rows[].cells[]` — one of `done` | `planned` | `na` per transport.
- Prepend a one-line entry to `recent[]` (newest first; keep ~6).

If the artifact tools (`mcp__claude-artifacts__*`) aren't available in a given
session, skip this step and say so — don't block the increment. The **repository
is the source of truth**; the dashboard is only a human-readable mirror of it.
