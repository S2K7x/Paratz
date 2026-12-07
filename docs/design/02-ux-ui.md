# Paratz — UX / UI design

> The "what" is `01-feature-blueprint.md`. This is the "how it feels". It covers
> two surfaces: the **CLI/TUI** (primary, 1.0) and an **optional local web UI**
> (self-hosted, "Could" → LATER). A clickable mockup of the web UI lives at
> [`mockup.html`](mockup.html) — open it in a browser.
>
> Design principle, from our three bets (`01` §14): **the proof is the hero.**
> Every screen leads the eye to "here is the evidence, run it yourself." We show
> fewer, prouder findings — never a wall of maybes.

---

## 0. Who's looking, and where

| Persona | Primary surface | What they want in 10 seconds |
|---|---|---|
| Developer running it locally | CLI | "Did it find anything real, and how do I fix it?" |
| Security engineer / small team | CLI + local web UI | "Show me the proven findings and the decision log." |
| CI (GitHub Action) | Annotations + SARIF | "Pass or fail, and why, inline on my PR." |
| Contributor / auditor | Audit log + web UI | "Show me exactly how it decided and proved this." |

No persona is a "buyer" — there is no pricing screen, no seat management, no
billing. That absence is deliberate (identity, `01` §11).

---

## 1. The CLI / TUI (primary surface)

Paratz is CLI-first. The terminal experience must stand on its own — the web UI
is a bonus, never a requirement.

### 1.1 Invocation

```bash
paratz scan https://staging.example.com \
  --roe roe.yaml \            # mandatory rules of engagement
  --repo ./src \              # optional white-box context
  --spec openapi.json \       # optional map seed
  --impact moderate \         # off | moderate | deep
  --report report.md --sarif out.sarif
```

RoE is **mandatory** — no scan without an authorization file. This is the first
UX decision and the most important one: friction here is a feature.

### 1.2 Live run (TUI) — merges XBOW's coordinator view + RunSybil's "specialists/coverage"

A compact, always-honest status panel. No fake progress bars; it shows real
state.

```
 Paratz · scan#7a3f · https://staging.example.com · impact: moderate     [q]uit [p]ause [!]PANIC
 ────────────────────────────────────────────────────────────────────────────────────────────
 Phase  ▸ Attack            map ✓ 214 endpoints · threat-model ✓ 11 items · budget 38% used
 ────────────────────────────────────────────────────────────────────────────────────────────
 Coverage        IDOR ███████░░  SQLi █████████  XSS ████░░░░░  authn ██░░░░░░  (consensus ≥3)
 Workers (live)  #w12 SQLi /api/orders?id= · probing boolean oracle
                 #w13 IDOR /api/users/{id} · account A→B read
                 #w14 XSS  /search?q= · headless, exec-context canary
 ────────────────────────────────────────────────────────────────────────────────────────────
 Proven (2)      ● HIGH   SQLi   /api/orders   boolean-differential, 3/3 reproduced
                 ● MEDIUM IDOR   /api/users    cross-account read, 3/3 reproduced
 Dropped (9)     unproven candidates discarded — see --show-dropped
 ────────────────────────────────────────────────────────────────────────────────────────────
 Audit → .paratz/scan-7a3f/audit.log (append-only)
```

Key UX choices borrowed and filtered:
- **Coverage bars + consensus threshold** (XBOW ≥4, RunSybil "18/22 sub-areas") —
  shows *where* it has and hasn't looked, so "no finding" is trustworthy.
- **Live worker list** (XBOW/RunSybil) — each ephemeral worker, its one objective.
- **Proven vs Dropped split, always visible** — the moat on screen. Dropped count
  is shown but collapsed; the default view is only what's proven.
- **PANIC key** (`!`) front and centre (Aikido/XBOW kill switch).
- **Budget meter** (Cantina credits idea, but ours is token/time budget) — honest
  about cost, important for local-model users.

### 1.3 Result summary (on exit)

```
 Paratz scan#7a3f complete · 2 proven · 9 dropped · 6m12s · ~41k tokens (local: glm-4)
 ● HIGH    SQLi   /api/orders   CWE-89   CVSS 8.6   PoC: .paratz/scan-7a3f/poc/sqli-orders.py
 ● MEDIUM  IDOR   /api/users    CWE-639  CVSS 6.5   PoC: .paratz/scan-7a3f/poc/idor-users.py
 Report → report.md   SARIF → out.sarif   Re-test a fix → paratz retest scan#7a3f
```

Every proven finding ends in a **runnable PoC path** — the "run it yourself"
promise, concretely.

### 1.4 CI mode (GitHub Action)

- GitHub **annotations** inline on the diff (file:line from SARIF).
- A **check** that fails only on *exploited* findings at/above the gate severity.
- Job summary = the result table above, in Markdown.
- Scoped to the PR diff when `--repo` + base ref are given.

---

## 2. The optional local web UI (LATER)

Self-hosted (`paratz serve`), reads the same `.paratz/` run directory the CLI
writes. **No account, no cloud, no telemetry.** It is a *viewer and steerer*, not
a separate product. The mockup ([`mockup.html`](mockup.html)) shows five screens.

### Screen 1 — Dashboard / run history
- List of past runs: target, date, proven count, duration, model used, status.
- One big number: **proven findings open**. Not "issues found" — *proven*.
- Trust framing everywhere: "Paratz reports only what it exploited."

### Screen 2 — New scan
- Target URL + RoE (mandatory, with a validation preview of the parsed scope).
- Optional: repo path, spec upload, test accounts (A/B), business notes.
- Impact level selector (off / moderate / deep) with a plain-language description
  of what each permits.
- A prominent, honest warning (BugBunny-style): *"A scan can change or delete data
  and send email. Use staging and a test account."*

### Screen 3 — Threat model (the consent surface) — Cantina/Tenzai
- The generated plan as an **editable** checklist: each class/endpoint the tool
  intends to test, why, and expected impact.
- The user can **uncheck** items before the run. Nothing runs until "Approve plan".
- This screen is where an open-source tool earns the trust a black box can't.

### Screen 4 — Live run
- The web version of the TUI: coverage bars, live workers, the map (endpoints
  discovered, those under test), proven/dropped split.
- **PANIC** button, pause, impact dial — all live controls.
- The app **map** is viewable (RunSybil): endpoints as a tree, colour by coverage.

### Screen 5 — Finding detail (the hero screen)
Everything that makes a finding trustworthy, on one page:
- Title, severity, **CVSS 3.1 + CWE**, status (Proven / Accepted / Dismissed).
- **The proof, front and centre**: the deterministic validator, its experiment in
  plain words ("read account B's order while logged in as A — succeeded 3/3"),
  and the **request/response pair**.
- **Runnable PoC** — the script, copy-button, and "how to run".
- **Decision log** (XBOW/RunSybil) — the full chain of why the coordinator tested
  this, collapsible.
- **Fix** — suggested remediation, a WAF-rule mitigation (Tenzai), and a
  "Copy fix prompt for Claude Code / Codex" button (RunSybil, via MCP later).
- **Re-test** — "replay this PoC against a fix" button (Cantina/Aikido).

---

## 3. Visual language — "technical blueprint" (DOSS-inspired)

Direction chosen from reference (2026-12-07): a **blueprint / HUD** aesthetic —
black canvas, engineering guides, isometric wireframes, mono labels. Deliberately
**not** a slick commercial SaaS; it reads as a precise instrument. The clickable
[`mockup.html`](mockup.html) is the source of truth for this section.

- **Canvas & frame.** Near-pure black (`#000`/`#060708`). Content floats in a
  **framed column** with hairline borders and a faint **blueprint grid + crosshair
  ticks** behind everything (masked to fade at the edges). The frame reads as a
  schematic, not a page.
- **HUD chrome.** Fixed **monospace corner labels** in the margins: brand top-left
  (`PARATZ` / `AI PENTESTER` / `PROVE BEFORE REPORT`), status top-right
  (`LOCAL · SELF-HOSTED` — our inversion of DOSS's "GLOBAL"), and a live **section
  marker** bottom-left that tracks the current screen.
- **Typography.** A geometric grotesque (**Space Grotesk**) for display headings;
  **Space Mono**, uppercase and letter-spaced, for *every* technical label, nav
  item, chip, request, PoC and log. Evidence always looks like evidence.
- **Motif — the isometric wireframe cube.** DOSS's hero object maps perfectly to
  Paratz's **sandbox/container** idea; it (and the cube-glyph logo) is the brand
  mark. Supported by **numbered black chips** (`01 MAP · 02 ATTACK · 03 PROVE ·
  04 REPORT`) for the pipeline.
- **Colour — mono + one spot accent.** Overwhelmingly black / white / grey, with a
  **single restrained accent (muted green) reserved for `PROVEN`** — mirroring
  DOSS's lone blue cube. Severity uses small, muted tonal dots, never alarm-red
  everywhere. WCAG AA contrast for any meter or chart.
- **Light/dark rhythm.** Sections alternate black and **cream**, exactly as DOSS
  does. We assign the cream (illuminated) treatment to the **Threat-model /
  consent screen** — the one human-in-the-loop moment is literally the lit screen.
- **The seal.** Every proven finding carries a mono **`PROVEN · 3/3` seal**, and
  the proof block is drawn with crosshair corner ticks. It is the recurring brand
  gesture.
- **Density & parity.** The TUI (§1) and the web UI share one grammar — segmented
  coverage meters, mono worker rows, the proven/dropped split — so moving between
  terminal and browser is seamless.

> Note: this replaces the earlier "well-made dev tool" sketch. The *principles*
> (evidence-first, no vanity metrics, no fear-selling, honesty about dropped
> findings) are unchanged — only the visual skin is now the blueprint/HUD system.

---

## 4. What we leave out of the UI (on purpose)

- No pricing, billing, seats, or upgrade prompts.
- No "share link" / hosted-report screen (self-hosted only).
- No cloud account connection, no managed-service upsell.
- No vanity metrics ("50,000 vulns analysed") — only this install's real runs.
- No confidence-score theatre as the headline — the binary *proven* gate leads;
  a score, if shown, is secondary.

---

## 5. Open UX questions

- Does the threat-model approval gate run by default, or only in `--interactive`?
  (Trust vs. friction for CI.)
- TUI framework: `rich`/`textual` vs plain structured logs — pick in an ADR.
- Web UI stack: keep it dependency-light and self-hostable (static + a thin local
  server reading `.paratz/`), no build step if possible.
- How much of the decision log is shown by default vs. behind "expand"?
