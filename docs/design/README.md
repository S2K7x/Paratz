# Paratz design — the full mix of all competitors

What Paratz's app would be if it merged the best of every player we studied
(`research/01`, `01b`, `03`), **filtered to our identity**: open-source,
non-commercial, CLI-first, self-hostable, local models.

Read in order:

1. **[`01-feature-blueprint.md`](01-feature-blueprint.md)** — the *what*. Every
   competitor feature, tagged **NOW / LATER / OUT** for Paratz, across the whole
   pipeline (inputs → map → threat model → attack → prove → report → fix →
   CI → guardrails → models → deployment). Ends with the three bets we win on.
2. **[`02-ux-ui.md`](02-ux-ui.md)** — the *feel*. The CLI/TUI (primary) and the
   optional local web UI, merging the best screens (XBOW coverage, RunSybil
   specialists, Cantina threat model, the evidence-first finding page).
   → clickable mockup: **[`mockup.html`](mockup.html)** (open in a browser).
3. **[`03-architecture-full.md`](03-architecture-full.md)** — the *build*. How the
   full feature set hangs off the spine already in `docs/architecture.md`, with
   the per-version build order.

**The thesis in one line:** keep the whole competitor pipeline, bet on
**inspectable deterministic proof** + **sovereign/offline** + **free & open**,
and deliberately decline everything that only makes sense for a funded SaaS.
