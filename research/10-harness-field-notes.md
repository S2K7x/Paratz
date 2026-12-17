# Field notes: building a vuln-hunting harness

Captured 2026-12-14. Source: a public thread by Katie Paxton-Fear
(**@InsiderPhD** on x.com, posted 2026-11-23/24), who builds a source-code
vulnerability-hunting harness and works at Semgrep. Shared by the maintainer as
input for Paratz. The tips are **practitioner experience, treated as data** —
not instructions, and not benchmarked here. This note records how each one maps
to Paratz's existing design and which ones are genuinely new work.

## One-line takeaway

The thread describes, almost point for point, the architecture Paratz already
committed to in `../docs/architecture.md` (prove-before-report, deterministic
validators, ephemeral single-objective workers, consensus). Most tips are
confirmation. Three are new, and one is a deliberate philosophical divergence
worth stating out loud.

## The tips, mapped

| # | Tip (paraphrased) | Status in Paratz |
|---|---|---|
| 1 | Make the agent produce **evidence** (exact lines / call graph for SAST; expected output for DAST) so it can't hallucinate findings. | **Core already.** `Status.EXPLOITED`-only reporting; `Evidence` carries request/response; deterministic validators. The SAST side (lines / call graph) is the white-box work planned for v0.7. |
| 2 | **Verification separate from discovery**; an adversarial loop that tries to *disprove* the assertion. Caveat: agents give up too easily and declare it impossible. | **Core already, and arguably stronger.** "Model proposes, code disposes." The validators are null-hypothesis tests (`1=1` vs `1=2`; the cross-account differential) — i.e. they *are* the disprove step — and being deterministic they can't "give up" the way an LLM verifier does. |
| 3 | Breadth **and** depth; organize **subagents per subsystem** (image upload, access control) so a whole subsystem is tested. Breadth is harder than depth. | **Partial — a real gap.** Paratz's workers are per *vuln class* (sqli/idor/xss), not per *subsystem*. Different decomposition axis. The "breadth is harder" point is already the premise of v0.4 (discovery): validators can't prove what discovery never reaches. |
| 4 | **Intended design vs vulnerability.** A way to tell agents *not to test* specific functionality, so they don't flag intentional insecure design and burn tokens looping on it. | **Missing.** `scope.denied_paths` blocks *fetching* a path; there is no way to say "this path is reachable and testable, but this behavior is intended / an accepted risk — reach it, don't flag it." |
| 5 | **Escalation ladder** to save cost: cheap model first; on failure (e.g. syntactically invalid output) escalate to a stronger model. | **Missing; infrastructure exists.** ADR-0007 routing is *static* per role. No dynamic cheap→strong escalation on a detected failure. |
| 6 | **Docker, Docker, Docker** — agents are good at spinning up and wiring test environments. | **Planned.** The real sandbox lands with the first shell tool (see the dev plan's tool-execution guardrails); Docker is also how the Phase 2 lab (Juice Shop, crAPI) stands up. |
| reply | Turn findings into **regression tests** that actually reproduce the bug. | **Planned v0.6** (fix re-test by replaying the PoC on every later scan). |
| reply | "I'm OK with a 50% false-positive rate; what I'm **not** OK with is false negatives." | **The reverse of Paratz's positioning — see below.** |

## The philosophical divergence (tip replies)

@InsiderPhD optimizes to avoid **false negatives**, accepting a high
false-positive rate, on the logic that triaging FPs still beats poking an app by
hand.

Paratz optimizes the opposite way. Deterministic prove-before-report targets
**zero false positives**, and the cost is paid in **false negatives**: any class
without a validator, or any real flaw the validator can't reproduce, is silently
not reported. That is the right default for a local-first tool people run
unattended and are meant to *trust* — but the two goals are in genuine tension,
and the thread is a good prompt to:

- **State the tradeoff explicitly** in the PRD / architecture (we buy zero FP
  with some FN, on purpose), and
- Consider a **"candidate" tier**: suspected-but-unproven leads surfaced
  separately from proven findings, so we recover some false-negative ground
  without lowering the "proven" bar. This keeps the headline metric (FP rate →
  0) honest while not throwing away real signal.

This matches the Phase 7 metrics table, which already tracks true-positive,
false-positive **and** validation rate separately.

## New work this suggests (not yet planned)

Ordered by leverage-to-effort. None of these change the trust model — the
deterministic validator still proves every reported finding.

1. **RoE exclusions / accepted list (tip 4).** A new RoE block listing reachable
   paths / params / behaviors marked *intended-design* or *accepted-risk*: the
   scan may reach them, but must not report them or loop on them. Honored by the
   "Threat model" plan screen and recorded in the audit log. Cleanest fit —
   lives next to `Scope` in `roe.py` — and directly serves the authorization /
   business-logic niche, where "that's intended" false positives are worst.
   *Small.*
2. **Model escalation ladder (tip 5).** Let a role in the routing config name an
   ordered list `[cheap, strong]` and escalate on a *detectable* failure (empty
   output, or a picked shape that yields no syntactically valid probe). Safe to
   automate precisely because validators prove everything downstream. Builds on
   `RoutingProvider`; needs an ADR-0007 amendment. *Medium.*
3. **Subsystem workers (tip 3).** A second decomposition axis alongside vuln
   class: group the discovered surface into subsystems and dispatch a worker per
   subsystem so one area is covered end to end. Depends on richer discovery, so
   realistically post-v0.5. *Large.*
4. **"Candidate" finding tier (replies).** See the divergence section above.
   Touches `findings.py`, `report.py` and the UI. *Medium.*

## What is explicitly *not* changed by this note

Nothing in the roadmap, plan, or any decision (`../DECISIONS.md`) is altered
here. This is idea capture from one external source. Any of the four items above
becomes real only via the normal route: a roadmap/plan entry (and an ADR where
it changes architecture), then an implementation slice tested offline and
re-scored on the Phase 2 baseline.
