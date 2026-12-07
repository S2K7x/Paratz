# ADR-0008: Expose Paratz over MCP (control surface) — proposed

- Status: Proposed (design recorded; not yet built)
- Date: 2026-12-07

## Context
Two distinct "use Claude to drive Paratz" ideas came up. ADR-0007 covers the
first — Claude *inside* a run as the coordinator model. This ADR covers the
second: letting an external MCP client (Claude Code / Claude Desktop) drive
Paratz *from outside* as a set of tools — start a scan, list findings, fetch a
proof of concept — so a human can orchestrate runs conversationally.

The two are independent and must stay decoupled: routing is *who thinks inside a
run*; MCP is *who starts a run*. Bundling them would entangle the offline
guarantee with a network control surface.

## Decision (intended shape)
Add an **optional** MCP server (`paratz mcp`, separate `[mcp]` extra) that wraps
the existing CLI/coordinator entry points. It is a thin adapter, not a second
brain — the CLI stays the source of truth.

Non-negotiable invariants for an offensive tool behind a remote interface:

1. **Scope is enforced below the MCP boundary**, in the coordinator, exactly as
   for the CLI. The MCP layer can never widen scope, authorization, or impact
   level — those come only from the RoE file, never from tool arguments.
2. **Read-mostly by default.** Destructive or scope-changing operations are not
   exposed; `scan` still requires a valid RoE on disk.
3. **Everything audited**, including which MCP client initiated a run.
4. The MCP server is **off unless explicitly started**; it is not part of a
   normal scan and does not affect offline use.

## Consequences
- A clean human-in-the-loop workflow without the orchestrator ever becoming a
  way to bypass safety: a prompt-injected or confused client still cannot act
  off-scope, because the scope check does not trust the caller.
- Build it after the routing slice (ADR-0007) ships and stabilizes.
- Open question: whether to also ship Paratz *as an MCP client* consuming
  external tools in the sandbox — tracked separately, not in this ADR.
