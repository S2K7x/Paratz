# ADR-0005: Sandboxed tool execution

- Status: Accepted (target); v0.1 ships a no-op sandbox
- Date: 2026-12-03

## Context
Agents must run tools (HTTP client, headless browser, PoC scripts) without
endangering the host or leaving authorized scope. Strix, PentAGI, Shannon, and
Aikido all isolate with Docker; PentAGI warns against mounting the host Docker
socket.

## Decision
Define a `Sandbox` interface. The production implementation (later) is an
**ephemeral Docker container** per run: target repo mounted **read-only**, **no
host Docker socket**, least privilege, an isolated headless browser, and network
**egress filtered to the authorized scope**. v0.1 ships `NoopSandbox`, which
records requested commands and executes **nothing**.

## Consequences
- v0.1 is safe to run and test anywhere (nothing executes).
- Egress filtering becomes a second enforcement layer behind the in-code scope
  check (defense in depth; see threat model T1/T4).
- Requires Docker at runtime once real tools land; documented as a prerequisite.
