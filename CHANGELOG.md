# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- v0.2 exploitation path: a real coordinator that spawns one ephemeral worker
  per injection point, an `HttpClient` abstraction (live `urllib` client that
  tags and rate-limits its traffic, plus an in-process client for offline
  tests), and SQL injection end to end with a **deterministic boolean-based
  differential validator** (no reliance on error strings; the behaviour must be
  reproducible before it is believed). A SQLi finding is born EXPLOITED or not
  at all. Verified offline against an in-process vulnerable fixture, and the
  mapper now maps conventional paths from the host root.

### Added (v0.1)
- v0.1 skeleton: CLI (`version`, `init-roe`, `scan`), rules-of-engagement
  loader, deny-by-default scope authorization, findings model with a
  prove-before-report rule, SARIF 2.1.0 export, Markdown report, append-only
  audit log, and the coordinator / agent / sandbox / LLM interfaces with a
  mapping-only MapperAgent. Runs offline; no API key or Docker required.
- Project foundation: AGPL-3.0 license, governance files, responsible-use
  policy, CI (unittest on Python 3.11–3.13 + ruff), PRD, architecture, ADRs,
  and threat model.
