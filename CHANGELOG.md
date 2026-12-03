# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- v0.1 skeleton: CLI (`version`, `init-roe`, `scan`), rules-of-engagement
  loader, deny-by-default scope authorization, findings model with a
  prove-before-report rule, SARIF 2.1.0 export, Markdown report, append-only
  audit log, and the coordinator / agent / sandbox / LLM interfaces with a
  mapping-only MapperAgent. Runs offline; no API key or Docker required.
- Project foundation: AGPL-3.0 license, governance files, responsible-use
  policy, CI (unittest on Python 3.11–3.13 + ruff), PRD, architecture, ADRs,
  and threat model.
