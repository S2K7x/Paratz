# Contributing to Paratz

Thanks for your interest. Paratz is open source (AGPL-3.0) and **not
commercialized**: it is built by merging the best ideas and code from existing
projects (see `research/08-fusion-des-projets.md`).

## Ground rules

- The project language is **English**: code, comments, docs, issues, and PRs.
- Only contribute code you have the right to contribute. If you port code from
  another open-source project, keep its license notice and add it to
  `THIRD_PARTY.md` (see licensing below).
- Never weaken the safety controls (scope enforcement, rules of engagement,
  non-destructive defaults, audit log). See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## Development

```bash
# run the tests (standard library only, no install needed)
PYTHONPATH=src python -m unittest discover -s tests -v

# try the CLI
PYTHONPATH=src python -m paratz init-roe
PYTHONPATH=src python -m paratz scan --target http://localhost/ --roe paratz.roe.json
```

- Keep the core dependency-light and runnable offline. Heavy integrations
  (LiteLLM, Docker, a real crawler) go behind optional extras.
- Add tests for new behavior. Keep every version green on the test bench
  (`research`/the plan describe the benchmark approach).

## Licensing of contributions

By contributing you agree your contribution is licensed under AGPL-3.0-or-later.
Ported code keeps its original license; record it in `THIRD_PARTY.md`.

## Big changes

For substantial features, open an issue (or an RFC under `docs/rfc/`) first so we
agree on direction before you build.
