# Third-party code and attributions

Paratz is built by merging ideas and code from existing projects. This file
records code we port in and the license that governs it. (Reusing an *idea*
described publicly does not require an entry; copying *code* does.)

As of v0.2, Paratz contains **no ported third-party code** — all of it is
original and uses only the Python standard library. The design *ideas* it
reimplements (XBOW's ephemeral single-objective workers; Shannon's
"no exploit, no report"; the boolean-based blind SQLi oracle, which is standard
public pentest technique) require no entry. Entries will be added here if and
when code is actually copied in.

## How we reuse

- **Permissive sources (Apache-2.0, MIT):** e.g. Strix (Apache-2.0), PentAGI
  (MIT), the XBOW validation-benchmarks (Apache-2.0). Their code can be included
  in this AGPL-3.0 project; we keep their copyright and license notices.
- **Copyleft sources (AGPL-3.0):** e.g. Shannon (AGPL-3.0). Compatible because
  Paratz itself is AGPL-3.0.
- **Closed products (XBOW, Cantina, Aikido, RunSybil, Horizon3, Tenzai,
  BugBunny):** we do not have or copy their code; we only reimplement publicly
  described ideas.

Template for an entry:

```
### <component> — from <project> (<license>)
- Source: <url>
- Files: <paths in this repo>
- Notes: <what was taken, any modifications>
```

See `research/08-project-merge.md` for the licensing analysis.
