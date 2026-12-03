# ADR-0003: License under AGPL-3.0-or-later

- Status: Accepted
- Date: 2026-12-03

## Context
Paratz is open source and will not be commercialized by us. We want to (a) reuse
code from Strix (Apache-2.0), PentAGI (MIT), and Shannon (AGPL-3.0), and (b)
prevent others from taking Paratz and running it as a closed SaaS.

## Decision
License Paratz under **AGPL-3.0-or-later**.

## Consequences
- AGPL can legally incorporate Apache-2.0 and MIT code (permissive → copyleft);
  those files keep their notices, recorded in `THIRD_PARTY.md`. It is also
  compatible with Shannon's AGPL-3.0.
- The AGPL network clause means anyone offering a modified Paratz as a service
  must publish their source — this is our "not for closed commercialization"
  guarantee.
- Note: no OSI license can forbid commercial use outright; a "non-commercial"
  source-available license would be **incompatible** with Shannon's AGPL code.
  So we choose AGPL and simply do not sell it ourselves.
- This is not legal advice; confirm notice/patent obligations before 1.0.
