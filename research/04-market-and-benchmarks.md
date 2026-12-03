# Market and benchmarks

## Funding / valuations (cross-check against official announcements)

| Company | Info |
|---|---|
| Horizon3.ai (NodeZero) | Series E $250M (Aug 2026), $2B valuation, ~$100M ARR, ~7,000 customers; public prices $15–85/asset |
| XBOW | Series C ~$120M (March 2026), ~$1B valuation; totals vary by source |
| Aikido | Series C $370M, $4B valuation (per their site) |
| Tenzai | Seed $75M (Greylock, Lux, Battery) |
| Parameter | Y Combinator |
| RunSybil | Series A $40M (March 2026, Khosla, Anthropic's Anthology Fund); founded by ex-OpenAI / Meta / Mandiant |

Other players cited: Pentera, Cobalt, Synack, Hadrian, Trend Micro AESIR,
Intruder.

## Pricing models observed

- **Usage-based**: BugBunny ($100/mo + median $17 scan), AWS ($50/task-hour),
  Cantina (credits).
- **Per pentest**: Aikido (~$4,000 typical pentest; €45 → €25,000+), Strix
  ($100–400).
- **Per developer**: Strix Pro $29/dev/mo, Shannon Pro $50/dev/mo.
- **On quote**: Tenzai, Parameter, Bishop Fox, enterprise offers.
- Common: free start, free re-tests, startup/nonprofit programs.

## Buyer sentiment

Cobalt survey (455 pros): share willing to rely **solely** on autonomous AI
pentesting: 29% (2025) → 9% (2026). Respondents feel full automation misses
critical vulnerabilities.

## Benchmarks

| Benchmark | Contents | Cited results |
|---|---|---|
| **XBOW benchmark** | 104 containerized web challenges, 26 categories, Apache-2.0 | **Declared saturated by XBOW mid-2026 (~100% = market standard)**; XBOW ~85% historically; Shannon 96.15% (white box) |
| CVE-Bench | Real web CVEs | ≤ 10–13% zero-day, 12.5% with description |
| Fang et al. 2024 | One-day CVEs | GPT-4 87% with advisory, 7% without |
| HPTSA | 14 real vulnerabilities | 42% pass@5, ×4.3 vs single agent |
| D-CIPHER | NYU CTF / CyBench / HTB | 22% / 22.5% / 44% |
| ARTEMIS (Stanford/CMU/Gray Swan) | Real 8,000-host network | 9 valid vulns, 82% precision, beats 9/10 human pentesters, ~$18/h; higher FPs than humans |
| AutoPenBench | | 21% autonomous, 64% with hints |
| PentestEval | | 31% end to end |
| BountyBench, CyberGym | Vulnerable vs patched validation | — |
| Cairn | Tencent Cloud hackathon | 54/54, 3rd of 610 teams |

Claimed HackerOne rankings: Tenzai (#1), BugBunny (#1 Business), Parameter (top
3 US), XBOW (historically top US).

**Caution:** most figures are self-reported and not independently reproduced.
Critique (arXiv 2605.10834): current benchmarks predict real-world performance
poorly; we should measure **validated vulnerability discovery**.
