# Sources (consulted on 2026-12-03)

## Provided list

| URL | Status |
|---|---|
| https://www.cantina.security/ (+ /apex, /platform) | Read |
| https://bugbunny.ai/ (+ /blog) | Read |
| https://www.flyseccorp.com/ (+ /about, /programs) | Read — human team, no AI product |
| https://www.parameter.ai/ (+ /pentesting) | Read (listed twice in the request) |
| https://www.tenzai.com/ (+ /product) | Read |
| https://www.aikido.dev/ (+ /attack/aipentest) | Read |
| https://aws.amazon.com/fr/security-agent/ | Read (EN version = AWS Continuum, + /continuum/faqs, /continuum/pricing) |
| https://bishopfox.com/ (+ /services/ai-security, /services/continuous-security-testing) | Read |
| https://www.strix.ai/ (+ /pricing), https://github.com/usestrix/strix | Read |
| https://github.com/vxcontrol/pentagi | README read (middle part via summary) |
| https://shannon-ai.com/pentest-ai | **Failed (HTTP 403)** — replaced by https://github.com/KeygraphHQ/shannon |

## Additional sources

- OSS comparison: https://www.stingrai.io/blog/open-source-ai-pentest-agents-compared-2026
- Landscape: https://appsecsanta.com/research/ai-pentesting-agents-2026
- XBOW, validation: https://xbow.com/blog/200-zero-days-zero-false-positives-how-xbow-scales-ai-exploitation
- Black Hat 2025 talk (PDF > 10 MB, **not read**): https://i.blackhat.com/BH-USA-25/Presentations/US-25-Dolan-Gavitt-AI-Agents-for-Offsec-with-Zero-False-Positives-Thursday.pdf
- NYU on XBOW: https://engineering.nyu.edu/news/ai-driven-pen-tester-became-top-bug-hunter-hackerone
- Horizon3 Series E: https://techcrunch.com/2026/08/03/horizon3-hits-2-billion-valuation-with-250m-series-e-as-ai-threats-escalate/
- XBOW Series C: https://www.securityweek.com/autonomous-offensive-security-firm-xbow-raises-120m-at-1b-valuation/amp/
- Autonomous landscape: https://cybersecurityventures.com/6-of-the-best-autonomous-penetration-testing-companies-in-2026/
- Benchmarks: https://arxiv.org/pdf/2607.13085 (Baselines Before Architecture), https://arxiv.org/html/2605.10834v1 (From Controlled to the Wild), https://arxiv.org/html/2410.17141v1
- CAI: https://github.com/aliasrobotics/CAI
- Legal: https://xbow.com/blog/legal-boundaries-ai-penetration-testing , https://www.bcs.org/articles-opinion-and-research/new-legal-questions-agentic-pen-testing/ , https://cloudsecurityalliance.org/articles/best-practices-to-achieve-the-benefits-of-agentic-ai-in-pentesting

## XBOW / Horizon3 / RunSybil deep dive (2026-12-03)

- https://xbow.com/ , https://xbow.com/platform , https://xbow.com/pricing , https://xbow.com/about
- https://xbow.com/blog/ai-pentesting-strengths-weaknesses-xbow-fills-gaps
- https://github.com/xbow-engineering/validation-benchmarks
- https://xbow.com/blog/200-zero-days-zero-false-positives-how-xbow-scales-ai-exploitation — **failed (404)**
- https://horizon3.ai/ , https://horizon3.ai/nodezero/ , https://horizon3.ai/pricing/
- https://www.runsybil.com/ , https://www.runsybil.com/platform , https://www.runsybil.com/company
- https://www.runsybil.com/post/runsybil-raises-40m-to-build-the-ai-native-platform-for-offensive-security

## ARTEX (consulted on 2026-12-14)

Dates/figures are third-party reported and **unverified** by us. See
`09-artex.md`.

- Community fork READMEs (architecture, gates, config — read verbatim):
  https://github.com/christian-posta/artex ,
  https://raw.githubusercontent.com/christian-posta/artex/main/README.md ;
  continuation https://github.com/BaaRai/ARTEX (upstream `Autumn-27/ARTEX`, AGPL-3.0)
- Threat reporting (misuse, FBI/vendor advisories):
  https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/ ,
  https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/ ,
  https://www.picussecurity.com/resource/blog/artex-in-the-wild-how-threat-actors-weaponize-an-ai-pentesting-agent ,
  https://industrialcyber.co/industrial-cyber-attacks/fbi-warns-hackers-weaponizing-artex-ai-framework-to-automate-attacks-on-energy-manufacturing-telecom/
- Analyst framing (agentic pentest frameworks as attack infrastructure):
  https://cloudsecurityalliance.org/blog/2026/11/18/artex-and-autonomous-offensive-frameworks ,
  https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/

## Tooling & providers (consulted on 2026-12-14)

- LiteLLM providers (prefixes/env vars): https://docs.litellm.ai/docs/providers ,
  Z.ai/GLM: https://docs.litellm.ai/docs/providers/zai
- Agent Skills (SKILL.md format, progressive disclosure):
  https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills ,
  https://agentskills.io/specification
- Open-source pentest tooling landscape 2026:
  https://www.esecurityplanet.com/applications/open-source-penetration-testing-tools/ ,
  ProjectDiscovery chain (subfinder/httpx/katana/nuclei): https://docs.projectdiscovery.io/

## Licenses
- https://fossa.com/resources/license-compliance-tools/license-compatibility-checker/agpl-3-0-vs-apache-2-0/
- https://fossa.com/resources/license-compliance-tools/license-compatibility-checker/agpl-3-0-vs-mit/

## Development lifecycle
See the Sources section of `07-development-lifecycle.md`.
