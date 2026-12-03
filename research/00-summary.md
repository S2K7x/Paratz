# Summary: AI penetration testing (December 2026)

Research done on 2026-12-03 from the sites listed in [sources.md](sources.md).
The figures (false positives, CVEs, customers) are **vendor-stated** and
unverified unless noted otherwise.

## In one sentence

The market has moved from "scanner + LLM" to **swarms of agents** that map an
app, run attacks in parallel, then **only report what they actually exploited**
(replayable PoC), and open a fix PR with an automatic re-test.

## The players studied

| Player | Type | Black/white box | Validation | Deployment | Public price |
|---|---|---|---|---|---|
| **Cantina – Apex** | Commercial SaaS | Both | Recorded PoC + replay on the fix PR | SaaS | Credits, price not shown |
| **BugBunny** | Commercial SaaS | Both (+ mobile, binary, smart contracts) | Recorded proof of exploitability | SaaS | $100/mo + usage-based scans (median $17) |
| **Parameter** (YC) | Commercial SaaS | Black/grey/white | Separate validation pass, "<1% FP" | SaaS | Tiers, no figures |
| **Tenzai** | Enterprise commercial | Black/grey/white | Reproducible exploits, chaining | Not stated | Demo only |
| **Aikido – AI Pentest** | Module of an AppSec platform | White (std), black/grey optional | Re-test agents re-exploit each finding | SaaS + on-prem ("Aikido Machine") | ~$4,000 / typical pentest |
| **AWS Continuum** (ex-Security Agent) | AWS cloud service | Docs + code + live app | Reproducible exploits, revalidation | AWS console | $50/task-hour |
| **Bishop Fox** | Consultancy + managed service | — | **Human** validation of every result | Service | Not shown |
| **FlySec** | Human bug-bounty team (Vietnam) | — | Human | — | — (no AI product) |
| **Strix** | Open source (Apache-2.0) + cloud | Both | Working PoC required | Docker CLI / cloud | Free OSS, Pro $29/dev/mo |
| **PentAGI** | Open source (MIT), self-hosted | Mostly black (network + web) | Methodology guidance, no strict PoC gate | Docker Compose | Free (+ enterprise offer) |
| **Shannon** (Keygraph) | Open source (AGPL-3.0) + cloud | White (code + live app) | "No exploit, no report" | `npx` + Docker | Free OSS, Pro $50/dev/mo |

## Key takeaways

1. **Validation is THE differentiator.** Everyone sells "zero / <1% false
   positives." The technique that works (XBOW, Shannon, Aikido): the agent
   supplies a **proof**, and **non-AI code / a separate agent** verifies it. An
   undemonstrated finding is thrown out.
2. **White box > black box** for quality: read the code to steer attacks on the
   live app (Shannon, Aikido, Parameter, Cantina). Aikido even charges more for
   black box (more agents needed).
3. **Full find → fix → re-test loop**: automatic fix PR, then PoC replay on the
   PR (Cantina, Aikido, BugBunny, Parameter).
4. **Model-agnostic.** The best harnesses pick the model per task (AWS, Tenzai).
   Open-weight models (GLM, DeepSeek, Kimi) are recommended by Strix/Tenzai,
   partly because some closed providers **refuse or interrupt** offensive
   workloads.
5. **Guardrails = selling point**: scope locked at the network level, pause
   before escalation, panic button, full audit log, per-action autonomy policies
   (Cantina, Aikido, Tenzai, BugBunny).
6. **Compliance-oriented deliverables**: auditor reports SOC 2 / ISO 27001 /
   PCI 11.4, letter of attestation. This is what makes SMBs pay.
7. **CI/CD**: pentest on every PR/deploy (Strix GitHub Action, Shannon Action +
   SARIF, AWS CI/CD).
8. **Generic coding agents are already strong**: a 2026 study shows that "bare"
   Codex/OpenCode solve a large share of the XBOW benchmark. → the value is in
   validation, context, scope and product, not an exotic agent architecture.
9. **Market confidence**: a Cobalt survey indicates the share of organizations
   willing to rely *solely* on autonomous AI pentesting dropped from 29% (2025)
   to 9% (2026). "Human in the loop" still sells (Bishop Fox, Aikido's CREST
   offer).

See [06-directions-for-paratz.md](06-directions-for-paratz.md) for what this
means for our project.
