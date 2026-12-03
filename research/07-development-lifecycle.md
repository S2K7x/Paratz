# The application development lifecycle (how professionals do it)

Research from 2026-12-03. Synthesis of SDLC sources (IBM, TechTarget, Atlassian,
Aha!), product (Notion, Product School), open source (maintainer guides, Linux
Foundation / Hyperledger, OpenSSF), security (NIST SSDF, OWASP SAMM, SLSA) and
operations (Google SRE, DORA). Links at the bottom.

The shape is **not linear**: it is a loop. Each phase can send you back to an
earlier one. But here is the "idea → application → life after release" order.

```
 0. Idea
 1. Discovery (problem, users, competition)
 2. Validation (is it worth it? proof of concept)
 3. Scoping / specification (PRD, scope, non-goals)
 4. Design (architecture, ADRs, threat model, mockups)
 5. Setup (repo, CI/CD, conventions, tooling)
 6. Iterative development (sprints/milestones → MVP)
 7. Testing & QA
 8. Pre-releases (alpha → beta → release candidate)
 9. Launch (v1.0 / GA)
10. Operations (monitoring, support, incidents)
11. Maintenance (fixes, security, dependencies)
12. Evolution (new features, major versions)
13. End of life (deprecation, archiving)
        ↺ feedback from phases 10–12 restarts 1–6
```

---

## 0. Idea
A hunch: "there should be a tool that…". **Deliverable:** a vision sentence +
the problem solved.

## 1. Discovery
- Who has the problem? How do they solve it today? What already exists?
- Competitive / state-of-the-art study, user interviews, needs gathering.
- **Deliverables:** personas, competitive analysis, problem/opportunity list.
- *For Paratz: this is what we do in `research/00` to `06`.*

## 2. Validation
- Check assumptions **before** building: technical feasibility (proof of concept
  / "spike"), user interest, legal constraints.
- **Deliverables:** throwaway PoC, go/no-go decision, identified risks.

## 3. Scoping / specification
- The **PRD** (Product Requirements Document): goal, users, features,
  non-functional requirements (perf, security, cost), **non-goals**, success
  criteria.
- In the classic approach: the **SRS** (software requirements specification).
- Prioritization (MoSCoW: Must / Should / Could / Won't) → defining the **MVP**
  (the smallest useful product).
- **Deliverables:** PRD, prioritized backlog, MVP definition, roadmap.

## 4. Design
- **Architecture**: components, data flows, technical choices.
- **ADRs** (Architecture Decision Records): one short file per important
  decision (context, options, choice, consequences).
- **Threat model** from the design stage (recommended by NIST SSDF / OWASP SAMM)
  — essential for an offensive tool.
- UI/UX mockups, API design, data model.
- **Deliverables:** architecture doc, ADRs, threat model, mockups, API
  contracts.

## 5. Project setup
- Repo, branches, commit conventions, mandatory code review.
- **CI/CD**: build, lint, tests, security analysis, on every PR.
- Environments: local dev, staging, prod.
- In open source: `LICENSE`, `README`, `CONTRIBUTING`, `CODE_OF_CONDUCT`,
  `SECURITY.md`, `MAINTAINERS`, issue/PR templates.

## 6. Iterative development
- Break into milestones / sprints of 1–2 weeks; each iteration ships a small
  **usable** piece.
- The MVP ships first at a very basic level, then you add layers each iteration.
- Practices: small PRs, code review, tests written with the code, feature flags.
- **Deliverables:** working increments, end-of-iteration demo.

## 7. Testing & QA
- Pyramid: unit → integration → end to end. Regression tests.
- Security: SAST, dependency analysis (SCA), secrets, security review, pentest.
- Performance / load if relevant.
- *For Paratz: a vulnerable-app bench + benchmark (XBOW) = our engine's "QA".*

## 8. Pre-releases
- **Alpha**: internal / close testers, incomplete features.
- **Beta**: a small group of external users, feedback gathering.
- **Release candidate**: feature freeze, bugfixes only.

## 9. Launch (v1.0 / GA)
- Tagged release, release notes / **CHANGELOG**, documentation, announcement.
- **SemVer** (MAJOR.MINOR.PATCH) if there is a public API/CLI.
- Supply-chain security: **signed** artifacts, **SBOM**, provenance (**SLSA**).

## 10. Operations (after release)
- Monitoring: logs, metrics, alerts. For an online service: **SLO** (reliability
  objective) and **error budget**.
- User support: GitHub issues, discussions, Discord.
- **Incident management**: on-call, runbooks (each alert → a procedure),
  **blameless post-mortems** within ~48h.
- A hardened **stabilization** window (~90 days) after launch.
- Measures: **DORA metrics** (deploy frequency, lead time to prod, change
  failure rate, time to restore).

## 11. Maintenance
Four classic types:
- **Corrective**: fix bugs.
- **Adaptive**: track the environment (new OS / LLM / tool / API versions).
- **Perfective**: improve perf / UX.
- **Preventive**: tech debt, refactoring, dependency updates (Dependabot/Renovate).
- Security: handle vulnerabilities reported via `SECURITY.md`, advisories, CVEs.

## 12. Evolution
- New features via the roadmap. In open source: an **RFC process** for important
  changes (Rust model).
- Major versions with a migration guide; a deprecation policy (announce, keep a
  while, then remove).
- Governance: who decides, how one becomes a maintainer, how releases are cut.

## 13. End of life
- Announce end of support, final release, archive the repo, plan for the data.
- Maintenance is cut to a minimum then stopped before withdrawal.

---

## Sources
- SDLC: https://www.ibm.com/think/topics/sdlc , https://www.techtarget.com/searchSoftwareQuality/tip/The-stages-of-the-SDLC-explained , https://www.freecodecamp.org/news/what-is-sdlc-software-development-life-cycle-phases-methodologies-and-processes-explained/ , https://dzone.com/articles/the-complete-guide-to-sdlc
- Product: https://www.atlassian.com/agile/product-management/product-development , https://www.notion.com/blog/product-development-process , https://www.productschool.com/blog/product-management-2/product-development-process/ , https://uxcel.com/lessons/product-lifecycle-launch-terms-211
- Open source: https://www.github.com/ungoldman/open-source-maintenance-guidelines , https://lf-decentralized-trust.github.io/governance/guidelines/project-best-practices , https://www.freecodecamp.org/news/how-to-document-governing-procedures-for-open-source-communities/
- Security: https://csrc.nist.gov/Projects/SSDF , https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf , https://slsa.dev , https://github.com/ossf/wg-best-practices-os-developers
- Operations / maintenance: https://www.computer.org/resources/software-maintenance , https://ussm.gsa.gov/m3/keyTask/5.5/ , https://services.google.com/fh/files/misc/sre-it-operations-whitepaper.pdf , https://www.atlassian.com/incident-management/devops/sre , https://getdx.com/blog/site-reliability-engineering/
