# Projets open source

Lus le 2026-12-03. Étoiles GitHub au moment de la lecture.

| | Strix | PentAGI | Shannon |
|---|---|---|---|
| Licence | Apache-2.0 | MIT (+ cloud/entreprise sous licence) | **AGPL-3.0** (licence commerciale dispo) |
| Étoiles | ~78,9k | ~35,6k | ~52,6k |
| Langage | Python | Go + React/TS | TypeScript / Node 22 |
| Cible | Code, apps, API, domaines, IP | Pentest général (réseau + web) | Apps web / API, **boîte blanche** |
| Validation | PoC fonctionnel exigé | Consigne méthodo seulement | Porte stricte « no exploit, no report » |
| Mémoire | Non documentée | pgvector + Graphiti/Neo4j (optionnel) | Non documentée |
| CI | GitHub Action | Non | GitHub Action + GitLab CI, SARIF |

---

## Strix (github.com/usestrix/strix, strix.ai)

- **Architecture :** « Graph of Agents » — agents spécialisés (recon, exploitation, post-exploitation) qui partagent leurs découvertes et chaînent les vulnérabilités, en parallèle.
- **LLM :** n'importe quel fournisseur via chaîne de type LiteLLM (`STRIX_LLM`) : OpenAI, Anthropic, Google, Bedrock, Azure, DeepSeek, Kimi, OpenRouter, local (Ollama, LM Studio). Connexion possible avec un abonnement ChatGPT. **Modèle recommandé : GLM-5.3 (Z.ai)**.
- **Sandbox :** Docker obligatoire (image sandbox tirée au 1er lancement). Résultats dans `strix_runs/`.
- **Outils :** proxy HTTP **Caido**, navigateur automatisé (Playwright), shell, runtime Python pour écrire des PoC, recon/OSINT, SAST+DAST, base de connaissances CVSS/OWASP, **Nuclei**. Serveurs MCP ajoutables.
- **Entrées :** dossier local, repo GitHub, URL, OpenAPI/Swagger, collections Postman, credentials (grey-box).
- **CI :** mode headless `-n` (code de sortie ≠ 0 si vuln) ; exemple de GitHub Action sur PR en `--scan-mode quick` limité aux fichiers modifiés.
- **Skills** installables pour Claude Code / Cursor / Codex (`npx skills add usestrix/strix`).
- **Commercial :** OSS gratuit ; Pro 29 $/dev/mois (50 revues de PR incluses, 1 $ ensuite) ; pentest « rightsized » 100–400 $ ; Entreprise (VPC/on-prem, BYOK, SSO).
- Attention : montage en écriture du dossier local (risque noté par un comparatif).

## PentAGI (github.com/vxcontrol/pentagi)

- **Quoi :** système multi-agents **auto-hébergé** ; l'utilisateur décrit une cible et un objectif, les agents planifient et lancent 20+ outils (**nmap, Metasploit, sqlmap**…) dans un sandbox Docker.
- **Stack :** backend Go (REST + GraphQL), frontend React/TS, **PostgreSQL + pgvector**, Redis, file de tâches async, Graphiti/Neo4j optionnel.
- **Rôles d'agents :** generator, refiner, adviser (mentor/planificateur), coder, installer, pentester, searcher, enricher, reflector, memorist, reporter, planner…
- **Mémoire :** long terme (vecteurs), de travail, épisodique, base de connaissances, résumé de chaîne pour le contexte.
- **Supervision (bêta) :** monitoring d'exécution (un mentor intervient en cas de boucle) + planification de tâches (3–7 étapes) ; annoncé « qualité ×2 » mais tokens/temps ×2–3. Limites dures d'appels d'outils (100 / 20).
- **Sandbox :** conteneurs Docker isolés ; en prod, nœud worker séparé avec Docker-in-Docker sur TLS. Le README **avertit** que monter le socket Docker donne un accès hôte. Conteneur scraper = navigateur isolé.
- **Recherche web :** DuckDuckGo, Google CSE, Tavily, Firecrawl, Perplexity, **Sploitus**, SearXNG.
- **LLM :** 10+ fournisseurs (OpenAI, Anthropic, Gemini, Bedrock, Ollama, DeepSeek, GLM, Kimi, Qwen, Mistral, Grok, vLLM…).
- **Observabilité :** Langfuse, OpenTelemetry, Grafana, VictoriaMetrics, Jaeger, Loki.
- **Rapports :** web, Markdown, PDF.
- **Limites :** pas de porte de validation PoC stricte ; pas d'intégration CI/repo.
- ⚠️ Google GTIG/Mandiant (30/10/2026, cité via Stingrai) a observé PentAGI utilisé dans de **vraies intrusions** — rappel du caractère dual-use.

## Shannon (github.com/KeygraphHQ/shannon) — Keygraph

*La page shannon-ai.com/pentest-ai a renvoyé une erreur 403 ; infos tirées du README GitHub.*

- **Quoi :** pentester IA autonome pour apps web et API, **lit le code source** puis attaque l'app en cours d'exécution. Devise : **« No exploit, no report. »**
- **Pipeline en 6 étapes :**
  1. Recon + analyse de vulnérabilités sur l'app live, reliée au code (agents Injection, XSS, SSRF, Authn, Authz)
  2. Analyse de code agentique (architecture, frontières de confiance, flux de données)
  3. **Réconciliation** : fusion/dédup des deux flux de candidats → file d'exploitation
  4. Agents d'exploitation (vrais PoC)
  5. **Validation** : tout candidat non démontré est jeté
  6. Rapport PDF / Markdown / JSON / **SARIF 2.1.0**
- **Sandbox :** conteneur Docker éphémère par scan, repo monté en **lecture seule**, workspaces reprenables.
- **LLM :** Anthropic, OpenAI, Bedrock, + tout fournisseur via le harnais « Pi », local (Ollama, vLLM). Note : xAI non supporté (modèles qui refusent les tâches cyber) ; Anthropic/OpenAI ont des garde-fous cyber qui peuvent interrompre un scan.
- **Outils :** automatisation navigateur (Playwright CLI), outils CLI.
- **Périmètre volontairement étroit :** 5 classes (authn, authz, injection, XSS, SSRF) ; pas de findings de dépendances/config.
- **Tests authentifiés :** login, TOTP, auth par email, règles d'engagement.
- **CI :** GitHub Action (`fail-on-severity`, upload SARIF vers code scanning), composant GitLab CI. La porte de sévérité ne compte que les findings `status: exploited`.
- **Durée :** ~1–1,5 h par run complet. « Ne pas lancer en production. »
- **Commercial :** Pro 50 $/dev/mois (boîte noire, SCA, secrets, PR de fix, Jira, SSO) ; Entreprise self-hosted/air-gapped ; gratuit pour associations et startups ≤ 20 devs.
- **Benchmark (auto-déclaré) :** 96,15 % (100/104) sur une variante boîte blanche sans indices du benchmark XBOW (non comparable aux ~85 % boîte noire de XBOW).

---

## Autres projets OSS repérés (non approfondis)

- **PentestGPT** (GreyDGL) — assistant interactif, humain dans la boucle, bon pour CTF / apprentissage.
- **CAI** (aliasrobotics) — framework pour construire des agents cyber, 300+ backends de modèles, traçage Phoenix, méta-benchmark CAIBench.
- **Cairn** (oritera) — moteur de recherche orienté but sur un **tableau noir** de faits/intentions ; les workers sont Claude Code / Codex / Pi ; 54/54 au hackathon Tencent Cloud.
- **HexStrike AI** — serveur **MCP** exposant 150+ outils de sécurité (plomberie, pas un agent).
- **VulnBot** — planificateur/exécutant avec Penetration Task Graph.
- **CHECKMATE** — le LLM écrit du **PDDL** pour un planificateur classique (+20 % vs agent natif).
- **D-CIPHER** — essaim avec auto-prompteur qui réécrit les instructions des autres agents.
- **VulnHuntr** — traçage de chaînes d'appels entrée → sortie (atteignabilité).
- **Big Sleep** (Google) — vérification sous débogueur + AddressSanitizer, principe « make verification perfect ».
- Autres : Zen-AI-Pentest, BlacksmithAI, Pentest Swarm AI, AutoPentest-AI, Raptor, HackSynth, hackingBuddyGPT, NeuroSploit…
- Recensement de mars 2026 : ~70 agents offensifs open source.
