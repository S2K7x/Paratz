# Fusion : ce qu'on reprend de chaque projet

Principe validé : **ne pas réinventer la roue**. On prend les meilleures fonctionnalités, architectures et logiques
des projets existants, et on les assemble / optimise dans Paratz.

Deux façons de « reprendre » :
- **Réutiliser du code** : seulement depuis les projets **open source** dont la licence le permet (Strix, PentAGI, Shannon, Cairn, benchmark XBOW…).
- **Reprendre une idée** : pour les produits **fermés** (XBOW, Cantina, Aikido, RunSybil…), on ne copie pas de code (on n'y a pas accès), on réimplémente l'idée décrite publiquement.

---

## 1. Licence : la contrainte qui décide de tout

| Source | Licence | Peut-on mettre son code dans Paratz ? |
|---|---|---|
| Strix | Apache-2.0 | Oui (garder les mentions + fichier NOTICE) |
| PentAGI | MIT (+ parties cloud/entreprise sous licence séparée) | Oui pour la partie MIT |
| Shannon | **AGPL-3.0** | Oui **seulement si Paratz est sous AGPL-3.0** (ou GPL-3.0) |
| Cairn | AGPL-3.0 (usage perso/éducatif ; commercial sur demande) | Même condition que Shannon, à vérifier |
| Benchmark XBOW | Apache-2.0 | Oui |
| CAI | À vérifier | — |

**Recommandation : publier Paratz sous AGPL-3.0.**
- C'est la seule option qui permet de combiner légalement du code Apache (Strix), MIT (PentAGI) **et** AGPL (Shannon).
  Le sens permissif → copyleft fonctionne ; l'inverse non.
- L'AGPL oblige quiconque propose un fork modifié **en service en ligne** à publier son code : ça empêche une entreprise de prendre Paratz et d'en faire un SaaS fermé.
- Les fichiers repris gardent leur licence d'origine et leurs mentions de copyright (fichier `NOTICE` / `THIRD_PARTY.md`).

**⚠️ « Non commercial » :** aucune licence open source officielle (OSI) n'interdit l'usage commercial.
Si on veut *interdire* à d'autres de vendre Paratz, il faudrait une licence « source-available » (ex. PolyForm Noncommercial).
Mais cette licence serait **incompatible** avec le code AGPL de Shannon (l'AGPL interdit d'ajouter des restrictions).
→ Notre lecture : « nous ne le commercialisons pas » + AGPL = le bon compromis. À confirmer (voir `DECISIONS.md`).

*Ce n'est pas un avis juridique.*

---

## 2. Matrice de fusion

### Architecture et orchestration
| Fonctionnalité | Source | Comment on la reprend |
|---|---|---|
| Coordinateur persistant + agents éphémères à contexte frais, un objectif chacun | XBOW | Idée → cœur de notre orchestrateur |
| Découpage d'une attaque en étapes **vérifiables** une par une | XBOW | Idée → chaque « mission » = suite d'étapes avec vérification |
| Consensus (≥ N agents avant de déclarer une zone couverte) | XBOW | Idée, N configurable |
| Hiérarchie de spécialistes par domaine (auth, logique métier, injection…) + carte de couverture par sous-zone | RunSybil | Idée |
| Graphe d'agents qui partagent leurs découvertes et chaînent les vulnérabilités | Strix | Code + idée |
| Tableau noir **faits confirmés / intentions à explorer** | Cairn | Idée (code si AGPL OK) |
| Mentor anti-boucle, planification en étapes, limites dures d'appels d'outils | PentAGI | Code (MIT) |
| Routage du modèle **par tâche** + benchmark interne des modèles | XBOW, AWS, Tenzai | Idée ; via LiteLLM |
| Pas de modèle imposé, local possible (Ollama/vLLM) | Strix, PentAGI, Shannon | Code |

### Contexte et cartographie
| Fonctionnalité | Source | |
|---|---|---|
| Pipeline **code + app live** avec réconciliation des deux flux de candidats | Shannon | Code (AGPL) |
| Threat model généré puis **éditable** par l'humain avant le scan | Cantina | Idée |
| Entrées : URL, repo, OpenAPI, Postman, identifiants | Strix, XBOW | Code (Strix) |
| Authentification avancée : TOTP, magic link, OTP email, SSO, création de comptes de test, mémorisation des schémas d'auth | RunSybil, Shannon | Idée + code Shannon |
| Knowledge pages des flux métier, connaissance cumulative, runs incrémentaux sur le diff | Tenzai, Strix | Idée |
| Mémoire vectorielle + graphe de connaissances | PentAGI (pgvector, Graphiti) | Code (MIT) |

### Outils branchés aux agents
| Outil | Source |
|---|---|
| Proxy HTTP Caido, navigateur Playwright, runtime Python pour PoC, Nuclei, recon | Strix |
| nmap, sqlmap, Metasploit, recherche d'exploits (Sploitus), scraper isolé | PentAGI |
| Outils exposés en **MCP** | HexStrike, Strix, Horizon3 |
| Un agent ne reçoit que les outils de sa mission | XBOW |

### Validation (priorité n°1)
| Fonctionnalité | Source |
|---|---|
| « No exploit, no report » : tout candidat non démontré est jeté | Shannon (code) |
| Validateurs **déterministes** par classe de vulnérabilité ; classes non couvertes étiquetées « preview » | XBOW (idée) |
| Validation multi-étapes : critique → reproductibilité sur session propre → triage FP → dédup | RunSybil (idée) |
| IDOR prouvé avec 2 comptes, reproduit N fois | BugBunny, XBOW |
| Score de confiance, états (vérifié / non vérifié / faux positif…) | Cantina |
| Benchmarks : XBOW (104, Apache), BountyBench, CyberGym | — |

### Sécurité et garde-fous
| Fonctionnalité | Source |
|---|---|
| **Safety judge** avant chaque action + **command checker** anti-destruction | XBOW |
| Niveaux d'impact (off / modéré / profond), limites de débit, fenêtres de test, URL protégées | XBOW, BugBunny |
| Pause avant escalade / chaînage, approbation humaine | Parameter, Aikido |
| Pre-flight checks, **bouton panique** | Aikido |
| Politiques d'autonomie par action (lecture seule par défaut) | Cantina |
| Revue du plan de test avant exécution | RunSybil |
| Périmètre imposé **au niveau réseau** | Tenzai |
| Conteneur éphémère, repo en lecture seule, pas de socket Docker hôte | Shannon, PentAGI, Aikido |
| Journal de décision complet (raisonnement, hypothèses, preuves) | XBOW, Tenzai |
| En-têtes pour marquer notre trafic | XBOW |

### Correction et suivi
| Fonctionnalité | Source |
|---|---|
| Re-test en **rejouant le PoC original** contre la PR de fix | Cantina, RunSybil |
| « Fix with AI » : prompt pour Claude Code / Codex / Cursor + serveur MCP qui expose les findings | RunSybil |
| Correctifs **systémiques** (un fix qui supprime beaucoup de chemins) | Horizon3 |
| Règle WAF comme mitigation immédiate | Tenzai |
| Rapports : technique, exécutif, auditeur (SOC 2 / ISO 27001), SARIF | Aikido, Parameter, Shannon |

### Intégration et exploitation
| Fonctionnalité | Source |
|---|---|
| CLI headless (code de sortie ≠ 0 si vuln), GitHub Action sur PR limitée au diff | Strix, Shannon |
| SARIF vers GitHub code scanning, porte de sévérité sur findings exploités seulement | Shannon |
| Skills pour Claude Code / Cursor / Codex | Strix |
| Installeur interactif, Docker Compose | PentAGI |
| Observabilité LLM (Langfuse, OpenTelemetry) | PentAGI |
| Runner interne Docker/OVA pour tester un réseau interne | Horizon3 (plus tard) |
| Leurres / tripwires | Horizon3 (hors périmètre au départ) |

---

## 3. Base de départ possible (à décider)

| Option | + | − |
|---|---|---|
| **Partir de Strix** (Python, Apache, le plus populaire) et y greffer le reste | Communauté, outils déjà intégrés, multi-cibles | Validation moins stricte que Shannon |
| **Partir de Shannon** (TypeScript, AGPL) | Pipeline de validation le plus rigoureux, CI/SARIF | Web seulement, 5 classes, pas de contributions externes acceptées en amont |
| **Partir de PentAGI** (Go, MIT) | Mémoire, UI, observabilité, réseau | Pas de porte de validation, stack lourde |
| **Nouveau squelette** qui importe des modules des trois | Architecture propre (coordinateur XBOW) | Plus de travail, mélange de langages à gérer |

Recommandation provisoire : **nouveau squelette en Python** (langage de Strix et de l'écosystème sécurité), architecture coordinateur/travailleurs à la XBOW,
porte de validation à la Shannon (réimplémentée ou portée), outils et sandbox repris de Strix, mémoire et supervision inspirées de PentAGI.
À valider lors de la phase de conception (ADR-0001).
