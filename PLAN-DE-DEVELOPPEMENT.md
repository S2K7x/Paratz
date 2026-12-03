# Plan de développement de Paratz

Ce plan applique le cycle de développement professionnel (voir `research/07-cycle-de-developpement.md`) à notre projet :
un outil de pentest par IA **open source, non commercial**, construit en **fusionnant** les meilleurs projets existants (`research/08-fusion-des-projets.md`).

Pas de dates : on avance phase par phase. Chaque phase a une **porte de sortie** (ce qui doit être vrai pour passer à la suivante).

```
Phase 0  Idée                       ✅ fait
Phase 1  Découverte / recherche     ✅ fait (dossier research/)
Phase 2  Validation (PoC, go/no-go) ⬜ prochaine étape
Phase 3  Cadrage (PRD, MVP)         ⬜
Phase 4  Conception (archi, ADR, threat model)
Phase 5  Mise en place du projet (repo, CI, gouvernance)
Phase 6  Développement itératif → MVP (v0.x)
Phase 7  Tests & banc d'essai
Phase 8  Alpha → Bêta → Release candidate
Phase 9  Lancement v1.0
Phase 10 Exploitation communautaire
Phase 11 Maintenance
Phase 12 Évolution (v2 : réseau interne, etc.)
Phase 13 Fin de vie (le jour venu)
```

---

## Phase 0 — Idée ✅
« Un outil de pentest IA open source qui trouve des vulnérabilités, **les prouve**, et aide à les corriger, en reprenant le meilleur de l'existant. »

## Phase 1 — Découverte ✅
- État de l'art : 14 acteurs étudiés (`research/01`, `01b`, `02`).
- Techniques, marché, légal (`research/03` à `05`).
- **Porte de sortie :** on sait ce qui existe et ce qu'on veut reprendre. → Atteinte.

## Phase 2 — Validation (prochaine étape)
But : vérifier, **sans écrire le vrai produit**, que l'approche tient debout.
- Installer et faire tourner **Strix, Shannon et PentAGI** sur un même labo d'apps vulnérables (OWASP Juice Shop, DVWA, crAPI, quelques challenges XBOW).
- Comparer : vulnérabilités trouvées, faux positifs, coût en tokens, durée, qualité du code de chaque projet.
- Tester 2–3 modèles (un fermé, un open-weight local) pour voir lesquels acceptent les tâches offensives.
- Confirmer les décisions D4 (licence), D5 (base technique), D6 (périmètre), D7 (modèles) de `DECISIONS.md`.
- **Livrables :** `research/09-comparatif-pratique.md`, décisions confirmées.
- **Porte de sortie :** go/no-go + base technique choisie.

## Phase 3 — Cadrage
- **PRD** (`docs/PRD.md`) : vision, utilisateurs cibles (ex. développeurs, étudiants en sécu, petites équipes, chercheurs), problèmes résolus, fonctionnalités, exigences non fonctionnelles (sécurité, coût, local-first), **non-objectifs**.
- Priorisation **MoSCoW** des fonctionnalités de la matrice de fusion.
- Définition du **MVP**. Proposition :
  - Must : CLI ; cible = URL (+ repo optionnel) ; vérification d'autorisation ; 3 classes de vulnérabilité (IDOR/contrôle d'accès, injection SQL, XSS) ; validateurs déterministes ; rapport Markdown + SARIF ; sandbox Docker ; modèle au choix via LiteLLM.
  - Should : boîte blanche (code + live) ; GitHub Action ; re-test d'un fix.
  - Could : interface web, mémoire entre runs, fix automatique.
  - Won't (v1) : réseau interne, mobile, smart contracts.
- **Roadmap** publique (`ROADMAP.md`).
- **Porte de sortie :** PRD relu et validé.

## Phase 4 — Conception
- **Architecture** (`docs/architecture.md`) : coordinateur persistant, agents éphémères spécialisés, tableau noir faits/intentions, couche de validation, couche outils (MCP), sandbox, stockage, rapports.
- **ADR** (`docs/adr/`) — premières décisions :
  - ADR-0001 base technique (squelette neuf vs fork)
  - ADR-0002 langage(s) et stack
  - ADR-0003 licence
  - ADR-0004 abstraction des modèles (LiteLLM, local)
  - ADR-0005 isolation / sandbox
  - ADR-0006 format des findings (+ SARIF)
- **Modèle de menace de Paratz lui-même** (`docs/threat-model.md`) : un outil offensif peut être détourné (attaque de cibles non autorisées, fuite de secrets, sortie de sandbox, injection de prompt depuis la cible). Contre-mesures dès la conception.
- **Conception des garde-fous** : règles d'engagement en fichier (YAML), vérification de propriété, filtrage réseau, safety judge, kill switch, journal d'audit.
- **Spécification des validateurs** par classe de vulnérabilité.
- **Porte de sortie :** architecture + ADR + threat model validés.

## Phase 5 — Mise en place du projet
- Repo : branches, protections, revue obligatoire, conventions de commit.
- Fichiers open source : `LICENSE`, `NOTICE`/`THIRD_PARTY.md` (attributions des projets repris), `README`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, **`SECURITY.md`**, `MAINTAINERS.md`, gabarits d'issues/PR, **politique d'usage responsable** (n'utiliser que sur des cibles autorisées).
- **CI** : lint, tests, analyse de sécurité du code, des dépendances et des secrets à chaque PR.
- Labo de test en Docker Compose (apps vulnérables) utilisable en local et en CI.
- **Porte de sortie :** un « hello world » passe la CI.

## Phase 6 — Développement itératif → MVP
Petites itérations, chacune livrant quelque chose qui tourne. Ordre proposé :

| Version | Contenu | Repris de |
|---|---|---|
| v0.1 | CLI + sandbox Docker + un agent qui cartographie une app et lit les règles d'engagement ; vérification d'autorisation | Strix, PentAGI |
| v0.2 | Coordinateur + agents éphémères ; **1 classe de vuln de bout en bout** (ex. SQLi) avec validateur déterministe et rapport | XBOW (idée), Shannon |
| v0.3 | IDOR (2 comptes) + XSS (navigateur headless) ; consensus ; dédup | RunSybil, BugBunny, XBOW |
| v0.4 | Garde-fous complets : safety judge, command checker, niveaux d'impact, kill switch, journal d'audit | XBOW, Aikido, Cantina |
| v0.5 | Boîte blanche : analyse de code + réconciliation avec le live | Shannon |
| v0.6 | Sorties : SARIF, GitHub Action, porte de sévérité ; re-test par rejeu du PoC | Shannon, Strix, Cantina |
| v0.7 | Auth avancée (TOTP, OTP email, SSO), mémoire, threat model éditable | RunSybil, PentAGI, Cantina |

- Chaque version est mesurée sur le banc d'essai (Phase 7) : on ne régresse jamais.

## Phase 7 — Tests & banc d'essai (en continu dès v0.1)
- Tests unitaires et d'intégration du code.
- **Banc d'essai du moteur** : labo d'apps vulnérables + les 104 challenges XBOW (saturés mais utiles en non-régression) + plus tard BountyBench / CyberGym.
- Mesures suivies à chaque version : vulnérabilités validées trouvées, **taux de faux positifs**, coût en tokens, durée.
- Toujours comparer à une **baseline** (un agent de code générique avec le même modèle) : si on ne fait pas mieux, l'architecture n'apporte rien.
- Audit de sécurité de Paratz lui-même (on se pentest nous-mêmes).

## Phase 8 — Pré-versions
- **Alpha** (v0.8) : nous + quelques testeurs de confiance, sur labos uniquement.
- **Bêta** (v0.9) : publique, étiquetée expérimentale ; collecte de retours via issues.
- **Release candidate** : gel des fonctionnalités, correction de bugs seulement.

## Phase 9 — Lancement v1.0
- Release taguée **SemVer**, `CHANGELOG.md`, documentation complète (installation, règles d'engagement, ajout d'un validateur, ajout d'un outil).
- Artefacts **signés**, **SBOM**, provenance SLSA.
- Annonce (GitHub, communautés sécurité).

## Phase 10 — Exploitation (après la sortie)
Comme c'est un outil open source (pas un service en ligne), l'« exploitation » est surtout communautaire :
- Tri des issues et PR, discussions, éventuellement un Discord.
- Traitement des failles de Paratz signalées via `SECURITY.md` (avis de sécurité, CVE si nécessaire).
- Suivi des usages abusifs signalés.
- Période de stabilisation renforcée après la v1.0 (~90 jours).

## Phase 11 — Maintenance
- **Corrective** : bugs.
- **Adaptative** : nouveaux modèles LLM, changements des fournisseurs (refus cyber), nouvelles versions des outils (Caido, Playwright, nmap…).
- **Perfective** : vitesse, coût en tokens, ergonomie.
- **Préventive** : mises à jour automatiques des dépendances (Dependabot/Renovate), dette technique.
- **Synchronisation avec les projets sources** : surveiller Strix / Shannon / PentAGI pour reprendre leurs améliorations.
- Benchmark relancé régulièrement : un nouveau modèle peut tout changer.

## Phase 12 — Évolution
- Processus **RFC** pour les grosses fonctionnalités, roadmap publique.
- Pistes v2 : réseau interne (runner Docker à la Horizon3), cloud, mobile, apps IA/MCP, interface web, chaînage avancé.
- Versions majeures avec guide de migration et politique de dépréciation.
- Gouvernance : comment devenir mainteneur, qui publie les versions.

## Phase 13 — Fin de vie
Le jour où le projet s'arrête : annonce, dernière version, repo archivé, pointeur vers les alternatives.

---

## Prochaine action concrète
**Phase 2** : monter un labo et faire tourner Strix, Shannon et PentAGI côte à côte, puis confirmer les décisions D4 à D7.
