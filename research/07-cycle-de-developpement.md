# Le cycle de développement d'une application (comment font les pros)

Recherche du 2026-12-03. Synthèse de sources SDLC (IBM, TechTarget, Atlassian, Aha!), produit (Notion, Product School),
open source (guides de mainteneurs, Linux Foundation / Hyperledger, OpenSSF), sécurité (NIST SSDF, OWASP SAMM, SLSA) et exploitation (Google SRE, DORA).
Voir les liens en bas.

Le schéma n'est **pas linéaire** : c'est une boucle. Chaque phase peut renvoyer à une précédente.
Mais voici l'ordre « idée → application → vie après la sortie ».

```
 0. Idée
 1. Découverte (problème, utilisateurs, concurrence)
 2. Validation (est-ce que ça vaut le coup ? preuve de concept)
 3. Cadrage / spécification (PRD, périmètre, non-objectifs)
 4. Conception (architecture, ADR, modèle de menace, maquettes)
 5. Mise en place (repo, CI/CD, conventions, outillage)
 6. Développement itératif (sprints/jalons → MVP)
 7. Tests & assurance qualité
 8. Pré-versions (alpha → bêta → release candidate)
 9. Lancement (v1.0 / GA)
10. Exploitation (monitoring, support, incidents)
11. Maintenance (correctifs, sécurité, dépendances)
12. Évolution (nouvelles fonctions, versions majeures)
13. Fin de vie (dépréciation, archivage)
        ↺ les retours des phases 10–12 relancent 1–6
```

---

## 0. Idée
Une intuition : « il faudrait un outil qui… ». **Livrable :** une phrase de vision + le problème résolu.

## 1. Découverte
- Qui a le problème ? Comment le résout-il aujourd'hui ? Qu'est-ce qui existe déjà ?
- Étude de concurrence / état de l'art, entretiens utilisateurs, collecte de besoins.
- **Livrables :** personas, analyse concurrentielle, liste de problèmes / opportunités.
- *Pour Paratz : c'est ce qu'on fait avec `research/00` à `06`.*

## 2. Validation
- Vérifier les hypothèses **avant** de construire : faisabilité technique (preuve de concept / « spike »), intérêt utilisateur, contraintes légales.
- **Livrables :** PoC jetable, décision « go / no-go », risques identifiés.

## 3. Cadrage / spécification
- Le **PRD** (Product Requirements Document) : objectif, utilisateurs, fonctionnalités, exigences non fonctionnelles (perf, sécurité, coûts), **non-objectifs**, critères de succès.
- En approche classique : **SRS** (spécification des exigences logicielles).
- Priorisation (MoSCoW : Must / Should / Could / Won't) → définition du **MVP** (le plus petit produit utile).
- **Livrables :** PRD, backlog priorisé, définition du MVP, roadmap.

## 4. Conception
- **Architecture** : composants, flux de données, choix techniques.
- **ADR** (Architecture Decision Records) : un fichier court par décision importante (contexte, options, choix, conséquences).
- **Modèle de menace** dès la conception (recommandé par NIST SSDF / OWASP SAMM) — indispensable pour un outil offensif.
- Maquettes UI / UX, design de l'API, modèle de données.
- **Livrables :** document d'architecture, ADR, threat model, maquettes, contrats d'API.

## 5. Mise en place du projet
- Dépôt, branches, conventions de commit, revue de code obligatoire.
- **CI/CD** : build, lint, tests, analyse de sécurité, à chaque PR.
- Environnements : dev local, staging, prod.
- En open source : `LICENSE`, `README`, `CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY.md`, `MAINTAINERS`, gabarits d'issues / PR.

## 6. Développement itératif
- Découpage en jalons / sprints de 1–2 semaines ; chaque itération livre un petit morceau **utilisable**.
- Le MVP sort d'abord à un niveau très basique, puis on ajoute des couches à chaque itération.
- Pratiques : petites PR, revue de code, tests écrits avec le code, feature flags.
- **Livrables :** incréments fonctionnels, démo de fin d'itération.

## 7. Tests & qualité
- Pyramide : tests unitaires → intégration → bout en bout. Tests de non-régression.
- Sécurité : SAST, analyse des dépendances (SCA), secrets, revue de sécurité, pentest.
- Performance / charge si pertinent.
- *Pour Paratz : un banc d'essai d'apps vulnérables + benchmark (XBOW) = nos « tests de qualité » du moteur.*

## 8. Pré-versions
- **Alpha** : interne / testeurs proches, fonctionnalités incomplètes.
- **Bêta** : groupe restreint d'utilisateurs externes, collecte de retours.
- **Release candidate** : gel des fonctionnalités, on ne corrige que des bugs.

## 9. Lancement (v1.0 / GA)
- Release taguée, notes de version / **CHANGELOG**, documentation, annonce.
- Versionnage **SemVer** (MAJEUR.MINEUR.CORRECTIF) si on a une API/CLI publique.
- Sécurité de la chaîne d'approvisionnement : artefacts **signés**, **SBOM**, provenance (**SLSA**).

## 10. Exploitation (après la sortie)
- Surveillance : logs, métriques, alertes. Pour un service en ligne : **SLO** (objectif de fiabilité) et **budget d'erreur**.
- Support utilisateurs : issues GitHub, discussions, Discord.
- **Gestion d'incidents** : astreinte, runbooks (chaque alerte → une procédure), **post-mortems sans reproche** sous ~48 h.
- Période de **stabilisation** renforcée (~90 jours) après le lancement.
- Mesures : **métriques DORA** (fréquence de déploiement, délai de mise en prod, taux d'échec des changements, temps de restauration).

## 11. Maintenance
Quatre types classiques :
- **Corrective** : corriger les bugs.
- **Adaptative** : suivre l'environnement (nouvelles versions d'OS, de modèles LLM, d'outils, d'API).
- **Perfective** : améliorer perf / ergonomie.
- **Préventive** : dette technique, refactoring, mise à jour des dépendances (Dependabot/Renovate).
- Sécurité : traitement des vulnérabilités signalées via `SECURITY.md`, avis de sécurité, CVE.

## 12. Évolution
- Nouvelles fonctionnalités via la roadmap. En open source : **processus RFC** pour les changements importants (modèle Rust).
- Versions majeures avec guide de migration ; politique de dépréciation (on annonce, on garde un temps, puis on retire).
- Gouvernance : qui décide, comment on devient mainteneur, comment on publie.

## 13. Fin de vie
- Annonce de fin de support, dernière version, archivage du repo, plan pour les données.
- La maintenance est réduite au minimum puis arrêtée avant le retrait.

---

## Sources
- SDLC : https://www.ibm.com/think/topics/sdlc , https://www.techtarget.com/searchSoftwareQuality/tip/The-stages-of-the-SDLC-explained , https://www.freecodecamp.org/news/what-is-sdlc-software-development-life-cycle-phases-methodologies-and-processes-explained/ , https://dzone.com/articles/the-complete-guide-to-sdlc
- Produit : https://www.atlassian.com/agile/product-management/product-development , https://www.notion.com/blog/product-development-process , https://www.productschool.com/blog/product-management-2/product-development-process/ , https://uxcel.com/lessons/product-lifecycle-launch-terms-211
- Open source : https://www.github.com/ungoldman/open-source-maintenance-guidelines , https://lf-decentralized-trust.github.io/governance/guidelines/project-best-practices , https://www.freecodecamp.org/news/how-to-document-governing-procedures-for-open-source-communities/
- Sécurité : https://csrc.nist.gov/Projects/SSDF , https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf , https://slsa.dev , https://github.com/ossf/wg-best-practices-os-developers
- Exploitation / maintenance : https://www.computer.org/resources/software-maintenance , https://ussm.gsa.gov/m3/keyTask/5.5/ , https://services.google.com/fh/files/misc/sre-it-operations-whitepaper.pdf , https://www.atlassian.com/incident-management/devops/sre , https://getdx.com/blog/site-reliability-engineering/
