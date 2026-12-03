# Décisions du projet

Journal des décisions prises. Les décisions d'architecture détaillées iront dans `docs/adr/` (une décision par fichier).

| # | Date | Décision | Statut |
|---|---|---|---|
| D1 | 2026-12-03 | Paratz est **open source** et **ne sera pas commercialisé**. | Décidé |
| D2 | 2026-12-03 | On **ne réinvente pas la roue** : on fusionne les fonctionnalités, architectures et logiques des projets existants et on les optimise (voir `research/08-fusion-des-projets.md`). | Décidé |
| D3 | 2026-12-03 | On suit un cycle de développement professionnel (voir `PLAN-DE-DEVELOPPEMENT.md`). | Décidé |
| D4 | — | Licence : **AGPL-3.0** recommandée (seule licence qui permet de reprendre du code Strix + PentAGI + Shannon, et qui empêche un SaaS fermé basé sur Paratz). | **À confirmer** |
| D5 | — | Base technique : nouveau squelette Python qui reprend des modules existants (vs fork de Strix / Shannon / PentAGI). | **À confirmer (ADR-0001)** |
| D6 | — | Périmètre de la v1 : apps web et API (le réseau interne viendra plus tard). | **À confirmer** |
| D7 | — | Modèles : agnostique via LiteLLM, avec support des modèles locaux open-weight. | **À confirmer** |
