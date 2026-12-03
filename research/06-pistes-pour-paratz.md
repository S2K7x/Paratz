# Pistes pour Paratz

> **Mise à jour 2026-12-03 :** décidé — projet **open source non commercial**, construit par **fusion** des projets existants.
> Voir `DECISIONS.md`, `research/08-fusion-des-projets.md` et `PLAN-DE-DEVELOPPEMENT.md`. Les angles « prix » ci-dessous ne s'appliquent plus.

## Constat

- Le marché est **encombré et très financé** (Aikido 4 Md$, Horizon3 2 Md$, XBOW 1 Md$, Tenzai 75 M$ de seed) et l'open source est déjà très bon (Strix ~79k ⭐, Shannon ~53k ⭐).
- Les briques de base (agents + Docker + Playwright + LLM) sont banalisées ; des agents de code génériques font déjà beaucoup.
- La différence se fait sur : **validation fiable**, **qualité du contexte** (code, specs, logique métier), **garde-fous**, **livrables** (rapports de conformité, PR de fix), **prix** et **niche**.

## Angles de positionnement possibles

1. **Marché francophone / européen** : rapports en français, hébergement UE, RGPD, livrables alignés sur ISO 27001, NIS2, DORA, PASSI/ANSSI. Peu d'acteurs ciblent ça explicitement.
2. **PME / startups à petit prix** : modèle à l'usage type BugBunny, démarrage gratuit, rapport « auditeur » pour SOC 2 / ISO.
3. **Auto-hébergé / souverain** : modèles open-weight locaux (GLM, Qwen, DeepSeek), air-gapped — ce que seuls Aikido Machine et les offres entreprise proposent.
4. **Niche technique** : API/GraphQL, apps IA/MCP, logique métier multi-comptes (IDOR/authz), mobile…
5. **Hybride IA + humain** : l'IA trouve et prouve, un pentester humain (type FlySec) valide et signe — répond à la baisse de confiance dans le « 100 % autonome ».

## Ébauche de MVP (concept, pas de code)

- **Entrées :** URL + (optionnel) repo + spec OpenAPI + 2 comptes de test.
- **Pipeline :** vérification de propriété du domaine → carte de l'app → threat model éditable → agents par classe de vuln (authz/IDOR, injection, XSS, SSRF, authn) → **validateurs déterministes par classe** (canaris, serveur OOB, comptes A/B) → rapport.
- **Sandbox :** conteneur éphémère par scan, egress filtré sur le périmètre, repo en lecture seule.
- **Sorties :** rapport PDF/Markdown FR+EN, SARIF, PR de correctif, re-test par rejeu du PoC.
- **CI :** GitHub Action sur PR (scan rapide limité au diff).
- **Garde-fous :** non destructif par défaut, approbation avant escalade, kill switch, journal d'audit.

## Questions ouvertes

- ~~Open source ou fermé ?~~ → open source, non commercial. Licence : AGPL-3.0 recommandée (à confirmer).
- ~~Base existante ou zéro ?~~ → fusion des projets existants ; forme exacte à décider (ADR-0001).
- Quels modèles : API fermées (risque de refus cyber) ou open-weight auto-hébergés ?
- Quels utilisateurs cibles en priorité (développeurs, étudiants, chercheurs, petites équipes) ?
- Benchmarks pour mesurer nos progrès : XBOW (104 challenges), banc maison d'apps vulnérables (Juice Shop, DVWA, crAPI…), BountyBench/CyberGym.
- Cadre juridique (CGU, autorisation, assurance RC pro).

## Sujets à creuser ensuite

- Lire le comparatif Doyensec Aikido vs XBOW et le doc `shannon-xbow-aikido-benchmark.md`.
- Billets techniques : XBOW « 200 zero-days, zero false positives », Cantina « AI vs human pentest benchmark » et « Apex vs Claude/Codex ».
- ~~RunSybil, Horizon3 NodeZero~~ (voir `01b`) ; Pentera, Hadrian non étudiés.
- Page Shannon (shannon-ai.com, 403) et PDF du talk Black Hat (trop gros) : à récupérer autrement.
