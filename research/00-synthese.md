# Synthèse : le pentest par IA (décembre 2026)

Recherche faite le 2026-12-03 à partir des sites listés dans [sources.md](sources.md).
Les chiffres (faux positifs, CVE, clients) sont **déclarés par les éditeurs** et non vérifiés, sauf mention contraire.

## En une phrase

Le marché est passé du « scanner + LLM » à des **essaims d'agents** qui cartographient une app, lancent des attaques en parallèle,
puis **ne rapportent que ce qu'ils ont réellement exploité** (PoC rejouable), et ouvrent une PR de correctif + re-test automatique.

## Les acteurs étudiés

| Acteur | Type | Boîte noire / blanche | Validation | Déploiement | Prix public |
|---|---|---|---|---|---|
| **Cantina – Apex** | SaaS commercial | Les deux | PoC enregistré + rejeu sur la PR de fix | SaaS | Crédits, prix non affiché |
| **BugBunny** | SaaS commercial | Les deux (+ mobile, binaire, smart contracts) | Preuve d'exploitabilité enregistrée | SaaS | 100 $/mois + scans à l'usage (médiane 17 $) |
| **Parameter** (YC) | SaaS commercial | Noire/grise/blanche | Passe de validation séparée, « <1 % FP » | SaaS | Paliers sans montant |
| **Tenzai** | Commercial entreprise | Noire/grise/blanche | Exploits reproductibles, chaînage | Non précisé | Démo seulement |
| **Aikido – AI Pentest** | Module d'une plateforme AppSec | Blanche (std), noire/grise en option | Agents de re-test re-exploitent chaque finding | SaaS + on-prem (« Aikido Machine ») | ~4 000 $ / pentest type |
| **AWS Continuum** (ex-Security Agent) | Service cloud AWS | Doc + code + app live | Exploits reproductibles, revalidation | AWS console | 50 $/task-hour |
| **Bishop Fox** | Cabinet de conseil + service managé | — | Validation **humaine** de chaque résultat | Service | Non affiché |
| **FlySec** | Équipe humaine de bug bounty (Vietnam) | — | Humaine | — | — (pas de produit IA) |
| **Strix** | Open source (Apache-2.0) + cloud | Les deux | PoC fonctionnel requis | CLI Docker / cloud | OSS gratuit, Pro 29 $/dev/mois |
| **PentAGI** | Open source (MIT) auto-hébergé | Surtout noire (réseau + web) | Consigne méthodo, pas de porte PoC stricte | Docker Compose | Gratuit (+ offre entreprise) |
| **Shannon** (Keygraph) | Open source (AGPL-3.0) + cloud | Blanche (code + app live) | « No exploit, no report » | `npx` + Docker | OSS gratuit, Pro 50 $/dev/mois |

## Enseignements clés

1. **La validation est LE différenciateur.** Tout le monde vend « zéro / <1 % de faux positifs ». La technique qui marche (XBOW, Shannon, Aikido) :
   l'agent fournit une **preuve**, et un **code non-IA / un agent séparé** la vérifie. Une trouvaille non démontrée est jetée.
2. **Boîte blanche > boîte noire** en qualité : lire le code pour orienter les attaques sur l'app live (Shannon, Aikido, Parameter, Cantina).
   Aikido fait même payer plus cher la boîte noire (plus d'agents nécessaires).
3. **Boucle complète trouver → corriger → re-tester** : PR de correctif automatique puis rejeu du PoC sur la PR (Cantina, Aikido, BugBunny, Parameter).
4. **Modèle-agnostique.** Les meilleurs harnais choisissent le modèle par tâche (AWS, Tenzai). Les modèles open-weight (GLM, DeepSeek, Kimi)
   sont recommandés par Strix/Tenzai, notamment parce que certains fournisseurs fermés **refusent ou interrompent** les charges offensives.
5. **Garde-fous = argument de vente** : périmètre verrouillé au niveau réseau, pause avant escalade, bouton panique, journal d'audit complet,
   politiques d'autonomie par action (Cantina, Aikido, Tenzai, BugBunny).
6. **Livrables orientés conformité** : rapports auditeur SOC 2 / ISO 27001 / PCI 11.4, lettre d'attestation. C'est ce qui fait payer les PME.
7. **CI/CD** : pentest sur chaque PR/déploiement (Strix GitHub Action, Shannon Action + SARIF, AWS CI/CD).
8. **Les agents de code génériques sont déjà forts** : une étude 2026 montre que Codex/OpenCode « nus » résolvent une grande part du benchmark XBOW.
   → la valeur est dans la validation, le contexte, le périmètre et le produit, pas dans une architecture d'agents exotique.
9. **Confiance du marché** : un sondage Cobalt indique que la part d'organisations prêtes à se reposer *uniquement* sur du pentest IA autonome
   est passée de 29 % (2025) à 9 % (2026). Le « humain dans la boucle » reste vendeur (Bishop Fox, offre CREST d'Aikido).

Voir [06-pistes-pour-paratz.md](06-pistes-pour-paratz.md) pour ce que ça implique pour notre projet.
