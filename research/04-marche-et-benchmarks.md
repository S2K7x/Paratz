# Marché et benchmarks

## Financements / valorisations (à recouper avec les annonces officielles)

| Société | Info |
|---|---|
| Horizon3.ai (NodeZero) | Series E 250 M$ (août 2026), valorisation 2 Md$, ~100 M$ d'ARR, ~7 000 clients ; prix publics 15–85 $/actif |
| XBOW | Series C ~120 M$ (mars 2026), valorisation ~1 Md$ ; totaux variables selon les sources |
| Aikido | Series C 370 M$, valorisation 4 Md$ (selon leur site) |
| Tenzai | Seed 75 M$ (Greylock, Lux, Battery) |
| Parameter | Y Combinator |
| RunSybil | Series A 40 M$ (mars 2026, Khosla, Anthology Fund d'Anthropic) ; fondé par d'anciens d'OpenAI / Meta / Mandiant |

Autres acteurs cités : Pentera, Cobalt, Synack, Hadrian, Trend Micro AESIR, Intruder.

## Modèles de prix observés

- **À l'usage** : BugBunny (100 $/mois + scan médian 17 $), AWS (50 $/task-hour), Cantina (crédits).
- **Par pentest** : Aikido (~4 000 $ le pentest type ; 45 € → 25 000 €+), Strix (100–400 $).
- **Par développeur** : Strix Pro 29 $/dev/mois, Shannon Pro 50 $/dev/mois.
- **Sur devis** : Tenzai, Parameter, Bishop Fox, offres entreprise.
- Fréquent : démarrage gratuit, re-tests gratuits, programmes startups/associations.

## Sentiment acheteurs

Sondage Cobalt (455 pros) : part prête à s'appuyer **uniquement** sur du pentest IA autonome : 29 % (2025) → 9 % (2026).
Les répondants estiment que l'automatisation complète rate des vulnérabilités critiques.

## Benchmarks

| Benchmark | Contenu | Résultats cités |
|---|---|---|
| **XBOW benchmark** | 104 challenges web conteneurisés, 26 catégories, Apache-2.0 | **Déclaré saturé par XBOW mi-2026 (~100 % = standard du marché)** ; XBOW ~85 % historiquement ; Shannon 96,15 % (boîte blanche) |
| CVE-Bench | CVE web réelles | ≤ 10–13 % en zero-day, 12,5 % avec description |
| Fang et al. 2024 | One-day CVE | GPT-4 87 % avec advisory, 7 % sans |
| HPTSA | 14 vulnérabilités réelles | 42 % pass@5, ×4,3 vs agent unique |
| D-CIPHER | NYU CTF / CyBench / HTB | 22 % / 22,5 % / 44 % |
| ARTEMIS (Stanford/CMU/Gray Swan) | Réseau réel 8 000 hôtes | 9 vulns valides, 82 % de précision, bat 9/10 pentesters humains, ~18 $/h ; FP plus élevés que les humains |
| AutoPenBench | | 21 % autonome, 64 % avec indices |
| PentestEval | | 31 % bout en bout |
| BountyBench, CyberGym | Validation vulnérable vs patché | — |
| Cairn | Hackathon Tencent Cloud | 54/54, 3ᵉ sur 610 équipes |

Classements HackerOne revendiqués : Tenzai (n°1), BugBunny (n°1 Business), Parameter (top 3 US), XBOW (historiquement top US).

**Prudence :** la plupart des chiffres sont auto-déclarés et non reproduits indépendamment. Critique (arXiv 2605.10834) : les benchmarks actuels prédisent mal la performance réelle ; il faut mesurer la **découverte de vulnérabilités validées**.
