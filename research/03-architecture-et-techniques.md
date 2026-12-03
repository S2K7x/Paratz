# Architecture et techniques

## 1. Patterns d'architecture (d'après AppSec Santa / Stingrai, 2026)

| Pattern | Exemples | + | − |
|---|---|---|---|
| Agent unique ReAct | PentestGPT, hackingBuddyGPT | Simple, débogable, prévisible | Le contexte se remplit de sorties de scan, on « oublie » les findings anciens |
| Planificateur / exécutants | VulnBot, CHECKMATE | Chaque exécutant a un contexte frais, le planificateur lit des résumés | Qualité du plan = plafond |
| Rôles spécialisés | PentAGI, Shannon, Strix | Parallélisme, expertise par agent | Orchestration fragile, cascades d'échecs, coût LLM |
| Essaim dynamique | D-CIPHER, « centaines d'agents » (Aikido, Parameter) | Couverture, parallélisme massif | Coût, dédup nécessaire |
| Tableau noir (blackboard) | Cairn | Faits confirmés vs intentions à explorer, pas de rôles figés | Plus complexe à piloter |
| Basé MCP | HexStrike, AutoPentest-AI | Composable, modèle-agnostique | Raisonnement entièrement côté client |
| Natif Claude Code / Codex | Raptor, Claude Bug Bounty | Zéro middleware, itération rapide | Verrouillage écosystème |

**Pipeline récurrent chez les commerciaux :** Map/Probe → Attack/Exploit (agents parallèles par vecteur) → Prove/Verify (passe séparée) → Report → Fix PR → Retest.

## 2. Validation des findings (le cœur du sujet)

- **Principe XBOW (Black Hat USA 2025, B. Dolan-Gavitt) :** les faux positifs ne disparaissent pas parce que l'agent exécute des commandes.
  Solution : **l'agent fournit une preuve, du code déterministe non-IA la vérifie.**
  - Compromis du validateur : pour une lecture de fichier arbitraire, exiger un script qui lit *n'importe quel* fichier donné (strict, peu de FP, risque de rater des vrais bugs)
    vs. juste le contenu de `/etc/passwd` (laxiste, plus de FP).
  - Les validateurs XBOW peuvent aussi trier la sortie d'autres outils (SAST, autres IA).
  - *Le PDF du talk n'a pas pu être lu (> 10 Mo) ; infos tirées des résumés.*
- **Porte stricte :** Shannon jette tout ce qui n'est pas démontré ; Aikido/Parameter ont une passe de validation séparée ; la porte de sévérité CI ne compte que les findings exploités.
- **Re-test par rejeu :** Cantina rejoue le PoC original contre la PR de correctif ; Aikido relance de nouveaux agents ; AWS offre 3 revalidations par finding.
- **Reproductibilité :** BugBunny reproduit N fois (ex. IDOR 3/3) avec deux comptes de test.
- **Idées de validateurs déterministes à explorer :** canaris / tokens uniques injectés (XSS : exécution d'un callback ; SSRF : requête reçue sur un serveur OOB contrôlé ; SQLi : extraction d'une valeur connue ; IDOR : lecture d'une ressource du compte B depuis le compte A ; RCE : écriture/lecture d'un nonce).
- **Benchmarks avec vraie validation :** BountyBench, CyberGym (exécution vulnérable vs patché).

## 3. Boîte blanche + live

Lire le code pour générer des hypothèses, puis les confirmer sur l'app qui tourne (Shannon : réconciliation des deux flux).
Aikido : le code « améliore significativement les résultats » et la boîte noire coûte plus cher.
Cantina : threat model généré puis éditable par l'humain avant le scan.

## 4. Sandbox et isolation

- Docker partout (Strix, PentAGI, Shannon) ; souvent image type Kali avec outils préinstallés.
- Repo monté en **lecture seule** (Shannon), conteneurs éphémères supprimés après scan (Aikido).
- Ne **pas** monter le socket Docker de l'hôte ; préférer nœud worker séparé / DinD TLS (PentAGI).
- Navigateur isolé dans son propre conteneur.

## 5. Mémoire et contexte

- pgvector + graphe de connaissances (PentAGI/Graphiti), résumés de chaînes pour limiter le contexte.
- Connaissance cumulative entre runs + runs incrémentaux sur le diff (Tenzai, Strix cloud).
- Faits vs intentions (Cairn). Mémoire partagée multi-produits (Cantina).

## 6. Modèles

- Modèle-agnostique via LiteLLM / OpenRouter ; choix du modèle par tâche.
- Open-weight populaires : GLM (recommandé par Strix, utilisé par Tenzai), DeepSeek, Kimi, Qwen. Cantina publie son propre modèle.
- Risque : certains fournisseurs **refusent ou coupent** les tâches offensives ; programmes d'accès dédiés (OpenAI Trusted Access for Cyber, accès CVP chez Anthropic mentionné par Strix).
- Étude « Baselines Before Architecture » (arXiv 2607.13085) : des agents de code génériques font déjà beaucoup sur XBOW → toujours comparer à une baseline à modèle égal.

## 7. Outils typiques branchés aux agents

Proxy HTTP (Caido/Burp-like), navigateur Playwright, nmap, sqlmap, Metasploit, Nuclei, recon de sous-domaines, runtime Python pour PoC,
recherche d'exploits (Sploitus), MCP pour exposer des outils.

## 8. Garde-fous techniques

Périmètre imposé au niveau réseau, pre-flight checks, pause avant escalade/chaînage, bouton panique, limites d'appels d'outils,
budget (crédits / task-hours), mode léger vs agressif, journal complet (raisonnement, hypothèses, preuves), politiques d'autonomie par action.
