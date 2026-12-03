# Concurrents commerciaux

Sites lus le 2026-12-03. Métriques = déclarations éditeur, non vérifiées.

---

## Cantina — Apex (cantina.security)

**Quoi :** « Agentic Security Platform » avec une mémoire partagée (« security brain ») et 4 produits :
Apex (pentest IA + sécurité du code), Clarion (SOC agentique), Bounties (validation par chercheurs + dédup), Onchain (audit smart contracts via Spearbit).
Publie aussi un modèle open-weights **Apex Flash-1**.

**Fonctionnement d'Apex :**
- Génère d'abord un **threat model** (`threat_model.md`) modifiable par l'utilisateur : chemins d'attaque, impacts prioritaires, ce qu'il faut ignorer. Les agents (« hunters ») le suivent.
- Budget en **crédits** par scan (ex. arrêt à 200 crédits) ; courbe de « saturation » qui estime combien de failles restent à trouver.
- Boîte noire (apps/API live sans code) **et** revue de code / scan de PR.
- Chaque finding : résumé, code concerné, **PoC enregistré** (code + replay terminal), impact, fix, checklist, score de confiance (ex. 0,99).
- États : Verified, Accepted, Pending Merge, Unverified, Invalid/False positive, Dismissed.
- **Fix review** : on lie une PR, Apex **rejoue le PoC original** contre elle.
- Plateforme : « autonomy policies » par action (lecture seule par défaut, écriture accordée par action ; approbation humaine via Slack/SMS/appel).

**Intégrations :** GitHub (`@cantina-apex scan this pr`, check de PR), CLI (`apex scan/status/findings`), export Linear/Jira, Markdown/CSV, liens de partage protégés.
**Déploiement :** SaaS. **Prix :** crédits, montant non affiché.
**Revendications :** 97 % de faux positifs en moins, 50 000+ vulnérabilités analysées, 9 000+ chercheurs, bugs trouvés chez GitLab, Anthropic, Apple, Coinbase… Logos : Mastercard, Coinbase, Robinhood. SOC 2 Type II.
**Différenciateur :** boucle fermée finding → fix vérifié par rejeu du PoC ; mémoire partagée entre produits.

---

## BugBunny (bugbunny.ai)

**Quoi :** « AI security engineer » qui teste apps, code et cloud 24/7, vérifie les findings et ouvre des PR de correctif.
Cibles : web (sites, API, SPA), **mobile** (Android/iOS), **binaires/daemons/CLI**, **smart contracts**, **nœuds blockchain**.

**Fonctionnement (4 étapes) :** Connect (domaines, repos, comptes cloud) → Map (inventaire hôtes/endpoints/dépendances, mis à jour à chaque release)
→ Find & prove (vérifie l'exploitabilité, enregistre la preuve) → Fix (PR à relire).
- Exemple boîte noire : IDOR avec deux comptes de test, reproduit 3/3. Boîte blanche : pointe la ligne exacte.
- Teste les **nouvelles CVE dès leur publication**.
- Modes léger / agressif. Avertissement explicite : un scan peut modifier/supprimer des données, envoyer des emails ; « l'IA peut mal interpréter vos instructions et agir sans demander ». Recommande staging + compte de test + backups, et donne un prompt de prudence type.

**Intégrations :** GitHub (PR), AWS, domaines.
**Prix (publié) :** 100 $/mois de plateforme + portefeuille à l'usage. Coût d'un scan (juin 2026, 8 958 scans) : médiane 17,39 $, moyenne 32,11 $, P25 7,22 $, P75 45,80 $. Entreprise sur devis.
**Revendications :** 110 CVE coordonnées sur 49 produits (UniFi OS, Airflow, Langflow, React Router, lodash, etcd…), n°1 HackerOne Business (mars 2026).
**Différenciateur :** prix à l'usage très bas, couverture de cibles très large.

---

## Parameter (parameter.ai) — Y Combinator (Anytool, Inc.)

**Quoi :** pentest IA + sécurité continue. Modules : Pentesting, Cloud, Supply chain, **Sentinel** (revue de PR IA), **Watchtower** (cartographie d'actifs externes).
**Fonctionnement :** Probe (cartographie depuis le code, une spec OpenAPI ou juste l'URL) → Exploit (« des centaines d'agents » en parallèle) → Verify (passe de validation séparée ; ce qui n'est pas prouvé est retiré).
- **S'arrête sur un finding exploitable** et montre l'analyse avant d'aller plus loin ; pas de chaînage/escalade sans opt-in.
- Pas d'actions destructives (pas de DROP, pas de DoS), journal d'audit complet.
- Couverture : web, infra, API (REST/GraphQL/gRPC), auth, apps IA/LLM (prompt injection, abus d'outils), mobile Android.
- Rapports : exécutif, client, **auditeur (SOC 2 / ISO 27001)**, remédiation. PR de fix + re-test.

**Intégrations :** Linear, PR de fix, bouton « Copy AI Instructions ».
**Prix :** Single App / Rightsized / Continuous, montants non affichés ; « au prix de l'app, pas au siège ».
**Revendications :** <1 % de faux positifs, premiers résultats en 24 h, Top 3 US sur HackerOne. Se compare à Cobalt, Horizon3, Pentera, XBOW, Aikido.

---

## Tenzai (tenzai.com)

**Quoi :** « AI Hacker for Enterprise ». Fondé en 2025 (Pavel Gurvich, Ariel Zeitlin, Ofri Ziv, Itamar Tal, Aner Mazur). **Seed de 75 M$** (Greylock, Lux, Battery).
**Fonctionnement :**
- « Agentic harness » qui utilise les **meilleurs modèles frontier ET open-weight selon la tâche** (GLM 5.2 cité pour son run HackerOne).
- Mode autonome ou **interactif** (piloter l'agent pas à pas, injecter du contexte métier).
- Focus **logique métier et chaînage** (« du navigateur à la base de données ») ; « knowledge pages » qui documentent les flux métier.
- **Connaissance cumulative** entre runs ; runs incrémentaux qui ne testent que ce qui a changé.
- Remédiation : **règle WAF** validée comme mitigation immédiate, puis fix permanent (guide, prompts pour assistant de code, ticket), puis re-test.
- Domaines : web, mobile (émulateur Android + statique iOS/Android), IA/MCP (tool poisoning), API, réseau externe, **réseau interne** (graphe ATT&CK, mouvement latéral, assumed-breach).
- Garde-fous : périmètre imposé **au niveau réseau**, chaque action vérifiée et journalisée (raisonnement, hypothèses, preuves).
- Valide aussi les findings de scanners et de bug bounty.

**Prix :** démo. **Revendications :** n°1 HackerOne, top 1 % sur 6 plateformes CTF.

---

## Aikido Security — AI Pentest (aikido.dev/attack/aipentest)

**Quoi :** plateforme AppSec complète (SCA, SAST, secrets, CSPM, IaC, conteneurs, runtime, AutoFix) dont le pentest IA est un module.
Système multi-agents Detect / Fix / Deploy / Verify.

**Fonctionnement :** Map (code + specs API, ou app live) → Attack (« des centaines d'agents », chacun sur un vecteur) → Prove (passe de validation séparée ; « unproven issues are dropped »).
- Findings rapportés **uniquement après exploitation réussie contre la cible live**. Agents de re-test re-exploitent chaque finding ; re-test du patch.
- Types : Web/API, Réseau (depuis un domaine), Mobile, **Agent/MCP** (chats, RAG, outils, mémoire).
- Garde-fous : choix des domaines attaquables, **pre-flight checks**, **bouton panique**, pause pour approbation humaine avant escalade, tout est journalisé.
- Boîte blanche par défaut ; noire/grise **plus chère** (« plus d'agents nécessaires »). Le code « améliore significativement les résultats ».
- Pentest continu à chaque déploiement (détecte les changements sensibles via le repo).
- Repos clonés dans des conteneurs temporaires par client, supprimés après scan. Version **on-prem air-gapped sur serveur GPU** (« Aikido Machine »).

**Rapports :** auditeur (SOC 2, ISO 27001, HIPAA), management, client, post-remédiation, **lettre d'attestation**.
**Prix (publié) :** pentest type ≈ 3 500 € / 4 000 $ (1 app + API, boîte blanche, « profondeur d'un pentest manuel de 2 semaines », re-tests gratuits 6 mois). « Rightsized » 45 € → 25 000 €+. Démarrage gratuit (high/critical débloqués au paiement).
**Revendications :** Series C 370 M$, valorisation 4 Md$, 99 % de FP en moins, accrédité CREST, FedRAMP Moderate. Clients : Revolut, Deel, Visma, Toyota…

---

## AWS Continuum (ex-AWS Security Agent)

La page FR décrit encore « AWS Security Agent » ; la page EN l'appelle désormais **AWS Continuum** (« Security Agent, now part of AWS Continuum » d'après une citation client).

**Quoi :** service de sécurité autonome : découvre, priorise, valide et corrige.
Modules : code vulnerabilities (GA), **penetration testing (GA)**, supply chain (preview), agents/shadow agents (gated preview), threats (gated preview).
**Cas d'usage d'origine :** revue de design (docs d'archi vs bonnes pratiques), revue de code (PR), **pentest à la demande**.

**Fonctionnement :**
- « Agents IA spécialisés » ; « **agent spaces** » (un par application) configurés par un admin.
- Démarre sur l'OWASP Top 10 puis se personnalise à partir des docs et du code ; plan d'attaque qui s'adapte aux réponses.
- Scénarios multi-étapes, logique métier, chemins d'exploit reproductibles, analyse d'impact, fix prêts à appliquer, PR de correctif.
- **Modèle-agnostique** : plusieurs modèles frontier, chacun sur ce qu'il fait le mieux.
- Cibles : AWS, on-prem, hybride, autres clouds. Auth via identifiants statiques, IAM, clés API, Secrets Manager, Lambda (identifiants dynamiques).
- Données : pas d'entraînement sur données client, chiffrement KMS, logs dans CloudWatch du client.

**Prix :** pentest **50 $/task-hour** (facturé à la seconde, tâches parallèles) ; essai 2 mois jusqu'à 400 task-hours/mois ; 3 revalidations gratuites par finding.
Code : 100–200 $/M lignes/mois + 10 $ par unité d'inférence.
**Revendications clients :** durée de test réduite de 90 % (HENNGE), heures au lieu de jours (SmugMug).

---

## Bishop Fox (bishopfox.com)

**Quoi :** cabinet offensif historique (20+ ans), désormais aussi service managé. **Pas un outil autonome** : l'IA assiste les experts.
- **Continuous Security Testing** (« A managed service, not another tool ») : Attack Surface Discovery, Attack Surface Testing (preuve d'exploitabilité), Emerging Threat Testing. Cadré comme **CTEM** (Gartner) en service. Portail, Jira, ServiceNow, API, assistant IA lecture seule.
- **AI Security** : tests d'apps LLM et d'agents (prompt injection, excessive agency…). Intègre les modèles cyber d'OpenAI « Daybreak Blue/Red » via le programme Trusted Access for Cyber.
- Open source : **Sliver** (C2 red team), **AIMap** (découverte d'endpoints IA exposés).
- Positionnement : « AI can generate findings at scale. That isn't the goal. » — chaque résultat est confirmé par un humain.
**Revendications :** 1 800+ clients, 70 % du Fortune 10.

---

## FlySec (flyseccorp.com)

**Pas un produit IA.** Équipe vietnamienne (Hô-Chi-Minh-Ville) d'une dizaine de chasseurs de bugs humains, fondée en 2020, nommée FlySec en 2023.
Travaille via HackerOne, Bugcrowd, Intigriti, Immunefi, Synack, YesWeHack. Revendique « 1000+ programmes avec rapports valides » (52 listés).
Intérêt pour nous : référence du **savoir-faire humain** à encoder dans les agents (race conditions, cache poisoning, fuites via Wayback Machine…), et potentiel partenaire / validateur humain.
