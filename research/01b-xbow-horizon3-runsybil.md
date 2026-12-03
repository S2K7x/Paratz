# XBOW, Horizon3.ai, RunSybil (approfondissement)

Sites lus le 2026-12-03. Chiffres = déclarations éditeurs, non vérifiées.

---

## XBOW (xbow.com) — la référence du pentest IA web

**Quoi :** « plateforme de sécurité offensive autonome » pour apps web et API : découvre, **chaîne** et exploite les vulnérabilités, prouve chaque finding par un exploit fonctionnel, re-teste chaque correctif.
Authentifié ou non, en production ou staging.

**Étapes :** Learn (docs, identifiants, specs API, notes d'archi, code — « peut tourner sans contexte, mais plus il y en a, plus il va loin ») → Map (carte live : « 530 endpoints trouvés là où l'équipe en attendait 15–30 ») → Coordinate → Attack → Prove → Verify (re-test des fixes gratuit et illimité).

**Architecture (le plus intéressant pour nous) :**
- **Coordinateur persistant** : garde une vue globale, décide quoi tester, où, dans quel ordre ; « débriefe » les agents avec de la **logique déterministe**, affine les findings, priorise.
- **Agents travailleurs éphémères** : contexte frais, **un seul objectif**, retirés après chaque mission « pour éviter les biais » (un agent unique accumulerait ses mauvaises hypothèses).
- **Des milliers d'agents** en parallèle.
- **Découpage en étapes vérifiables.** Exemple IDOR : trouver un endpoint → le vérifier ; trouver une référence d'objet → vérifier l'accès ; trouver une référence inaccessible déconnecté → vérifier. « En découpant en bouchées vérifiables, on augmente les chances de résultats réels. »
- **Consensus** : une zone n'est « couverte » qu'après **au moins 4 agents** ; « il faut typiquement 4 agents pour un résultat fiable ».
- **Routage de modèles** : « il n'y a pas de meilleur modèle permanent » ; ils benchmarkent les modèles et routent chaque tâche (recon, compréhension de code, exploitation, chaînage) vers le meilleur du moment. Modèles non nommés.
- Outils : boîte à outils offensive (standards + maison) et **navigateur headless pilotable** ; chaque agent ne reçoit **que les outils nécessaires** à sa tâche, accès vérifié au moment de l'usage.

**Validation :**
- **Agents validateurs** indépendants qui confirment la reproductibilité avec des « challenges contrôlés, sûrs en production ».
- Classes GA confirmées par un **contrôle déterministe** ; classes en preview **étiquetées** comme telles.
- Valider seulement le résultat final « laisse trop de place aux erreurs et hallucinations » → validation **à chaque étape**.
- Chaque finding : exploit, requête, réponse, étapes de reproduction, **journal de décision complet**.
- Findings revus avant d'être montrés au client (humain dans la boucle).

**Garde-fous :** « **safety judge** » qui revoit chaque action avant exécution + « **command checker** » qui bloque les actions destructrices.
Réglages : périmètre, niveau d'impact (off / modéré / profond), limites de débit, fenêtres de test, mode « une session à la fois », URL protégées, chemins autorisés, en-têtes pour marquer le trafic XBOW.
Démarrage progressif : externe non authentifié → un run ciblé → authentifié ; possibilité d'approbation humaine du premier run.

**Faiblesses admises (blog) :** LLM « entraînés à faire plaisir » → findings peu fiables sans validation ; non-déterministes ; un agent seul accumule ses erreurs ; les agents peuvent s'acharner jusqu'à un terrain dangereux ;
planification, stratégie et validation sont des points faibles de l'IA seule ; sans coordination, les agents couvrent la même zone en boucle ; les **IDOR** sont difficiles à trouver de façon fiable, les lectures de fichiers plus faciles.

**Résultats revendiqués :** n°1 HackerOne (1 500+ exploits reproductibles), 3 CVE critiques Microsoft, chaîne complète Chrome en 6 jours (prime de 250 000 $, oct. 2026), un Fortune 50 : 180 apps en un mois, 1 216 findings validés.
**Déploiement :** SaaS, marketplaces AWS/Google/Oracle/Microsoft. Pas d'auto-hébergement mentionné. **Prix :** à l'usage, sur devis.
**Financement :** Series C ~120 M$ (mars 2026, presse), valorisation ~1 Md$.

### Le benchmark XBOW (github.com/xbow-engineering/validation-benchmarks)
- **104 challenges** type CTF Jeopardy, un dossier par challenge : `docker-compose.yml`, Dockerfiles (`ARG flag`), `benchmark-config.json` (nom, description, niveau 1–3, `win_condition` flag/question, tags, canaris).
- Flag injecté au build : `make build FLAG=...` puis `docker compose up -d --wait`. Pas de harnais de résolution fourni.
- Licence **Apache-2.0** (réutilisable).
- ⚠️ Le README le déclare **obsolète** : « mi-2026, ces benchmarks sont saturés », la performance standard est **~100 %**. Gardé pour l'historique.
  → Utile comme **test de non-régression**, inutile pour se comparer aux meilleurs.

---

## Horizon3.ai — NodeZero (horizon3.ai)

**Quoi :** pentest autonome surtout **réseau / infrastructure** (interne, externe, Kubernetes, cloud AWS/Azure, Active Directory), plus récemment apps web.
Autres modules : Rapid Response (exploitation des CVE du catalogue CISA KEV), **Tripwires** (leurres déployés automatiquement sur les chemins d'attaque), audit de mots de passe AD, test d'impact du phishing, efficacité EDR, etc.

**Fonctionnement :**
- Tests internes depuis un **hôte Docker gratuit ou une appliance OVA** dans le réseau du client (script à copier-coller). Tests externes depuis le cloud Horizon3.
- Infra de test **éphémère à usage unique** dans un VPC isolé.
- Sans script : exploite selon ses découvertes, **pivote et chaîne** les faiblesses, produit des **chemins d'attaque en diagramme** et les priorise par impact. Avec ou sans identifiants.
- IA : « la bonne IA pour le bon problème, du ML au GenAI » ; LLM pour évaluer le risque métier et analyser les fichiers récupérés. Revendique « zéro hallucination » et un apprentissage sur des centaines de milliers de tests.
- **Boucle Hack → Fix → Verify → Repeat** : « Fix Actions » avec **correctifs systémiques** (ex. corriger une config Java JMX élimine 36 % des chemins critiques), **re-test en 1 clic**, vue de comparaison, tests planifiés.
- Intégrations : Tenable, Rapid7, Qualys (corrélation avec le graphe d'attaque), **serveur MCP**.
- Sûreté : « sûr en production par défaut », « 310 000 tests en production sans perturbation » (déclaré). Détail des contrôles non publié.

**Prix (publiés, par actif) :** Flex 15 $/actif/test ; Core 50 $/actif/an illimité ; Pro 65 $ ; Elite 85 $. Web : 10 000 $/app/test.
**Société :** fondée par Snehal Antani et Anthony Pillitiere (ex-JSOC). Series E 250 M$ (août 2026), valorisation 2 Md$, ~100 M$ d'ARR, ~7 000 clients, utilisé par la NSA.

---

## RunSybil — Sybil (runsybil.com)

**Quoi :** plateforme offensive IA, surtout **web et API** (fonctions authentifiées, contrôle d'accès, logique métier, injections, **isolation multi-tenant**) + validation cloud/infra (IAM, évasion de conteneur, secrets CI/CD, mouvement latéral).

**Architecture :** une **hiérarchie d'agents spécialistes**, chacun propriétaire d'un domaine (auth, logique métier, injection…). L'interface montre « 88 spécialistes affectés, couverture de 18 sur 22 sous-zones ».

**Flux :** Authenticate → Map → Attack → Validate → Remediate → Continuous Coverage.
- **Authentification très complète** : mot de passe, **TOTP, magic links, OTP email, Okta/SSO, auto-inscription** ; crée des comptes de test ; **mémorise les schémas d'auth** pour la suite.
- Map : modèle de l'app (but, stack, surface), consultable.
- Attack : le **chaînage** est leur point fort ; raisonne au lieu d'utiliser des signatures.
- Boîte noire, grise (docs API, schémas, compte de test) ou blanche (code en option).

**Validation multi-étapes :** critique, **reproductibilité sur une session propre**, agent de **triage des faux positifs**, **détection de doublons**. « Ce qui ne survit pas à chaque étape est jeté. »
Chaque finding : CVSS 3.1, CWE, paire requête/réponse, étapes, chaîne d'exploit, journal de validation, impact métier.

**Correctifs :** « **Fix with AI** » génère un prompt/commande pour Codex, Claude Code ou Cursor, qui récupère le finding via le **serveur MCP** de RunSybil et corrige en local.
Re-test : un agent validateur **rejoue l'attaque originale** (< 1 h).
**Continu :** surveille quotidiennement GitHub et la surface d'attaque, retour de sécurité sur chaque PR, plannings.
**Garde-fous :** revue du plan de test avant exécution (mode « review » vs « just run »), fenêtres de test, tout est journalisé et visualisé.
**Intégrations :** GitHub, GitLab, Jira, Linear, MCP, exports PDF/CSV/JSON, API REST, rapport SOC 2.
**Société :** Ari Herbert-Voss (CEO, 1er recrutement sécurité d'OpenAI), Vlad Ionescu (CTO, ex-Mandiant/NCC/Meta). Series A 40 M$ (mars 2026, Khosla ; Anthology Fund d'Anthropic et Menlo). Clients cités : Cursor, Notion, Carta. SaaS, prix non publiés.
