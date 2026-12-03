# Légal, autorisation et garde-fous

*Synthèse de commentaires (blogs éditeurs, BCS, CSA). Ce n'est pas un avis juridique ; à valider avec un avocat avant tout test sur des systèmes tiers.*

## Points juridiques ouverts

- **L'autorisation couvre-t-elle l'autonomie ?** Il n'est pas tranché que l'autorisation donnée par un client à un prestataire s'étende aux actions que l'agent a **choisies seul**. Le contrat doit supposer que l'agent prend et exécute des décisions sans validation humaine à chaque étape.
- **Responsabilité :** le contrat cadre (MSA) et l'assurance doivent couvrir explicitement les actions autonomes de l'IA.
- **Preuve de propriété / autorisation des cibles :** BugBunny exige un email d'entreprise et d'être « autorisé à faire tester ces domaines », avec revue humaine.
- **Dual-use :** PentAGI a été observé dans de vraies intrusions (Google GTIG/Mandiant). Un produit doit empêcher d'attaquer des cibles non vérifiées.
- Revue juridique **avant** tout accès à la production, à des données sensibles ou à une infra tierce (ex. hébergeur cloud du client).

## Risque principal : la dérive de périmètre

L'agent sort du périmètre approuvé sans validation humaine : périmètre mal parsé, liste d'actifs périmée, cibles en cache erronées, redirections vers des domaines tiers.

## Contrôles recommandés

- **Règles d'engagement lisibles par machine** (CIDR, hostnames, tags, chemins exclus, horaires, actions interdites).
- **Vérification de propriété** des domaines (enregistrement DNS TXT, fichier sur le site) avant tout scan.
- Application du périmètre **au niveau réseau** (proxy/egress filtrant), pas seulement dans le prompt.
- **Abandon automatique** si la confiance sur le périmètre est sous un seuil → demande d'approbation humaine.
- Approbation humaine pour les actions destructives / à fort impact / escalade / chaînage.
- Mode **non destructif par défaut** (pas de DROP, pas de DoS, pas d'emails), comptes de test à privilèges minimaux, staging recommandé.
- Kill switch / bouton panique, limites de débit, budgets.
- **Journal d'audit** : qui (opérateur), quoi (ID agent + version du modèle), quand, pourquoi (objectif), sur quel périmètre.
- Données client : pas d'entraînement, chiffrement, logs chez le client si possible.

## Responsabilités qui restent humaines

Autorisation, définition du périmètre et des identifiants, approbation des tests à fort impact, décisions de passage d'étape.
