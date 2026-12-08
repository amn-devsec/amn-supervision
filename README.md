# Supervision externe — moteur de contrôle passif

Contrôles passifs de disponibilité, certificat TLS, en-têtes de sécurité et DNS, lancés une fois par heure par un workflow planifié.
Le moteur n'a aucune dépendance.

Ce dépôt ne contient ni cible, ni adresse, ni jeton : tout cela vit dans des secrets. Le journal des exécutions n'affiche qu'un état global.

- `npm test` : la ronde contre de faux serveurs locaux (le test échoue si la sortie contient une cible, une adresse, un port, le jeton ou un résultat) et le contrôle statique des workflows.
- `npm run mutations` : vérifie que des fuites volontaires (affichage d'une cible, artefact, résumé…) font bien échouer ces essais.
