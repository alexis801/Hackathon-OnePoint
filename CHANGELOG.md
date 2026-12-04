# Journal des modifications

Ce journal suit le format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), avec des dates au format AAAA-MM-JJ ; chaque rôle tient sa propre sous-section.

## [Non publié]

### Axe sécurité (P2)

- Ajouté : socle du module `auditeur/axes/securite.py` (registre `REGLES` dont chaque règle est isolée par `try/except`, helper `_candidat` qui masque toujours `extrait` et `indice`, `masquer_secret` au format `abcd****`), documenté dans `docs/securite.md`.
- Ajouté : règle `sec.fichier-sensible`, fichiers secrets commités (`.env*` hors modèles, `*.pem`, `*.key`, `id_rsa`, `*.p12`, `*.db`, `*.sqlite`).
- Ajouté : règle `sec.env-hors-gitignore`, projet qui utilise `.env` sans que le `.gitignore` racine l'ignore.
- Ajouté : règle `sec.secret-en-dur`, secrets en dur dans le code et la configuration (jetons AWS, Stripe, GitHub, Slack, Google, clés privées PEM, affectations littérales à `password`/`secret`/`token`/`api_key`, URL avec mot de passe), valeur toujours masquée ; gitleaks utilisé en plus s'il est installé, repli sur regex sinon.
- Ajouté : règle `sec.sql-concat`, requête SQL construite avec une variable au lieu d'être paramétrée (concaténation `+` ou `.` PHP, template literal `${}` non tagué, f-string, `%` et `.format()` Python, interpolation PHP, `sprintf` avec `%s`), y compris sur deux lignes ou dans une chaîne multi-lignes ; critique si une entrée utilisateur est visible à proximité, majeure sinon.
- Ajouté : helpers partagés par les règles d'injection, `_SOURCES_UTILISATEUR` (entrées `req.*`, `request.*`, `$_GET`/`$_POST`, `ctx.*`, `params[…]`) et `_source_proche(lignes, i, rayon=10)` ; `_lignes_suspectes` accepte désormais un motif de préfiltre.
