# Journal des modifications

Ce journal suit le format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), avec des dates au format AAAA-MM-JJ ; chaque rôle tient sa propre sous-section.

## [Non publié]

### Axe green IT (P3)

- Ajouté : module `auditeur/axes/greenit.py` (registre `REGLES` isolé par `try/except`, helpers `_candidat`, analyse HTML par `html.parser`, lecture des en-têtes PNG/JPEG/GIF/BMP, analyse légère du JavaScript), documenté dans `docs/greenit.md`.
- Ajouté : 26 règles alignées sur le RGESN 2024 : médias lourds, inutilisés ou mal formatés, images surdimensionnées, dépendances inutilisées ou lourdes, compression et cache absents, polling, requêtes à chaque frappe ou dans une boucle, `SELECT *` sans limite, polices, services tiers, scripts bloquants, lecture automatique, défilement infini, lazy loading, écouteurs coûteux, capteurs, dossiers générés, poids par page, appels à des modèles d'IA.
- Ajouté : `CONSIGNE_JUGE` (vrai problème par défaut, faux positifs listés : testée avec qwen3.5:4b) et `CONSIGNE_ENQUETEUR`.
- Ajouté : règles `green.composant-masque` (carte ou graphique initialisé dans un élément `display: none`) et `green.session-systematique` (`saveUninitialized: true`), relevées sur `audit-finale`.
- Modifié : les assets cités par un chemin dynamique (`avatars/<%= a %>`) ne sont plus signalés comme inutilisés, et leurs dimensions sont comparées à l'affichage ; la règle N+1 suit les fonctions appelées dans la boucle, hors gestionnaires d'événements ; `SELECT t.*` est détecté, les lectures par clé unique ignorées ; Font Awesome complet, cartes OpenStreetMap et Leaflet ajoutés ; plus de lazy loading demandé pour les images de moins de 10 Ko.
- Ajouté : fixtures `tests/fixtures/green-*/` (dont `green-sain/`, qui ne doit produire aucun candidat) et tests sans réseau ; les médias lourds sont fabriqués par les tests au lieu d'être versionnés.

### Axe sécurité (P2)

- Ajouté : socle du module `auditeur/axes/securite.py` (registre `REGLES` dont chaque règle est isolée par `try/except`, helper `_candidat` qui masque toujours `extrait` et `indice`, `masquer_secret` au format `abcd****`), documenté dans `docs/securite.md`.
- Ajouté : règle `sec.fichier-sensible`, fichiers secrets commités (`.env*` hors modèles, `*.pem`, `*.key`, `id_rsa`, `*.p12`, `*.db`, `*.sqlite`).
- Ajouté : règle `sec.env-hors-gitignore`, projet qui utilise `.env` sans que le `.gitignore` racine l'ignore.
- Ajouté : règle `sec.secret-en-dur`, secrets en dur dans le code et la configuration (jetons AWS, Stripe, GitHub, Slack, Google, clés privées PEM, affectations littérales à `password`/`secret`/`token`/`api_key`, URL avec mot de passe), valeur toujours masquée ; gitleaks utilisé en plus s'il est installé, repli sur regex sinon.
- Ajouté : règle `sec.sql-concat`, requête SQL construite avec une variable au lieu d'être paramétrée (concaténation `+` ou `.` PHP, template literal `${}` non tagué, f-string, `%` et `.format()` Python, interpolation PHP, `sprintf` avec `%s`), y compris sur deux lignes ou dans une chaîne multi-lignes ; critique si une entrée utilisateur est visible à proximité, majeure sinon.
- Ajouté : helpers partagés par les règles d'injection, `_SOURCES_UTILISATEUR` (entrées `req.*`, `request.*`, `$_GET`/`$_POST`, `ctx.*`, `params[…]`) et `_source_proche(lignes, i, rayon=10)` ; `_lignes_suspectes` accepte désormais un motif de préfiltre.
- Modifié : `CONSIGNE_JUGE` et `CONSIGNE_ENQUETEUR` définitives (≤ 20 lignes chacune, écrites pour `qwen3.5:4b`, sans répéter les préambules de `juge.py` et `enqueteur.py`) : sévérité propre à l'axe par exemples concrets, faux positifs par famille (secret, SQL, XSS/commande, dépendance, configuration), secret toujours masqué ; l'enquêteur cherche route sans authentification, IDOR, injection indirecte, désérialisation, SSRF, redirection ouverte, JWT non vérifié, login sans limitation et CSRF, chacun avec son identifiant `sec.*`. Tests de forme sans LLM.
- Ajouté : règle `sec.xss`, rendu HTML non échappé d'une valeur dynamique (`innerHTML`/`outerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html`, `<%-` EJS, `|safe` Jinja/Django/Nunjucks/Twig, `{{{ }}}` Handlebars, `echo $_GET` PHP), sévérité majeure, source navigateur (`location`, `URLSearchParams`, `document.URL`) ou serveur citée dans l'indice ; littéraux constants, `<%- include(…)`, `{{{body}}}` et valeurs assainies sur la même ligne écartés. Fixture `sec-xss/`.
- Ajouté : règle `sec.exec-commande`, commande ou code exécuté avec une valeur dynamique (`exec`/`execSync`/`execFile`/`spawn(…, {shell: true})` de `child_process`, `eval`, `new Function`, `exec` Python, `os.system`, `os.popen`, `subprocess(…, shell=True)`, `system`/`shell_exec`/`passthru`/backticks PHP), critique si une entrée utilisateur est visible à proximité, majeure sinon ; `regex.exec`, `db.exec`, `model.eval()`, arguments littéraux et listes sans shell écartés ; appel suivi sur 5 lignes. Fixture `sec-exec-commande/`.
- Ajouté : helpers `_code_seul`, `_arguments`, `_premier_argument`, `_est_constante` et `_gravite_injection`, réutilisables par les règles d'injection suivantes ; `docs/securite-owasp.md`, correspondance règle → OWASP Top 10 2021 → CWE.
