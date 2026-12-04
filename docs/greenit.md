# Axe green IT

Module : [`auditor/axes/greenit.py`](../auditor/axes/greenit.py). Tests : [`tests/test_greenit.py`](../tests/test_greenit.py), fixtures `tests/fixtures/green-*/`. Méthode et seuils détaillés : la skill [`audit-greenit`](../.claude/skills/audit-greenit/SKILL.md).

Références : [RGESN 2024](https://ecoresponsable.numerique.gouv.fr/publications/referentiel-general-ecoconception/) (Référentiel général d'écoconception de services numériques, MiNumEco) et les 115 bonnes pratiques d'écoconception web de GreenIT.fr. Chaque constat cite son critère dans le champ `reference`.

## Principe

Le scanner est déterministe, sans LLM ni réseau, et ne lit le dépôt qu'à travers l'`Inventaire`. Il ignore les fichiers de test, d'exemple et de documentation (`tests/`, `fixtures/`, `docs/`, `*.test.js`…), qui ne sont pas servis aux utilisateurs.

- **Candidat certain** (`certain=True`) : fait mesurable (poids, format lu dans l'en-tête, attribut absent). Il devient un constat sans passer par le juge.
- **Candidat à juger** : le scanner a vérifié le motif, le juge décide s'il gaspille réellement (code mort, saisie déjà temporisée, déclenchement par un clic…).

## Agents

| Agent | Ce qu'il reçoit | Consigne |
| --- | --- | --- |
| Juge | Un candidat non certain et ±7 lignes de contexte ; répond en JSON (`Verdict`) | `CONSIGNE_JUGE` |
| Enquêteur « front » (`--enqueteur`) | Pages, gabarits, CSS et JavaScript du navigateur, numérotés, et les constats déjà trouvés | `CONSIGNE_ENQUETEUR_FRONT` |
| Enquêteur « back » (`--enqueteur`) | Code serveur, accès aux données, configuration et manifestes | `CONSIGNE_ENQUETEUR_BACK` |

Les sous-agents enquêteurs sont déclarés dans `ENQUETEURS`, en fin de module. La répartition des fichiers (`_repartition`) suit l'extension, le dossier (`public/`, `views/` contre `routes/`, `server/`…), les scripts chargés par une page, puis le contenu (`require`, `app.listen` contre `document.`, `window.`). Chaque constat d'un sous-agent indique sa source (`enqueteur-front:<modèle>`) et passe par la même vérification anti-hallucination. `CONSIGNE_ENQUETEUR` et `FICHIERS_ENQUETEUR` restent le repli d'un enquêteur unique.

## Règles

| Règle | Ce qui est détecté | Certain | Sévérité | Référence |
| --- | --- | :---: | --- | --- |
| `green.image-lourde` | Image > 200 Ko / 500 Ko / 1 Mo, vidéo > 2 / 10 / 50 Mo, son > 1 / 5 / 20 Mo | oui | mineure → critique | RGESN 5.2, 5.4 |
| `green.asset-inutilise` | Média lourd cité nulle part dans le code, ni par son nom ni par un chemin dynamique (`avatars/<%= a %>`) | oui | mineure, majeure > 1 Mo | RGESN 5.8 |
| `green.format-image` | PNG RGB sans transparence > 100 Ko (photo), GIF animé > 100 Ko, BMP, TIFF | oui | mineure, majeure | RGESN 5.1 |
| `green.format-police` | Police TTF/OTF/EOT sans équivalent WOFF2 | oui | mineure | RGESN 4.8 |
| `green.image-surdimensionnee` | `<img>` dont la largeur réelle dépasse 2× la largeur affichée (`width` ou CSS `.classe`/`#id`) ; avec un `src` dynamique, les images du dossier visé | oui | mineure, majeure > 200 Ko | RGESN 6.4 |
| `green.dependance-inutilisee` | Paquet de `dependencies` (npm) ou de `requirements*.txt` jamais importé | npm : oui | mineure, majeure si lourd | RGESN 6.5 |
| `green.dependance-lourde` | moment, lodash, jQuery, axios… utilisés 1 à 10 fois (manifeste ou `<script src>`) ; Font Awesome complet pour 15 icônes ou moins | non | majeure ≤ 3 usages | RGESN 3.1 |
| `green.compression-absente` | Express/Fastify sans compression, Flask sans Flask-Compress, nginx sans `gzip on` | non | majeure | RGESN 6.3 |
| `green.cache-absent` | `express.static` sans `maxAge`, `no-store` appliqué à toutes les réponses | non | mineure, majeure | RGESN 6.2 |
| `green.polling` | `setInterval` dont le rappel envoie une requête (directement ou via 2 niveaux d'appels) | non | critique ≤ 2 s, majeure < 10 s | GreenIT 115 BP |
| `green.requete-saisie` | Écouteur `input`/`keyup`/`onChange` qui envoie une requête sans debounce | non | majeure | RGESN 4.9 |
| `green.requete-boucle` | Requête réseau ou SQL/ORM dans un `for`/`forEach`/`map` (N+1), directe ou via une fonction appelée, hors gestionnaires d'événements ; JS et Python | non | majeure | GreenIT 115 BP |
| `green.select-sans-limite` | `SELECT *` ou `SELECT t.*` sans `LIMIT` (hors lecture par clé unique : `id`, `email`…), `findAll()` / `.objects.all()` sans limite | non | mineure, majeure sans `WHERE` | GreenIT 115 BP |
| `green.polices` | Plus de 2 familles ou de 4 graisses Google Fonts, plus de 8 fichiers de police | oui | mineure, majeure ≥ 4 familles | RGESN 4.8 |
| `green.service-tiers` | Traceur, publicité, carte, vidéo ou widget chargé sans action de l'utilisateur | non | majeure (traceur), mineure | RGESN 4.4 |
| `green.script-bloquant` | `<script src>` dans `<head>` sans `defer`/`async` | oui | mineure | GreenIT 115 BP |
| `green.lecture-auto` | `<video autoplay>`, `<audio autoplay>`, carrousel `autoplay: true` | balises : oui | majeure, mineure si muet en boucle | RGESN 4.1 |
| `green.defilement-infini` | `IntersectionObserver` ou écouteur `scroll` qui charge la page suivante | non | majeure | RGESN 4.2 |
| `green.lazy-loading` | `<img>` (sauf la première de la page et les images locales de moins de 10 Ko) et `<iframe>` sans `loading` | oui | mineure | RGESN 6.5 |
| `green.ecouteur-couteux` | Écouteur `scroll`/`resize`/`mousemove` sans throttle ni `requestAnimationFrame` | non | mineure | GreenIT 115 BP |
| `green.composant-masque` | Carte ou graphique (Leaflet, Google Maps, Chart.js…) initialisé dans un élément masqué par `display: none` | non | majeure | RGESN 6.5 |
| `green.capteurs` | Géolocalisation, caméra, notifications sollicitées au chargement ; `watchPosition` | non | mineure, majeure si continu | RGESN 6.6, 4.13 |
| `green.session-systematique` | `express-session` avec `saveUninitialized: true` (et `resave: true`) | non | mineure | RGESN 7.2 |
| `green.dossier-genere` | `node_modules/`, `dist/`, `build/`… présents et absents des `.gitignore` | oui | mineure, majeure pour `node_modules/` | GreenIT 115 BP |
| `green.poids-page` | Page dont les ressources locales dépassent 1 Mo ou 40 requêtes | oui | majeure > 1 Mo, critique > 3 Mo | RGESN 6.1 |
| `green.appel-ia` | Appel à un modèle de langage sans `max_tokens` ou sans cache | non | mineure | RGESN 4.12 |

Le poids estimé de chaque page (ressources locales, nombre de requêtes, domaines externes) figure aussi dans les vérifications de la section « Méthode » du rapport, même sous le budget.

## Limites

- Analyse statique : le poids réellement transféré (après compression et cache) et l'EcoIndex ne sont pas mesurés, et le poids des ressources externes (CDN, polices) n'est pas connu.
- Sans serveur dans le dépôt, la compression et le cache HTTP relèvent de l'hébergeur : le rapport le signale comme limite.
- Les dépendances ne sont analysées que pour `package.json` et `requirements*.txt`.
- La largeur affichée d'une image n'est connue que par l'attribut `width` ou une règle CSS sur une classe ou un id simple.

## Ajouter une règle

1. Écrire un mini-dépôt piégé dans `tests/fixtures/green-<sujet>/`, avec au moins un faux positif.
2. Écrire le test dans `tests/test_greenit.py`.
3. Écrire `_regle_xxx(inv, res)` avec `_candidat(...)` : titre générique (les candidats d'une règle sont regroupés en un constat), détail dans `indice`, `correction` toujours remplie, critère dans `reference`.
4. L'inscrire dans `REGLES`, puis vérifier `tests/fixtures/green-sain/` (aucun candidat attendu) et un vrai dépôt.
