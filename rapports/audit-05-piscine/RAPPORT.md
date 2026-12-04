# Rapport d'audit · audit-05-piscine

- **Date** : 04/12/2026 16:13
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**5 constats** (7 emplacements), dont **0 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 5 ont été confirmés par un agent LLM, 0 sont des mesures d'outil.

> Aucun risque de sécurité n'a été relevé : les risques dominants concernent l'accessibilité et la sobriété numérique. Le plan d'accès sans alternative textuelle prive les utilisateurs non-voyants d'une information essentielle sur la localisation et l'accès, ce qui revient à les exclure de ce contenu (A11Y-001). Côté green IT, l'absence d'index sur la colonne des dates de créneaux impose un parcours et un tri complets de la table à chaque appel, un coût qui augmente avec le volume de données (GREEN-001). Les autres constats sont mineurs : le polling sans condition, la recompilation des requêtes SQL et la recréation des formateurs de dates gaspillent du réseau et du calcul. Commencez par l'attribut alt du plan et par l'index sur creneaux.debut, deux corrections rapides à fort effet, puis rendez le polling conditionnel (GREEN-004).
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 0 | 1 | 0 | 1 |
| Sécurité | 0 | 0 | 0 | 0 |
| Green IT | 0 | 1 | 3 | 4 |
| **Total** | **0** | **2** | **3** | **5** |

## À corriger en priorité

1. [A11Y-001](#a11y-001--image-sans-alternative-textuelle--majeure) · Image sans alternative textuelle · `public/index.html:68` · **majeure** — Le plan d'accès porte une information essentielle qui est aujourd'hui inaccessible aux utilisateurs de lecteurs d'écran, et la correction est triviale.
1. [GREEN-001](#green-001--pas-dindex-sur-creneauxdebut-colonne-filtrée-et-triée--majeure) · Pas d'index sur creneaux.debut, colonne filtrée et triée · `scripts/initialiser.js:6` · **majeure** — Sans index, chaque consultation parcourt et trie toute la table, dont la taille ne cesse de croître, ce qui dégrade les performances et augmente la consommation.
1. [GREEN-004](#green-004--interrogation-périodique-du-serveur-polling--mineure) · Interrogation périodique du serveur (polling) · `public/js/app.js:58` · **mineure** — Le polling toutes les 60 secondes génère du trafic et une charge serveur permanents, même quand l'onglet est caché, pour chaque client connecté.
1. [GREEN-002](#green-002--requête-sql-des-créneaux-recompilée-à-chaque-appel--mineure) · Requête SQL des créneaux recompilée à chaque appel · `src/routes/creneaux.js:13` · **mineure** — La recompilation de la requête SQL à chaque appel HTTP gaspille du CPU serveur alors que seules trois variantes de tri existent et peuvent être préparées une seule fois.
1. [GREEN-003](#green-003--intldatetimeformat-recréé-à-chaque-appel-deux-fois-par-créneau--mineure) · Intl.DateTimeFormat recréé à chaque appel, deux fois par créneau · `public/js/app.js:4` · **mineure** — La construction répétée de formateurs de dates, deux fois par créneau, alourdit inutilement le rendu côté client.

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Image sans alternative textuelle · majeure

**Emplacement** : `public/index.html:68`

**Problème** : Le plan d'accès (img/plan.svg) n'a pas d'attribut alt : un lecteur d'écran annoncera le nom du fichier ou rien. L'image porte de l'information (localisation, accès), donc les utilisateurs non-voyants n'en ont pas d'équivalent textuel.

**Preuve** :

```html
<img src="img/plan.svg" width="480" height="300">
```

**Correction** : Ajouter une alternative décrivant le plan, par ex. : <img src="img/plan.svg" width="480" height="300" alt="Plan d'accès : 12 avenue des Tilleuls, à proximité de l'arrêt de bus « Piscine » (lignes 21 et 64)">. Si le paragraphe voisin suffit, préciser alt="Plan d'accès au 12 avenue des Tilleuls".

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

## Sécurité

Aucun problème détecté. Ce qui a été vérifié :

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 19 fichiers examinés
- .env couvert par le .gitignore racine : oui
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 11 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 10 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 10 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 8 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 8 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 10 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 8 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 0 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 0 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 8 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 8 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 8 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 8 dépendances examinées

## Green IT

### GREEN-001 · Pas d'index sur creneaux.debut, colonne filtrée et triée · majeure

**Emplacement** : `scripts/initialiser.js:6`

**Problème** : La liste filtre sur `debut >= datetime('now')` et trie par défaut sur debut. Sans index, chaque appel parcourt toute la table puis la trie, et la table grossit sans cesse.

**Preuve** :

```js
CREATE TABLE IF NOT EXISTS creneaux (id INTEGER PRIMARY KEY, bassin TEXT, debut TEXT, fin TEXT, places_restantes INTEGER);
```

**Correction** : Ajouter `CREATE INDEX IF NOT EXISTS idx_creneaux_debut ON creneaux(debut);`. Si les tris par bassin ou par places sont fréquents, ajouter aussi des index composites (bassin, debut).

<sub>Règle : `green.index-manquant` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-back:claude-cli</sub>

### GREEN-002 · Requête SQL des créneaux recompilée à chaque appel · mineure

**Emplacements** : `src/routes/creneaux.js:13`, `src/routes/creneaux.js:21`, `src/routes/creneaux.js:27`

**Problème** : db.prepare est appelé dans le gestionnaire de la route : la requête est analysée et compilée à chaque requête HTTP, alors que seule la colonne de tri varie parmi trois valeurs connues.

**Preuve** :

```js
src/routes/creneaux.js:13 : .prepare(`SELECT id, bassin, debut, fin, places_restantes FROM creneaux
src/routes/creneaux.js:21 : const { presents, capacite } = db.prepare("SELECT presents, capacite FROM affluence WHERE id = 1").get();
src/routes/creneaux.js:27 : const maj = db.prepare("UPDATE creneaux SET places_restantes = places_restantes - 1 WHERE id = ? AND places_restantes > 0")
```

**Correction** : Préparer une fois au chargement du module trois requêtes, une par valeur de TRI, puis choisir la bonne dans le gestionnaire.

<sub>Règle : `green.requete-recompilee` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-back:claude-cli</sub>

### GREEN-003 · Intl.DateTimeFormat recréé à chaque appel, deux fois par créneau · mineure

**Emplacement** : `public/js/app.js:4`

**Problème** : Un nouveau formateur Intl.DateTimeFormat est construit à chaque appel de formaterHeure. Cette construction est coûteuse, car elle charge les données de locale. La fonction est appelée deux fois par créneau dans la boucle de rendu (lignes 28 et 32), avec la même date à chaque fois. La liste étant reconstruite à chaque changement de tri et après chaque réservation, ce coût se répète souvent.

**Preuve** :

```js
return new Intl.DateTimeFormat("fr-FR", { weekday: "long", hour: "2-digit", minute: "2-digit" }).format(new Date(iso));
```

**Correction** : Créer le formateur une seule fois, au niveau du module : const FORMAT_HEURE = new Intl.DateTimeFormat("fr-FR", {...}). Utiliser ensuite FORMAT_HEURE.format(...). Dans la boucle, calculer le libellé une seule fois par créneau et le réutiliser pour le texte et pour l'aria-label.

<sub>Règle : `green.formateur-recree` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-front:claude-cli</sub>

### GREEN-004 · Interrogation périodique du serveur (polling) · mineure

**Emplacement** : `public/js/app.js:58`

**Problème** : chargerAffluence est appelé toutes les 60 s sans condition. La requête part donc même quand l'onglet est caché ou que l'affluence n'a pas changé, ce qui génère du trafic réseau et une charge serveur inutiles. Le gaspillage reste modéré vu l'intervalle d'une minute.

**Preuve** :

```js
setInterval(chargerAffluence, 60 * 1000);
```

**Correction** : Suspendre le polling quand l'onglet est caché : `setInterval(() => { if (document.visibilityState === 'visible') chargerAffluence(); }, 60000);`. Recharger aussi au retour sur l'onglet via l'événement `visibilitychange`. Si possible, utiliser SSE ou un ETag/304 côté serveur.

<sub>Référence : GreenIT 115 BP · Règle : `green.polling` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 19 fichiers texte, 0 assets, 0 dossiers générés, 1 manifestes
- **Modèle** : `claude-cli`
- **Candidats** : 3 (dont 0 mesures certaines, non soumises au juge)
- **Appels au modèle** : 8 (+ 0 réponses en cache, 0 échecs)
- **Faux positifs écartés par le juge** : 1
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 0
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 0, doublons supprimés : 1
- **Durée** : 48 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (2 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (2 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (2 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (2 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (2 gabarits)
- liens et boutons sans intitulé accessible (2 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (1 feuilles de style)
- outline supprimé sans style de focus de remplacement (1 feuilles de style)

Limites :

- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 19 fichiers examinés
- .env couvert par le .gitignore racine : oui
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 11 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 10 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 10 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 8 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 8 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 10 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 8 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 0 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 0 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 8 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 8 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 8 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 8 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur
- npm audit absent ou sans package-lock.json : repli sur une liste de versions connues

### Vérifications · Green IT

- poids des images, vidéos et sons : 3 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (0 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (0 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 7 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache côté serveur : 1 serveur(s) Express, Fastify, Flask ou nginx
- polling : 1 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 0 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 1 boucles examinées (JS, Python)
- lectures en base sans limite : 0 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 0 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (0 domaine(s) distinct(s))
- scripts bloquants : 1 `<script src>` dans `<head>` examinés
- lecture automatique : 0 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 0 observateurs ou écouteurs de défilement examinés
- chargement différé : 3 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 0 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : aucun sélecteur `display: none` simple
- sessions : 0 configuration(s) `express-session` examinée(s)
- dossiers générés : 0 trouvé(s)
- poids estimé de public/index.html : 7,7 Ko de ressources locales, 6 requêtes dont 0 externes (0 domaine(s), poids non mesuré)
- poids estimé de public/mentions.html : 2,2 Ko de ressources locales, 2 requêtes dont 0 externes (0 domaine(s), poids non mesuré)

Limites :

- analyse statique : poids réellement transférés (compression, cache) et EcoIndex non mesurés

### Limites générales

- Analyse statique uniquement : pas de mesure dans un navigateur (contrastes calculés seulement sur les couleurs écrites en dur, pas d'EcoIndex), pas d'exécution de l'application.
- Un constat absent n'est pas une preuve d'absence de problème.

## Échelle de sévérité

| Sévérité | Définition | Exemples |
| --- | --- | --- |
| **critique** | Exploitable ou bloquant tout de suite : fuite de données, compromission, utilisateur empêché de faire une action essentielle, gaspillage massif sur chaque visite. | Secret de production commité, injection SQL sur une route publique, bouton « Payer » inaccessible au clavier, image de 5 Mo sur la page d'accueil |
| **majeure** | Problème réel avec un impact significatif, mais limité ou conditionnel. | Dépendance avec CVE connue, champ de formulaire sans label, contraste insuffisant sur du texte courant, requête répétée toutes les secondes |
| **mineure** | Mauvaise pratique à faible impact ou cosmétique. | Saut de niveau de titre, police chargée en trop de graisses, CORS large sur une API publique en lecture seule |
