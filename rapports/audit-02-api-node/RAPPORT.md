# Rapport d'audit · audit-02-api-node

- **Date** : 04/12/2026 16:28
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli:haiku`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**38 constats** (49 emplacements), dont **8 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 33 ont été confirmés par un agent LLM, 5 sont des mesures d'outil.

> Les risques dominants sont de sécurité : plusieurs failles critiques permettent l'exécution de code à distance, l'injection SQL, la forge de jetons d'authentification et l'accès aux réservations de tous les utilisateurs. Concrètement, un visiteur non authentifié peut prendre la main sur le serveur, contourner la connexion ou lire des données personnelles. Les problèmes d'accessibilité excluent certains utilisateurs (lecteurs d'écran, daltonisme) et les points green IT gaspillent des ressources, mais ils passent après. Il faut commencer par retirer la désérialisation du cookie prefs (SEC-008), puis corriger l'exécution de commande (SEC-006) et l'injection SQL (SEC-001).
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 0 | 2 | 2 | 4 |
| Sécurité | 8 | 7 | 5 | 20 |
| Green IT | 0 | 4 | 10 | 14 |
| **Total** | **8** | **13** | **17** | **38** |

## À corriger en priorité

1. [SEC-008](#sec-008--cookie-désérialisé-avec-node-serialize--critique) · Cookie désérialisé avec node-serialize · `src/utils/preferences.js:8` · **critique** — Le cookie prefs, contrôlé par le client, est désérialisé avec node-serialize à chaque requête, ce qui permet une exécution de code à distance sans authentification.
1. [SEC-006](#sec-006--exécution-de-commande-avec-une-valeur-dynamique--critique) · Exécution de commande avec une valeur dynamique · `src/routes/export.js:24` · **critique** — La valeur nom est passée au shell via exec, ce qui permet d'exécuter des commandes arbitraires sur le serveur.
1. [SEC-001](#sec-001--requête-sql-construite-par-concaténation--critique) · Requête SQL construite par concaténation · `src/routes/auth.js:29` · **critique** — L'email saisi est concaténé dans la requête de connexion, ce qui permet de contourner l'authentification et de lire la base.
1. [SEC-004](#sec-004--jeton-jwt-décodé-sans-vérification-de-signature--critique) · Jeton JWT décodé sans vérification de signature · `src/middleware/authentification.js:8` · **critique** — Le jeton JWT est décodé sans vérification de signature, donc n'importe qui peut se faire passer pour un admin.
1. [SEC-005](#sec-005--secret-jwt-par-défaut-codé-en-dur--critique) · Secret JWT par défaut codé en dur · `src/routes/auth.js:8` · **critique** — Un secret JWT public par défaut permet de signer ses propres jetons si JWT_SECRET n'est pas défini.
1. [SEC-007](#sec-007--exports-csv-et-archives-accessibles-publiquement-avec-listage-du-dossier--critique) · Exports (CSV et archives) accessibles publiquement avec listage du dossier · `src/server.js:28` · **critique** — Les exports CSV contenant les réservations de tous les utilisateurs sont publics, avec listage du dossier.
1. [SEC-002](#sec-002--suppression-de-la-réservation-dun-autre-utilisateur--critique) · Suppression de la réservation d'un autre utilisateur · `src/routes/reservations.js:53` · **critique** — Tout utilisateur connecté peut supprimer la réservation de n'importe qui en modifiant l'id dans l'URL.
1. [SEC-003](#sec-003--fichier-denvironnement-env-commité--critique) · Fichier d'environnement .env commité · `.env` · **critique** — Un fichier .env commité expose probablement des secrets à quiconque accède au dépôt.

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Image sans alternative textuelle · majeure

**Emplacement** : `src/templates/confirmation.html:10`

**Problème** : Le logo de la mairie n'a pas d'attribut alt. Les lecteurs d'écran annoncent donc le nom du fichier ou rien, et les personnes aveugles ne savent pas de quelle institution provient le courriel de confirmation.

**Preuve** :

```html
<img src="https://reservsalles.villebrune.example/img/logo-mairie.png" width="180">
```

**Correction** : Ajouter un alt décrivant l'émetteur : <img src="https://reservsalles.villebrune.example/img/logo-mairie.png" width="180" alt="Mairie de Villebrune">

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-002 · Statut transmis uniquement par la couleur · majeure

**Emplacement** : `src/templates/confirmation.html:18`

**Problème** : Le carré orange est le seul indicateur de statut de la demande. Le libellé « Statut de la demande » n'indique aucune valeur textuelle, donc l'information est perdue pour les personnes daltoniennes, pour les lecteurs d'écran et si le CSS n'est pas chargé.

**Preuve** :

```html
<span style="display:inline-block;width:12px;height:12px;background:#f39c12;"></span>
```

**Correction** : Ajouter le libellé du statut en texte (par exemple « Statut : en attente de validation ») et le rendre lisible sans la couleur. Si le carré est décoratif, le masquer avec aria-hidden="true".

<sub>Règle : `a11y.couleur-seule` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-003 · Langue de la page non déclarée · mineure

**Emplacement** : `src/templates/confirmation.html:2`

**Problème** : Langue de la page non déclarée (<html> sans attribut lang).

**Preuve** :

```html
<html>
```

**Correction** : Déclarer la langue principale : <html lang="fr">.

<sub>Référence : WCAG 3.1.1 · RGAA 8.3 · Règle : `a11y.lang-manquant` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

### A11Y-004 · Lien « cliquez ici » au libellé générique · mineure

**Emplacement** : `src/templates/confirmation.html:21`

**Problème** : Le texte du lien est générique. La phrase qui précède donne un contexte, mais le lien seul, lu hors contexte (liste de liens, lecteur d'écran), ne décrit pas sa destination.

**Preuve** :

```html
<p>Pour suivre ou annuler votre demande, <a href="https://reservsalles.villebrune.example/mes-reservations">cliquez ici</a>.</p>
```

**Correction** : Remplacer le texte par un libellé explicite, par exemple « Consulter mes réservations », et placer le lien dans la phrase qui le décrit.

<sub>Règle : `a11y.lien-sans-contexte` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Sécurité

### SEC-001 · Requête SQL construite par concaténation · critique

**Emplacements** : `src/routes/auth.js:29`, `src/routes/salles.js:25`, `src/routes/salles.js:14`

**Problème** : L'email vient de `req.body` (entrée utilisateur) et est concaténé tel quel dans la requête SQL de connexion. Un attaquant peut envoyer un email du type `' OR '1'='1' --` pour contourner l'authentification ou lire la table `utilisateurs`.

**Preuve** :

```js
src/routes/auth.js:29 : const sql = "SELECT * FROM utilisateurs WHERE email = '" + email + "' AND mot_de_passe = '" + hacher(motDePasse) + "'";
src/routes/salles.js:25 : db.all("SELECT * FROM salles WHERE nom LIKE '%" + q + "%'", function (err, salles) {
src/routes/salles.js:14 : db.all("SELECT * FROM reservations WHERE salle_id = " + salle.id, function (err2, resas) {
```

**Correction** : Utiliser une requête paramétrée, comme déjà fait plus bas dans la même route : `const sql = "SELECT * FROM utilisateurs WHERE email = ? AND mot_de_passe = ?"; db.get(sql, [email, hacher(motDePasse)], function (err, utilisateur) { ... });`

<sub>Référence : OWASP A03, CWE-89 · Règle : `sec.sql-concat` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-002 · Suppression de la réservation d'un autre utilisateur · critique

**Emplacements** : `src/routes/reservations.js:53`, `src/routes/reservations.js:12`

**Problème** : La suppression ne vérifie ni que la réservation appartient à req.utilisateur.id, ni que l'utilisateur est admin. Tout utilisateur connecté peut supprimer n'importe quelle réservation en changeant l'id dans l'URL.

**Preuve** :

```js
src/routes/reservations.js:53 : db.run("DELETE FROM reservations WHERE id = ?", [req.params.id], function (err) {
src/routes/reservations.js:12 : db.get("SELECT * FROM reservations WHERE id = ?", [req.params.id], function (err, resa) {
```

**Correction** : Ajouter WHERE id = ? AND utilisateur_id = ? (avec req.utilisateur.id), ou exiger le rôle admin pour une suppression de réservation d'autrui, et renvoyer 404 si aucune ligne n'est modifiée.

<sub>Règle : `sec.idor` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-003 · Fichier d'environnement .env commité · critique

**Emplacement** : `.env`

**Problème** : Fichier d'environnement .env commité (.env commité : il contient en général des secrets).

**Preuve** :

```
PORT=****
DB_PATH=./da****
JWT_SECRET=vB9!****
SMTP_HOST=smtp****
SMTP_USER=nore****
SMTP_PASSWORD=Mair****
ADMIN_EMAIL=serv****
```

**Correction** : Retirer le fichier du dépôt et de l'historique Git (git rm --cached, puis git filter-repo), révoquer et régénérer les secrets qu'il contient, et l'ajouter au .gitignore.

<sub>Référence : OWASP A02 / A05 · Règle : `sec.fichier-sensible` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-004 · Jeton JWT décodé sans vérification de signature · critique

**Emplacement** : `src/middleware/authentification.js:8`

**Problème** : jwt.decode lit le contenu du jeton sans vérifier sa signature. N'importe qui peut forger un jeton avec role "admin" et accéder aux routes protégées par exigerAdmin (export, fichiers) ou usurper l'identité d'un autre utilisateur via son id.

**Preuve** :

```js
const charge = jwt.decode(jeton);
```

**Correction** : Utiliser jwt.verify(jeton, SECRET, { algorithms: ["HS256"] }) dans un try/catch, et renvoyer 401 si la vérification échoue.

<sub>Règle : `sec.jwt-non-verifie` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-005 · Secret JWT par défaut codé en dur · critique

**Emplacement** : `src/routes/auth.js:8`

**Problème** : Si JWT_SECRET n'est pas défini, le secret est une valeur publique connue. Un attaquant peut signer ses propres jetons (y compris role admin) et contourner l'authentification.

**Preuve** :

```js
const SECRET = process.env.JWT_SECRET || "reservsalles-secret";
```

**Correction** : Refuser de démarrer si JWT_SECRET est absent (throw au chargement) et ne jamais fournir de secret de repli dans le code.

<sub>Règle : `sec.secret-par-defaut` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-006 · Exécution de commande avec une valeur dynamique · critique

**Emplacement** : `src/routes/export.js:24`

**Problème** : La valeur `nom`, probablement issue de `req.query.nom`, est concaténée dans une chaîne passée à `exec`, donc interprétée par le shell. Un nom contenant `;`, `&&` ou `$(...)` permet d'exécuter des commandes arbitraires sur le serveur.

**Preuve** :

```js
    exec("cd " + DOSSIER + " && zip " + nom + ".zip " + nom + ".csv", function (err2) {
```

**Correction** : Valider `nom` par liste blanche (par exemple `/^[A-Za-z0-9_-]+$/`) puis utiliser `execFile` sans shell avec `cwd` : `execFile('zip', ['-j', nom + '.zip', nom + '.csv'], { cwd: DOSSIER }, function (err2) { ... })`. Le `cd` devient inutile et le chemin doit rester sous DOSSIER.

<sub>Référence : OWASP A03, CWE-78 · Règle : `sec.exec-commande` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-007 · Exports (CSV et archives) accessibles publiquement avec listage du dossier · critique

**Emplacement** : `src/server.js:28`

**Problème** : Le dossier exports est servi sans authentification, avec listage (serve-index). Les CSV générés par /api/export/archive contiennent les réservations de tous les utilisateurs et sont donc lisibles par n'importe quel visiteur.

**Preuve** :

```js
app.use("/exports", express.static(path.join(__dirname, "../exports")), serveIndex(path.join(__dirname, "../exports")));
```

**Correction** : Retirer ce montage statique ou le protéger par authentifier + exigerAdmin, et ne pas exposer le listage de répertoire.

<sub>Règle : `sec.route-sans-auth` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-008 · Cookie désérialisé avec node-serialize · critique

**Emplacement** : `src/utils/preferences.js:8`

**Problème** : Le cookie prefs, fourni par le client, est décodé en base64 puis passé à node-serialize.unserialize, qui exécute des fonctions sérialisées (IIFE). Cette fonction est appelée sur chaque requête via app.use(preferences.lire), ce qui permet une exécution de code à distance sans authentification.

**Preuve** :

```js
req.preferences = serialize.unserialize(brut);
```

**Correction** : Supprimer node-serialize et stocker les préférences en JSON (JSON.parse) après validation de leur schéma, ou signer le cookie.

<sub>Règle : `sec.deserialisation` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-009 · Dépendance avec une vulnérabilité connue · majeure

**Emplacements** : `package.json:15`, `package.json:17`, `package.json:18`

**Problème** : La dépendance express est figée à 4.16.0, version antérieure à 4.17.3 et touchée par CVE-2022-24999 via qs (pollution de prototype et déni de service). Le paquet est utilisé en production dans src/server.js, donc la faille est atteignable depuis les requêtes HTTP.

**Preuve** :

```json
package.json:15 : "express": "4.16.0",
package.json:17 : "lodash": "4.17.11",
package.json:18 : "moment": "2.24.0",
```

**Correction** : Passer à une version corrigée, par exemple "express": "^4.19.2" (qui corrige aussi CVE-2024-29041), puis relancer `npm install` et les tests. Vérifier ensuite avec `npm audit` que qs et express ne remontent plus d'alerte.

<sub>Référence : OWASP A06, CVE-2022-24999 · Règle : `sec.dependance-vulnerable` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-010 · .env absent du .gitignore · majeure

**Emplacement** : `.gitignore`

**Problème** : .env absent du .gitignore (projet qui utilise .env (.env) mais aucun motif du .gitignore n'ignore .env).

**Preuve** :

```
motifs du .gitignore : node_modules/, data/
```

**Correction** : Ajouter au .gitignore racine les lignes `.env` et `.env.*` (avec `!.env.example`). Si un .env est déjà commité : git rm --cached .env, puis révoquer les secrets exposés.

<sub>Référence : OWASP A05 · Règle : `sec.env-hors-gitignore` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-011 · Mot de passe haché en MD5 ou SHA1 · majeure

**Emplacement** : `src/routes/auth.js:11`

**Problème** : Le mot de passe vient de `req.body` (entrée utilisateur) et est haché en MD5 sans sel dans `hacher()`, puis stocké en base. Une fuite de la table `utilisateurs` permet de retrouver les mots de passe par dictionnaire ou par attaque GPU, car MD5 est une empreinte rapide.

**Preuve** :

```js
  return crypto.createHash("md5").update(motDePasse).digest("hex");
```

**Correction** : Remplacer MD5 par un hachage lent et salé, par exemple `const hash = await bcrypt.hash(motDePasse, 12);` à l'inscription, puis `bcrypt.compare(motDePasse, utilisateur.mot_de_passe)` à la connexion. Il faudra aussi migrer ou réinitialiser les mots de passe existants stockés en MD5.

<sub>Référence : OWASP A02, CWE-328 / CWE-916 · Règle : `sec.hash-faible` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-012 · Chemin de fichier construit depuis l'entrée utilisateur · majeure

**Emplacement** : `src/routes/export.js:33`

**Problème** : req.query.nom est concaténé à DOSSIER avec path.join, qui ne bloque pas les séquences ../ : nom=../../etc/passwd lit un fichier arbitraire lisible par le processus et renvoie son contenu dans la réponse. L'exemple /etc/passwd du signalement ne passe pas tel quel, car path.join ne réinitialise pas un chemin absolu, mais le traversal relatif suffit.

**Preuve** :

```js
  const contenu = fs.readFileSync(fichier);
```

**Correction** : Résoudre le chemin et vérifier qu'il reste dans DOSSIER, par exemple : const base = path.resolve(DOSSIER); const fichier = path.resolve(base, String(req.query.nom)); if (!fichier.startsWith(base + path.sep)) return res.status(400).end(); res.sendFile(fichier);

<sub>Référence : OWASP A01, CWE-22 · Règle : `sec.chemin-entree` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-013 · Modification d'une réservation tierce et de champs sensibles · majeure

**Emplacement** : `src/routes/reservations.js:40`

**Problème** : La mise à jour fusionne tout le corps de la requête dans l'objet existant, sans contrôle de propriétaire. Un utilisateur peut modifier statut (par exemple le passer à une valeur validée sans l'accord des services techniques), tarif ou utilisateur_id de n'importe quelle réservation.

**Preuve** :

```js
const maj = Object.assign(resa, req.body);
```

**Correction** : Ne retenir que les champs autorisés (par exemple debut, fin, motif), vérifier le propriétaire, et réserver statut, tarif et utilisateur_id aux admins.

<sub>Règle : `sec.mass-assignment` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-014 · CORS ouvert à toutes les origines · majeure

**Emplacement** : `src/server.js:21`

**Problème** : Le middleware CORS accepte toutes les origines (`origin: "*"`) tout en autorisant les credentials. Une page d'un site tiers peut ainsi lire les réponses de l'API (réservations, exports) lorsqu'elle est visitée par un utilisateur connecté. Les navigateurs refusent en principe la combinaison wildcard et credentials, mais la configuration reste dangereuse et signale une intention erronée.

**Preuve** :

```js
app.use(cors({ origin: "*", credentials: true }));
```

**Correction** : Remplacer par une liste explicite d'origines de confiance : `app.use(cors({ origin: ["https://app.exemple.fr"], credentials: true }));`. Ne jamais combiner `*` ou `origin: true` avec `credentials: true`.

<sub>Référence : OWASP A05, CWE-942 · Règle : `sec.cors-ouvert` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-015 · Mot de passe en clair écrit dans les journaux · majeure

**Emplacement** : `src/utils/mail.js:20`

**Problème** : bienvenue reçoit l'objet utilisateur contenant motDePasse en clair (transmis depuis auth.js ligne 21) et le journalise. Le mot de passe se retrouve dans les journaux du serveur.

**Preuve** :

```js
console.log("Nouveau compte :", JSON.stringify(utilisateur));
```

**Correction** : Ne pas transmettre motDePasse à mail.bienvenue et ne pas journaliser d'objets contenant des secrets.

<sub>Règle : `sec.mot-de-passe-journalise` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-016 · Conteneur exécuté en root · mineure

**Emplacement** : `Dockerfile:1`

**Problème** : L'image node:latest n'a pas d'instruction USER, donc le conteneur tourne en root. Si l'application est compromise via les dépendances ou le code copié (COPY . .), l'attaquant obtient les droits root dans le conteneur. Le CMD est une commande de développement (npm run dev), ce qui limite l'impact réel.

**Preuve** :

```
FROM node:latest
```

**Correction** : Ajouter USER node avant le CMD, en copiant les fichiers avec le bon propriétaire : COPY --chown=node:node . . (ou exécuter npm install avant USER). Épingler aussi une version précise de l'image (par exemple node:20-alpine) au lieu de latest.

<sub>Référence : OWASP A05, CWE-250 · Règle : `sec.docker-root` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-017 · Dépendance dépréciée ou abandonnée · mineure

**Emplacement** : `package.json:23`

**Problème** : Dépendance dépréciée ou abandonnée (request est déprécié ou abandonné : plus de correctif de sécurité ; remplaçant : fetch natif (Node 18+), undici, axios ou got).

**Preuve** :

```json
"request": "2.88.0",
```

**Correction** : Remplacer request par fetch natif (Node 18+), undici, axios ou got.

<sub>Référence : OWASP A06 · Règle : `sec.dependance-abandonnee` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-018 · Énumération des comptes via les messages de connexion · mineure

**Emplacement** : `src/routes/auth.js:34`

**Problème** : Le message distingue un e-mail inconnu d'un mot de passe incorrect, ce qui permet de savoir quels comptes existent.

**Preuve** :

```js
res.status(401).json({ erreur: existe ? "Mot de passe incorrect" : "Aucun compte pour cet e-mail" });
```

**Correction** : Renvoyer un message unique du type « identifiants incorrects » dans les deux cas.

<sub>Règle : `sec.enumeration-comptes` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-019 · Pile d'appels renvoyée au client · mineure

**Emplacement** : `src/server.js:41`

**Problème** : Le gestionnaire d'erreurs renvoie la pile d'appels complète et le message d'erreur à tout client, ce qui révèle des chemins internes et des détails de la stack.

**Preuve** :

```js
res.status(500).json({ erreur: err.message, pile: err.stack });
```

**Correction** : Ne renvoyer qu'un message générique en production et journaliser la pile côté serveur uniquement.

<sub>Règle : `sec.fuite-information` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-020 · Cookie sans HttpOnly ou sans Secure · mineure

**Emplacement** : `src/utils/preferences.js:14`

**Problème** : Le cookie `prefs` est posé par `res.cookie` sans `httpOnly` ni `secure`, donc du JavaScript peut le lire et il peut transiter en clair sur HTTP. Les données sont des préférences et non un secret, d'où une sévérité mineure.

**Preuve** :

```js
  res.cookie("prefs", Buffer.from(serialize.serialize(prefs)).toString("base64"));
```

**Correction** : Passer les options à l'écriture : `res.cookie("prefs", Buffer.from(serialize.serialize(prefs)).toString("base64"), { httpOnly: true, secure: true, sameSite: "lax" });`. Le serveur continue de lire le cookie via `req.cookies`, et `document.cookie` ne le voit plus.

<sub>Référence : OWASP A05 / A07, CWE-1004 · Règle : `sec.cookie-sans-httponly` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

## Green IT

### GREEN-001 · Lectures en base sans sélection de colonnes ni limite · majeure

**Emplacements** : `src/jobs/rappels.js:7`, `src/routes/salles.js:9`, `src/routes/salles.js:14`, `src/routes/export.js:16`, `src/routes/salles.js:25`

**Problème** : Le job lit toute la table `reservations`, toutes colonnes, sans filtre de date ni de `rappel_envoye`, à chaque exécution. Il lance ensuite une requête par réservation (requête N+1) pour récupérer l'utilisateur, ce qui gaspille lectures, mémoire et temps de calcul à mesure que l'historique grossit.

**Preuve** :

```js
src/jobs/rappels.js:7 : db.all("SELECT * FROM reservations", function (err, resas) {
src/routes/salles.js:9 : db.all("SELECT * FROM salles", function (err, salles) {
src/routes/salles.js:14 : db.all("SELECT * FROM reservations WHERE salle_id = " + salle.id, function (err2, resas) {
src/routes/export.js:16 : db.all("SELECT * FROM reservations", function (err, lignes) {
src/routes/salles.js:25 : db.all("SELECT * FROM salles WHERE nom LIKE '%" + q + "%'", function (err, salles) {
```

**Correction** : Filtrer dans la requête pour ne récupérer que les réservations à rappeler, et joindre l'utilisateur en une seule fois : `SELECT r.id, r.debut, u.email FROM reservations r JOIN utilisateurs u ON u.id = r.utilisateur_id WHERE r.rappel_envoye = 0 AND r.debut > datetime('now') AND r.debut <= datetime('now', '+24 hours')` (à adapter selon le format réel de `debut`).

<sub>Référence : GreenIT 115 BP · Règle : `green.select-sans-limite` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-002 · Requêtes réseau ou base de données dans une boucle (N+1) · majeure

**Emplacements** : `src/jobs/rappels.js:9`, `src/routes/salles.js:13`

**Problème** : La fonction charge toutes les réservations, puis exécute une requête SQL par réservation pour récupérer l'utilisateur, sans cache. Ce travail périodique fait donc N+1 requêtes à chaque exécution, et son coût croît avec le nombre total de réservations, y compris celles qui n'ont pas besoin de rappel.

**Preuve** :

```js
src/jobs/rappels.js:9 : resas.forEach(function (resa) {
src/routes/salles.js:13 : salles.forEach(function (salle) {
```

**Correction** : Remplacer les deux requêtes par une seule jointure qui ne récupère que les réservations à rappeler : `SELECT r.*, u.email FROM reservations r JOIN utilisateurs u ON u.id = r.utilisateur_id WHERE r.rappel_envoye = 0 AND r.debut > datetime('now') AND r.debut <= datetime('now', '+1 day')`. Le filtre de date doit correspondre au format réel de la colonne `debut`.

<sub>Référence : GreenIT 115 BP · Règle : `green.requete-boucle` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-003 · Dépendances déclarées mais jamais importées · majeure

**Emplacement** : `package.json:23`

**Problème** : Dépendances déclarées mais jamais importées (`request` n'est importé dans aucun fichier du dépôt).

**Preuve** :

```json
"request": "2.88.0",
```

**Correction** : Retirer `request` de `dependencies` (`npm uninstall request`) : il alourdit l'installation, les images Docker et, côté navigateur, potentiellement le bundle.

<sub>Référence : RGESN 6.5 · Règle : `green.dependance-inutilisee` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-004 · Réponses du serveur envoyées sans compression · majeure

**Emplacement** : `src/server.js:19`

**Problème** : Le serveur Express ne compresse aucune réponse (aucun middleware `compression` et pas de `gzip on` côté proxy dans le dépôt). Les réponses texte et JSON partent donc non compressées, ce qui gaspille de la bande passante et allonge les temps de chargement pour chaque client.

**Preuve** :

```js
const app = express();
```

**Correction** : Installer le paquet `compression` et l'enregistrer avant les routes : `const compression = require("compression");` puis `app.use(compression());` juste après `const app = express();`. Si un reverse proxy nginx est utilisé, activer aussi `gzip on;` avec `gzip_types application/json text/html text/css application/javascript;`. Gain typique de 60 à 80 % sur le texte.

<sub>Référence : RGESN 6.3 · Règle : `green.compression-absente` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-005 · Bibliothèques lourdes pour quelques usages · mineure

**Emplacements** : `package.json:17`, `package.json:18`

**Problème** : Lodash est installé en entier pour une seule utilisation (src/routes/salles.js:17), alors que le paquet pèse environ 530 Ko non minifié. Côté serveur, cela alourdit l'installation et la mémoire sans bénéfice proportionné. L'impact reste limité, car la dépendance n'est pas envoyée aux visiteurs.

**Preuve** :

```json
package.json:17 : "lodash": "4.17.11",
package.json:18 : "moment": "2.24.0",
```

**Correction** : Remplacer l'appel lodash par une méthode native (`Array.prototype.*`, `Object.entries`, `structuredClone`) si c'est possible. Sinon, importer uniquement la fonction utilisée (`const get = require('lodash/get')`) plutôt que le paquet complet, puis retirer `lodash` du package.json si plus aucun usage ne subsiste.

<sub>Référence : RGESN 3.1 · Règle : `green.dependance-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-006 · Image de base non épinglée et potentiellement volumineuse · mineure

**Emplacement** : `Dockerfile:1`

**Problème** : Le tag latest change sans prévenir et désigne une image complète volumineuse. Chaque reconstruction peut télécharger une image différente et plus lourde.

**Preuve** :

```
FROM node:latest
```

**Correction** : Épingler une version précise, par exemple node:20-alpine, pour une image plus légère et reproductible.

<sub>Règle : `green.image-docker-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-007 · COPY de tout le code avant npm install · mineure

**Emplacement** : `Dockerfile:4`

**Problème** : Toute modification du code invalide le cache de couche, ce qui force la réinstallation complète des dépendances à chaque build.

**Preuve** :

```
COPY . .
```

**Correction** : Copier d'abord package.json et package-lock.json, exécuter npm ci --omit=dev, puis copier le reste du code.

<sub>Règle : `green.build-cache-invalide` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-008 · Outil de développement lancé en production · mineure

**Emplacement** : `Dockerfile:8`

**Problème** : L'image exécute nodemon, qui surveille les fichiers en continu et consomme des ressources inutiles en production. Les dépendances de développement sont aussi installées.

**Preuve** :

```
CMD ["npm", "run", "dev"]
```

**Correction** : Lancer npm start et installer uniquement les dépendances de production (npm ci --omit=dev).

<sub>Règle : `green.dependance-dev-en-prod` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-009 · Aucun index sur les colonnes filtrées de reservations · mineure

**Emplacement** : `src/db.js:27`

**Problème** : La table reservations est filtrée sur salle_id (salles.js) et utilisateur_id (rappels, réservations) sans aucun CREATE INDEX. Chaque filtre fait un parcours complet de la table.

**Preuve** :

```js
db.run(`CREATE TABLE IF NOT EXISTS reservations (
```

**Correction** : Ajouter après la création de la table : CREATE INDEX IF NOT EXISTS idx_reservations_salle ON reservations(salle_id) et un index sur utilisateur_id.

<sub>Règle : `green.index-manquant` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-010 · Tâche de rappel relancée toutes les 10 secondes · mineure

**Emplacement** : `src/jobs/rappels.js:23`

**Problème** : Toutes les 10 secondes, la tâche relit l'intégralité des réservations, même passées, alors qu'un rappel ne concerne que la fenêtre des 24 prochaines heures. La fréquence et le périmètre sont disproportionnés.

**Preuve** :

```js
setInterval(verifier, 10 * 1000);
```

**Correction** : Filtrer en SQL sur rappel_envoye = 0 et debut dans les 24 heures, et espacer l'intervalle (par exemple 5 à 15 minutes).

<sub>Règle : `green.polling-frequent` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-011 · Construction du CSV par concaténation dans une boucle · mineure

**Emplacement** : `src/routes/export.js:21`

**Problème** : La chaîne est recopiée à chaque itération (csv = csv + ...), ce qui augmente le coût mémoire et CPU avec le nombre de réservations.

**Preuve** :

```js
csv = csv + [l.id, l.salle_id, l.utilisateur_id, l.debut, l.fin, l.motif, l.statut, l.tarif].join(";") + "\n";
```

**Correction** : Accumuler les lignes dans un tableau puis faire un seul join("\n") à la fin.

<sub>Règle : `green.concat-quadratique` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-012 · Archive recalculée intégralement à chaque requête · mineure

**Emplacement** : `src/routes/export.js:24`

**Problème** : Chaque appel à /archive relit toute la table des réservations, réécrit le CSV et relance zip, même si les données n'ont pas changé. Le coût CPU et I/O est répété pour des entrées identiques.

**Preuve** :

```js
exec("cd " + DOSSIER + " && zip " + nom + ".zip " + nom + ".csv", function (err2) {
```

**Correction** : Mettre en cache l'archive avec une date de validité, ou ne la régénérer que si des réservations ont été modifiées depuis la dernière génération (par exemple via un horodatage de dernière modification).

<sub>Règle : `green.export-sans-cache` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-013 · Ressources statiques servies sans politique de cache · mineure

**Emplacement** : `src/server.js:28`

**Problème** : Le dossier `exports` est servi par `express.static` sans `maxAge`, donc chaque téléchargement repasse par une revalidation (ETag/304) au lieu d'un cache navigateur. L'impact est faible, car ces fichiers sont surtout téléchargés une fois.

**Preuve** :

```js
app.use("/exports", express.static(path.join(__dirname, "../exports")), serveIndex(path.join(__dirname, "../exports")));
```

**Correction** : Si les noms de fichiers contiennent un identifiant ou un horodatage unique, ajouter une durée de cache : `express.static(path.join(__dirname, "../exports"), { maxAge: "1h", immutable: true })`. Sinon, garder la revalidation par défaut, car un cache trop long risquerait de servir un export périmé sous le même nom.

<sub>Référence : RGESN 6.2 · Règle : `green.cache-absent` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-014 · Gabarit d'e-mail relu depuis le disque à chaque envoi · mineure

**Emplacement** : `src/utils/mail.js:26`

**Problème** : Le modèle HTML est relu et lu synchrone à chaque confirmation de réservation, alors qu'il ne change pas à l'exécution. Cela bloque la boucle événementielle et répète des E/S inutiles.

**Preuve** :

```js
const modele = fs.readFileSync(path.join(__dirname, "../templates/confirmation.html"), "utf8");
```

**Correction** : Lire le fichier une seule fois au chargement du module (ou au premier appel, puis mettre en cache le résultat) et réutiliser la chaîne.

<sub>Règle : `green.lecture-fichier-repetee` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 19 fichiers texte, 0 assets, 0 dossiers générés, 2 manifestes
- **Modèle** : `claude-cli:haiku`
- **Candidats** : 29 (dont 5 mesures certaines, non soumises au juge)
- **Appels au modèle** : 32 (+ 0 réponses en cache, 0 échecs)
- **Faux positifs écartés par le juge** : 0
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 0
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 1, doublons supprimés : 4
- **Durée** : 127 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (1 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (1 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (1 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (1 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (1 gabarits)
- liens et boutons sans intitulé accessible (1 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (0 feuilles de style)
- outline supprimé sans style de focus de remplacement (0 feuilles de style)

Limites :

- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 19 fichiers examinés
- .env couvert par le .gitignore racine : non
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 13 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 11 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 11 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 10 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 10 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 11 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 10 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 1 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 1 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 10 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 14 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 14 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 14 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur
- npm audit absent ou sans package-lock.json : repli sur une liste de versions connues

### Vérifications · Green IT

- poids des images, vidéos et sons : 0 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (0 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (0 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 14 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache côté serveur : 1 serveur(s) Express, Fastify, Flask ou nginx
- polling : 1 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 0 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 3 boucles examinées (JS, Python)
- lectures en base sans limite : 10 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 0 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (0 domaine(s) distinct(s))
- scripts bloquants : 0 `<script src>` dans `<head>` examinés
- lecture automatique : 0 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 0 observateurs ou écouteurs de défilement examinés
- chargement différé : 1 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 0 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : aucun sélecteur `display: none` simple
- sessions : 0 configuration(s) `express-session` examinée(s)
- dossiers générés : 0 trouvé(s)
- poids estimé de src/templates/confirmation.html : 1,1 Ko de ressources locales, 2 requêtes dont 1 externes (1 domaine(s), poids non mesuré)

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
