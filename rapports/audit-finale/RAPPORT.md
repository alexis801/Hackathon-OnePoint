# Rapport d'audit · audit-finale

- **Date** : 04/12/2026 16:12
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**45 constats** (62 emplacements), dont **9 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 36 ont été confirmés par un agent LLM, 9 sont des mesures d'outil.

> Les risques de sécurité dominent nettement : l'exposition de toute la racine du projet en statique et l'exécution de code via eval() permettent à n'importe quel visiteur de télécharger la base (e-mails, téléphones, mots de passe faiblement hachés), les secrets du .env, voire de prendre le contrôle du serveur (SEC-005, SEC-004). S'y ajoutent une injection SQL, une absence de contrôle d'accès sur la modification des profils et une XSS stockée, qui ouvrent la voie à la fuite massive de données et à l'usurpation de comptes. Côté accessibilité, un lien de navigation sans intitulé, la suppression du focus et des informations transmises par la seule couleur excluent les utilisateurs de lecteurs d'écran et du clavier (A11Y-001). Sur le plan green IT, le polling toutes les deux secondes et des images de plusieurs mégaoctets gaspillent bande passante et énergie à chaque visite. Commencez par fermer les failles critiques côté serveur (statique, eval, SQL, contrôle d'accès), puis révoquez et retirez les secrets commités avant de traiter l'accessibilité et la sobriété.
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 1 | 6 | 3 | 10 |
| Sécurité | 5 | 8 | 1 | 14 |
| Green IT | 3 | 10 | 8 | 21 |
| **Total** | **9** | **24** | **12** | **45** |

## À corriger en priorité

1. [SEC-005](#sec-005--tout-le-répertoire-du-projet-est-servi-en-statique--critique) · Tout le répertoire du projet est servi en statique · `server.js:12` · **critique** — La base de données, le .env et le code source sont téléchargeables par n'importe qui, ce qui expose immédiatement toutes les données personnelles et les secrets.
1. [SEC-004](#sec-004--exécution-de-code-avec-une-valeur-dynamique--critique) · Exécution de code avec une valeur dynamique · `routes/trajets.js:23` · **critique** — L'appel à eval() sur un paramètre d'URL permet à tout visiteur d'exécuter du code arbitraire et de prendre le contrôle du serveur.
1. [SEC-003](#sec-003--requête-sql-construite-par-concaténation--critique) · Requête SQL construite par concaténation · `routes/trajets.js:18` · **critique** — L'injection SQL dans la recherche permet d'extraire l'intégralité de la base, y compris les empreintes de mots de passe.
1. [SEC-002](#sec-002--modification-du-profil-de-nimporte-quel-membre--critique) · Modification du profil de n'importe quel membre · `routes/compte.js:27` · **critique** — Tout membre connecté peut modifier le profil de n'importe quel autre membre, ce qui permet l'usurpation et la falsification de coordonnées.
1. [SEC-001](#sec-001--fichier-denvironnement-env-commité--critique) · Fichier d'environnement .env commité · `.env` · **critique** — Les secrets commités dans le .env doivent être considérés comme compromis et révoqués sans délai.
1. [A11Y-001](#a11y-001--lien-sans-intitulé-accessible--critique) · Lien sans intitulé accessible · `views/partials/entete.ejs:17` · **critique** — Le lien vers le compte dans la navigation principale est inutilisable pour les personnes aveugles, qui ne peuvent pas accéder à leur espace.
1. [GREEN-002](#green-002--interrogation-périodique-du-serveur-polling--critique) · Interrogation périodique du serveur (polling) · `public/js/carte.js:7` · **critique** — Le polling toutes les 2 secondes génère environ 1 800 requêtes par heure et par visiteur, une charge inutile et continue pour le serveur et le réseau.
1. [GREEN-003](#green-003--pages-au-delà-du-budget-de-poids-ou-de-requêtes--critique) · Pages au-delà du budget de poids ou de requêtes · `views/index.ejs` · **critique** — La page d'accueil pèse plus de 3 Mo à cause d'une seule image, ce qui pénalise chaque visite, surtout sur mobile.
1. [GREEN-001](#green-001--images-et-médias-trop-lourds--critique) · Images et médias trop lourds · `public/img/avatars/membre-1.png` · **critique** — Images et médias trop lourds (1,1 Mo, PNG, 700×700 px).

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Lien sans intitulé accessible · critique

**Emplacements** : `views/partials/entete.ejs:17`, `views/partials/entete.ejs:16`

**Problème** : Le lien vers « /compte » dans la navigation principale ne contient qu'une icône Font Awesome, sans texte, sans aria-label ni title : un lecteur d'écran l'annonce seulement « lien » ou lit l'URL, et l'utilisateur aveugle ne sait pas qu'il mène à son compte. La navigation principale devient ainsi inutilisable sans la vue.

**Preuve** :

```html
views/partials/entete.ejs:17 : <a href="/compte"><i class="fa-solid fa-user"></i></a>
views/partials/entete.ejs:16 : <a href="/"><i class="fa-solid fa-car"></i></a>
```

**Correction** : Ajouter un intitulé accessible et masquer l'icône : <a href="/compte" aria-label="Mon compte"><i class="fa-solid fa-user" aria-hidden="true"></i></a>. Faire de même pour le lien de la ligne 16 (par exemple aria-label="Trajets").

<sub>Référence : WCAG 2.4.4, 4.1.2 · RGAA 6.2 · Règle : `a11y.lien-vide` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-002 · Contraste de texte insuffisant · majeure

**Emplacements** : `public/css/style.css:45`, `public/css/style.css:69`

**Problème** : Le texte .details (#a8a8a8 sur fond blanc supposé) a un contraste de 2.38:1, bien en dessous du seuil de 4.5:1. Sa petite taille (0.8rem) le rend encore plus difficile à lire pour les personnes malvoyantes.

**Preuve** :

```css
public/css/style.css:45 : color: #a8a8a8;
public/css/style.css:69 : color: #fff;
```

**Correction** : Assombrir la couleur du texte, par exemple `.details { color: #767676; }` (ratio d'environ 4.54:1 sur blanc) ou plus foncé, et vérifier avec le fond réellement utilisé.

<sub>Référence : WCAG 1.4.3 · RGAA 3.2 · Règle : `a11y.contraste` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-003 · Champ de formulaire sans étiquette · majeure

**Emplacements** : `views/index.ejs:9`, `views/index.ejs:10`

**Problème** : Le champ de recherche « ville » n'a pas de label, d'aria-label ni d'aria-labelledby : seul un placeholder est présent. Il disparaît à la saisie et n'est pas toujours annoncé par les lecteurs d'écran. Le champ de recherche principal du formulaire reste donc mal identifié. Le select voisin n'a pas non plus d'étiquette.

**Preuve** :

```html
views/index.ejs:9 : <input type="text" name="ville" value="<%= ville %>" placeholder="Ville de départ">
views/index.ejs:10 : <select name="filtre">
```

**Correction** : Ajouter un label visible associé : <label for="ville">Ville de départ</label> <input type="text" id="ville" name="ville" value="<%= ville %>">. Faire de même pour le select (par exemple <label for="filtre">Filtrer les trajets</label>).

<sub>Référence : WCAG 1.3.1, 4.1.2 · RGAA 11.1 · Règle : `a11y.champ-sans-label` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-004 · Indicateur de focus supprimé · majeure

**Emplacement** : `public/css/style.css:76`

**Problème** : La règle supprime l'indicateur de focus sur tous les boutons et liens (outline: 0) sans aucun style :focus ou :focus-visible de remplacement dans le fichier : les utilisateurs au clavier ne voient plus où se trouve le focus, ce qui rend la navigation et l'activation des actions très difficiles.

**Preuve** :

```css
outline: 0;
```

**Correction** : Supprimer la règle ou ajouter un indicateur visible : button:focus-visible, .bouton:focus-visible, a:focus-visible { outline: 3px solid #005fcc; outline-offset: 2px; }

<sub>Référence : WCAG 2.4.7 · RGAA 10.7 · Règle : `a11y.focus-masque` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-005 · Message d'erreur vide, signalé par une simple barre rouge · majeure

**Emplacement** : `views/index.ejs:19`

**Problème** : Quand une erreur survient, le paragraphe affiché ne contient aucun texte. Le CSS en fait une barre rouge de 4px de haut. L'erreur n'est donc transmise que par la couleur. Elle n'est pas restituée aux lecteurs d'écran : pas de texte, pas de role="alert" ni d'aria-live. Elle n'est pas non plus reliée au champ concerné.

**Preuve** :

```html
<p class="message-erreur"></p>
```

**Correction** : Afficher un texte explicite décrivant l'erreur, par exemple <p class="message-erreur" role="alert"><%= erreur %></p>. Le relier au champ fautif via aria-describedby et poser aria-invalid="true" sur ce champ.

<sub>Règle : `a11y.message-erreur-non-annonce` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### A11Y-006 · Places libres ou prises indiquées uniquement par la couleur · majeure

**Emplacement** : `views/trajet.ejs:10`

**Problème** : La disponibilité des places est représentée par des pastilles vides, vertes ou rouges. Aucun texte ni alternative ne les accompagne. Un utilisateur de lecteur d'écran, ou une personne qui ne distingue pas le rouge du vert, ne peut pas connaître le nombre de places disponibles.

**Preuve** :

```html
<span class="<%= i < trajet.places ? 'place libre' : 'place prise' %>"></span>
```

**Correction** : Ajouter une information textuelle, par exemple « <%= trajet.places %> places libres sur 4 ». Une autre option est un texte masqué visuellement dans chaque pastille (« libre » / « prise »). Marquer alors les pastilles décoratives avec aria-hidden="true".

<sub>Règle : `a11y.info-par-couleur` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### A11Y-007 · Cadre de carte sans attribut title · majeure

**Emplacement** : `views/trajet.ejs:16`

**Problème** : L'iframe n'a pas de title. Le cadre n'a donc pas de nom accessible, ce qui contrevient au critère RGAA 2.1 et à WCAG 4.1.2. Les lecteurs d'écran l'annoncent sans en indiquer le contenu.

**Preuve** :

```html
<iframe src="https://www.openstreetmap.org/export/embed.html?bbox=-1.66,48.10,-1.62,48.13" width="100%" height="300"></iframe>
```

**Correction** : Ajouter un title pertinent, par exemple title="Carte du trajet autour du campus de Beaulieu". Proposer aussi une description textuelle de l'itinéraire.

<sub>Règle : `a11y.iframe-sans-titre` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### A11Y-008 · Image sans alternative textuelle · mineure

**Emplacement** : `views/index.ejs:25`

**Problème** : L'avatar n'a pas d'attribut alt. Les lecteurs d'écran annoncent donc le nom du fichier (souvent illisible) pour chaque trajet de la liste, ce qui alourdit la navigation. Le prénom du conducteur est déjà affiché à côté, l'image n'apporte donc pas d'information supplémentaire.

**Preuve** :

```html
<img src="/public/img/avatars/<%= t.avatar %>" class="avatar">
```

**Correction** : L'avatar est redondant avec le prénom affiché, donc le marquer comme décoratif : <img src="/public/img/avatars/<%= t.avatar %>" class="avatar" alt="">. Si on veut qu'il soit annoncé, utiliser plutôt alt="Photo de <%= t.prenom %>".

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-009 · Hiérarchie de titres incohérente · mineure

**Emplacement** : `views/index.ejs:27`

**Problème** : Les titres de chaque trajet sont en <h3> alors que la page n'a qu'un <h1> au-dessus : il manque le niveau h2. Les utilisateurs de lecteurs d'écran qui naviguent par titres reçoivent une structure incohérente et peuvent croire qu'une section intermédiaire leur échappe.

**Preuve** :

```html
<h3><%= t.depart %> → <%= t.arrivee %></h3>
```

**Correction** : Remplacer par <h2><%= t.depart %> → <%= t.arrivee %></h2> et garder le style visuel en CSS, ou ajouter un <h2> de section (ex. « Trajets disponibles ») avant la liste.

<sub>Référence : WCAG 1.3.1, 2.4.6 · RGAA 9.1 · Règle : `a11y.titres` · Confirmé par agent LLM (claude-cli) · Source : scanner:accessibilite</sub>

### A11Y-010 · Langue de la page non déclarée · mineure

**Emplacement** : `views/partials/entete.ejs:2`

**Problème** : Langue de la page non déclarée (<html> sans attribut lang).

**Preuve** :

```html
<html>
```

**Correction** : Déclarer la langue principale : <html lang="fr">.

<sub>Référence : WCAG 3.1.1 · RGAA 8.3 · Règle : `a11y.lang-manquant` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

## Sécurité

### SEC-001 · Fichier d'environnement .env commité · critique

**Emplacement** : `.env`

**Problème** : Fichier d'environnement .env commité (.env commité : il contient en général des secrets).

**Preuve** :

```
PORT=****
SESSION_SECRET=covo****
GEOCODAGE_CLE=gk_l****
GEOCODAGE_URL=http****
```

**Correction** : Retirer le fichier du dépôt et de l'historique Git (git rm --cached, puis git filter-repo), révoquer et régénérer les secrets qu'il contient, et l'ajouter au .gitignore.

<sub>Référence : OWASP A02 / A05 · Règle : `sec.fichier-sensible` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-002 · Modification du profil de n'importe quel membre · critique

**Emplacement** : `routes/compte.js:27`

**Problème** : La route vérifie seulement qu'une session existe. Elle met ensuite à jour le membre désigné par req.params.id, sans contrôler que c'est bien l'utilisateur connecté. Un membre peut donc modifier le prénom et le téléphone de n'importe quel autre membre.

**Preuve** :

```js
router.post("/:id/profil", function (req, res, next) {
```

**Correction** : Utiliser req.session.membre.id dans la requête UPDATE, ou refuser la requête (403) si req.params.id ne correspond pas à l'id de la session.

<sub>Règle : `sec.idor` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### SEC-003 · Requête SQL construite par concaténation · critique

**Emplacement** : `routes/trajets.js:18`

**Problème** : Le paramètre req.query.ville est concaténé directement dans la clause LIKE de la requête SQL exécutée par db.all, ce qui permet une injection SQL (ex. ville=' UNION SELECT ... --) et l'extraction de toute la base, dont les téléphones et emails des membres. À noter aussi : ligne 23, eval(req.query.filtre) permet une exécution de code à distance, à corriger en priorité.

**Preuve** :

```js
    "WHERE t.depart LIKE '%" + ville + "%' ORDER BY t.date";
```

**Correction** : Utiliser une requête paramétrée : const sql = "SELECT ... WHERE t.depart LIKE ? ORDER BY t.date"; db.all(sql, ['%' + ville + '%'], function (err, lignes) { ... }); et supprimer l'eval de req.query.filtre au profit d'un filtrage par liste blanche de champs.

<sub>Référence : OWASP A03, CWE-89 · Règle : `sec.sql-concat` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-004 · Exécution de code avec une valeur dynamique · critique

**Emplacement** : `routes/trajets.js:23`

**Problème** : Le paramètre d'URL req.query.filtre est passé directement à eval() côté serveur : n'importe quel visiteur peut exécuter du code JavaScript arbitraire dans le processus Node (ex. require('child_process').execSync(...)), soit une exécution de code à distance.

**Preuve** :

```js
      liste = lignes.filter(function (trajet) { return eval(req.query.filtre); });
```

**Correction** : Supprimer eval et n'accepter qu'un ensemble fermé de filtres : `const filtres = { places: t => t.places > 0, prixMax: t => t.prix <= Number(req.query.prix) }; const f = filtres[req.query.filtre]; if (f) liste = lignes.filter(f);` (et paramétrer aussi la requête SQL ligne 17-18 avec `LIKE ?`).

<sub>Référence : OWASP A03, CWE-95 · Règle : `sec.exec-commande` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-005 · Tout le répertoire du projet est servi en statique · critique

**Emplacement** : `server.js:12`

**Problème** : La racine du projet est servie telle quelle. N'importe qui peut télécharger /covoit.db, qui contient les e-mails, les téléphones, les hachés SHA1 et les jetons de réinitialisation. Les fichiers /.env, /routes/compte.js et le reste du code source sont aussi accessibles.

**Preuve** :

```js
app.use(express.static(__dirname));
```

**Correction** : Servir uniquement le dossier public : app.use('/public', express.static(path.join(__dirname, 'public'))). Placer la base de données hors de l'arborescence web.

<sub>Règle : `sec.exposition-fichiers` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### SEC-006 · Dépendance avec une vulnérabilité connue · majeure

**Emplacements** : `package.json:13`, `package.json:15`

**Problème** : Le package.json fige express à 4.17.1, qui embarque une version de qs vulnérable à CVE-2022-24999 : une chaîne de requête forgée (req.query) peut provoquer une pollution de prototype et un déni de service du serveur.

**Preuve** :

```json
package.json:13 : "express": "4.17.1",
package.json:15 : "moment": "2.29.3",
```

**Correction** : Mettre à jour express vers une version corrigée (au minimum 4.17.3, idéalement la dernière 4.x maintenue), par exemple "express": "^4.21.2", puis régénérer le lockfile et relancer les tests.

<sub>Référence : OWASP A06, CVE-2022-24999 · Règle : `sec.dependance-vulnerable` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-007 · .env absent du .gitignore · majeure

**Emplacement** : `.gitignore`

**Problème** : .env absent du .gitignore (projet qui utilise .env (.env, package.json) mais aucun motif du .gitignore n'ignore .env).

**Preuve** :

```
motifs du .gitignore : node_modules/
```

**Correction** : Ajouter au .gitignore racine les lignes `.env` et `.env.*` (avec `!.env.example`). Si un .env est déjà commité : git rm --cached .env, puis révoquer les secrets exposés.

<sub>Référence : OWASP A05 · Règle : `sec.env-hors-gitignore` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-008 · Mot de passe haché en MD5 ou SHA1 · majeure

**Emplacement** : `routes/compte.js:8`

**Problème** : Le mot de passe reçu dans req.body.mdp est haché avec SHA1 sans sel avant d'être comparé à la colonne mot_de_passe : en cas de fuite de la base, les empreintes se cassent rapidement par dictionnaire ou tables arc-en-ciel.

**Preuve** :

```js
  return crypto.createHash("sha1").update(mdp).digest("hex");
```

**Correction** : Stocker les mots de passe avec bcrypt (ou argon2) : à l'inscription `await bcrypt.hash(mdp, 12)`, puis à la connexion récupérer le membre par email seul et vérifier avec `await bcrypt.compare(req.body.mdp, membre.mot_de_passe)`.

<sub>Référence : OWASP A02, CWE-328 / CWE-916 · Règle : `sec.hash-faible` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-009 · Connexion sans limitation des tentatives · majeure

**Emplacement** : `routes/compte.js:11`

**Problème** : Aucune limitation du nombre d'essais n'existe, ni par IP ni par compte. Le mot de passe peut donc être attaqué par force brute.

**Preuve** :

```js
router.post("/connexion", function (req, res, next) {
```

**Correction** : Ajouter express-rate-limit, ou un verrouillage progressif par compte et par IP, sur /compte/connexion.

<sub>Règle : `sec.login-sans-limite` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### SEC-010 · Publication de commentaires sans authentification · majeure

**Emplacement** : `routes/trajets.js:44`

**Problème** : N'importe qui peut publier un commentaire sous un nom d'auteur choisi librement, ce qui permet d'usurper l'identité d'un membre. Le trajet visé n'est pas vérifié non plus. Combiné au rendu non échappé, cela permet un XSS stocké par un attaquant anonyme.

**Preuve** :

```js
router.post("/trajet/:id/commentaire", function (req, res) {
```

**Correction** : Exiger une session, prendre l'auteur depuis req.session.membre et vérifier que le trajet existe.

<sub>Règle : `sec.route-sans-auth` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### SEC-011 · Cookie sans HttpOnly ou sans Secure · majeure

**Emplacement** : `server.js:17`

**Problème** : Le cookie de session express-session (identifiant de la session qui porte req.session.membre, donc l'authentification) est posé avec httpOnly: false et secure: false : il est lisible par document.cookie, donc volable via toute XSS, et transmis en clair sur HTTP, ce qui permet le détournement de session.

**Preuve** :

```js
  cookie: { secure: false, httpOnly: false },
```

**Correction** : Configurer le cookie ainsi : cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' } (avec app.set('trust proxy', 1) derrière un proxy HTTPS).

<sub>Référence : OWASP A05 / A07, CWE-1004 · Règle : `sec.cookie-sans-httponly` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-012 · Téléphone des conducteurs affiché aux visiteurs anonymes · majeure

**Emplacement** : `views/index.ejs:28`

**Problème** : La page d'accueil est publique, sans authentification. Elle affiche le numéro de téléphone de tous les conducteurs, et la requête sous-jacente récupère aussi leur e-mail.

**Preuve** :

```html
<p class="details"><%= t.dateLisible %> · <%= t.prix %> € · <%= t.prenom %> · <%= t.telephone %></p>
```

**Correction** : N'afficher les coordonnées qu'aux passagers connectés ayant réservé le trajet. Ne plus sélectionner telephone et email dans la requête de liste.

<sub>Règle : `sec.exposition-donnees-personnelles` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

### SEC-013 · Rendu HTML non échappé d'une valeur dynamique · majeure

**Emplacement** : `views/trajet.ejs:22`

**Problème** : Le texte des commentaires (c.texte), saisi par n'importe quel visiteur via le formulaire POST /trajet/:id/commentaire, est rendu sans échappement avec <%- %>. Cela permet une XSS stockée : un script injecté s'exécute chez tous les visiteurs de la page du trajet.

**Preuve** :

```html
      <p><%- c.texte %></p>
```

**Correction** : Remplacer par <p><%= c.texte %></p> pour échapper le HTML. Si un formatage riche est nécessaire, assainir côté serveur avec une bibliothèque comme DOMPurify ou sanitize-html avant le rendu.

<sub>Référence : OWASP A03, CWE-79 · Règle : `sec.xss` · Confirmé par agent LLM (claude-cli) · Source : scanner:securite</sub>

### SEC-014 · Session non régénérée à la connexion · mineure

**Emplacement** : `routes/compte.js:16`

**Problème** : L'identifiant de session n'est pas renouvelé après l'authentification, ce qui permet une fixation de session. De plus, l'objet membre complet est stocké en session, y compris le haché du mot de passe et le jeton de réinitialisation.

**Preuve** :

```js
req.session.membre = membre;
```

**Correction** : Appeler req.session.regenerate() avant d'enregistrer le membre. Ne stocker en session que l'id et les champs non sensibles.

<sub>Règle : `sec.fixation-session` · Confirmé par agent LLM (claude-cli) · Source : enqueteur:claude-cli</sub>

## Green IT

### GREEN-001 · Images et médias trop lourds · critique

**Emplacements** : `public/img/avatars/membre-1.png`, `public/img/avatars/membre-2.png`, `public/img/campus.png`, `public/img/avatars/membre-3.png`

**Problème** : Images et médias trop lourds (1,1 Mo, PNG, 700×700 px).

**Preuve** :

```
public/img/avatars/membre-1.png : 1,1 Mo, PNG, 700×700 px
public/img/avatars/membre-2.png : 1,2 Mo, PNG, 700×700 px
public/img/campus.png : 3,3 Mo, PNG, 1700×900 px
public/img/avatars/membre-3.png : 840,4 Ko, PNG, 700×700 px
```

**Correction** : Redimensionner l'image à sa taille d'affichage (×2 au plus pour les écrans haute densité), la convertir en WebP ou AVIF et la compresser (qualité 75-80) : gain typique de 70 à 90 %.

<sub>Référence : RGESN 5.2 · Règle : `green.image-lourde` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-002 · Interrogation périodique du serveur (polling) · critique

**Emplacement** : `public/js/carte.js:7`

**Problème** : Le script interroge /api/places toutes les 2 s, sans condition et même lorsque l'onglet est caché, sur une page servie en production (public/js). Chaque visiteur génère environ 1 800 requêtes par heure, souvent pour une réponse identique.

**Preuve** :

```js
setInterval(function () {
```

**Correction** : Faire pousser les changements par le serveur (SSE ou WebSocket). À défaut, espacer l'intervalle à 30-60 s et suspendre le polling quand `document.visibilityState === 'hidden'`, par exemple `if (document.hidden) return;` au début du callback, avec relance sur `visibilitychange`.

<sub>Référence : GreenIT 115 BP · Règle : `green.polling` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-003 · Pages au-delà du budget de poids ou de requêtes · critique

**Emplacement** : `views/index.ejs`

**Problème** : Pages au-delà du budget de poids ou de requêtes (views/index.ejs : 3,3 Mo de ressources locales, 2 requêtes dont 0 externes (0 domaine(s), poids non mesuré) ; plus lourdes : public/img/campus.png (3,3 Mo)).

**Preuve** :

```html
views/index.ejs : 3,3 Mo de ressources locales, 2 requêtes dont 0 externes (0 domaine(s), poids non mesuré) ; plus lourdes : public/img/campus.png (3,3 Mo)
```

**Correction** : Fixer un budget par écran (par exemple 1 Mo et 40 requêtes, cf. EcoIndex) et le tenir : optimiser les images les plus lourdes, retirer les bibliothèques et services tiers non indispensables.

<sub>Référence : RGESN 6.1 · Règle : `green.poids-page` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-004 · Format d'image inadapté au contenu · majeure

**Emplacements** : `public/img/avatars/membre-1.png`, `public/img/avatars/membre-2.png`, `public/img/avatars/membre-3.png`, `public/img/campus.png`

**Problème** : Format d'image inadapté au contenu (PNG RGB sans transparence (photo probable), 700×700 px, 1,1 Mo).

**Preuve** :

```
public/img/avatars/membre-1.png : PNG RGB sans transparence (photo probable), 700×700 px, 1,1 Mo
public/img/avatars/membre-2.png : PNG RGB sans transparence (photo probable), 700×700 px, 1,2 Mo
public/img/avatars/membre-3.png : PNG RGB sans transparence (photo probable), 700×700 px, 840,4 Ko
public/img/campus.png : PNG RGB sans transparence (photo probable), 1700×900 px, 3,3 Mo
```

**Correction** : Pour une photo, utiliser WebP ou AVIF (ou JPEG à défaut) : le PNG est sans perte et pèse souvent 3 à 5 fois plus. Garder le PNG pour les logos et images avec transparence.

<sub>Référence : RGESN 5.1 · Règle : `green.format-image` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-005 · Bibliothèques lourdes pour quelques usages · majeure

**Emplacements** : `views/partials/entete.ejs:8`, `package.json:10`, `package.json:15`

**Problème** : Le partiel d'en-tête est inclus sur toutes les pages : chaque visite charge la feuille Font Awesome complète non minifiée (~100 Ko de CSS) plus les polices associées (~300 Ko), alors que seules 2 icônes (fa-car, fa-user) sont utilisées.

**Preuve** :

```html
views/partials/entete.ejs:8 : <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.css">
package.json:10 : "axios": "0.27.2",
package.json:15 : "moment": "2.29.3",
```

**Correction** : Remplacer le lien par deux SVG inline (ou un petit sprite `/public/img/icones.svg` avec `<use href="#car">`), soit quelques centaines d'octets ; à défaut, utiliser au minimum `all.min.css` ou seulement `fontawesome.min.css` + `solid.min.css`.

<sub>Référence : RGESN 6.5 · Règle : `green.dependance-lourde` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-006 · Lectures en base sans sélection de colonnes ni limite · majeure

**Emplacements** : `routes/trajets.js:17`, `routes/trajets.js:38`

**Problème** : La liste des trajets lit toutes les colonnes de `trajets` (t.*) plus les données personnelles du conducteur (téléphone, email, avatar) pour toutes les lignes, sans LIMIT : volume transféré et traité croissant avec la base à chaque appel. À noter hors périmètre green : la requête est concaténée avec `ville` (injection SQL) et `eval(req.query.filtre)` permet l'exécution de code arbitraire, à corriger en priorité.

**Preuve** :

```js
routes/trajets.js:17 : const sql = "SELECT t.*, m.prenom, m.telephone, m.email, m.avatar FROM trajets t JOIN membres m ON m.id = t.conducteur_id " +
routes/trajets.js:38 : db.all("SELECT * FROM commentaires WHERE trajet_id = ?", [trajet.id], function (err2, commentaires) {
```

**Correction** : Sélectionner uniquement les colonnes affichées et paginer avec une requête paramétrée : `SELECT t.id, t.depart, t.arrivee, t.date, m.prenom FROM trajets t JOIN membres m ON m.id = t.conducteur_id WHERE t.depart LIKE ? ORDER BY t.date LIMIT 20 OFFSET ?` avec `['%' + ville + '%', offset]`. Supprimer l'`eval` au profit de filtres explicites côté SQL.

<sub>Référence : GreenIT 115 BP · Règle : `green.select-sans-limite` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-007 · Carte ou graphique chargé dans un élément jamais affiché · majeure

**Emplacement** : `public/js/carte.js:2`

**Problème** : La carte Leaflet est initialisée dans `#carte-fond`, masqué par `.carte-fond { display: none }` : la bibliothèque Leaflet et les tuiles OpenStreetMap sont téléchargées et la carte est calculée sans jamais être visible, à chaque chargement de page incluant ce script.

**Preuve** :

```js
var carte = L.map("carte-fond").setView([48.1173, -1.6383], 15);
```

**Correction** : Supprimer l'initialisation de la carte (et l'inclusion de Leaflet) si elle n'est plus affichée, ou ne l'initialiser que si l'élément est visible : `var el = document.getElementById('carte-fond'); if (el && el.offsetParent !== null) { /* L.map(...) */ }`, avec un chargement dynamique de Leaflet à ce moment-là.

<sub>Référence : RGESN 6.5 · Règle : `green.composant-masque` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-008 · Rechargement complet de la page après une réservation · majeure

**Emplacement** : `public/js/carte.js:18`

**Problème** : Après la réservation, location.reload() redemande toute la page : HTML, commentaires, image d'avatar, iframe OpenStreetMap et scripts tiers. Seul le nombre de places a pourtant changé, et le script sait déjà le mettre à jour dans le DOM.

**Preuve** :

```js
fetch("/api/reserver/" + id, { method: "POST" }).then(function () { location.reload(); });
```

**Correction** : Faire renvoyer par l'API de réservation le nouveau nombre de places, puis mettre à jour uniquement les pastilles .place côté client, sans recharger la page.

<sub>Règle : `green.rechargement-complet` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-front:claude-cli</sub>

### GREEN-009 · Géocodage externe répété sans cache pour les mêmes adresses · majeure

**Emplacement** : `routes/trajets.js:9`

**Problème** : La fonction coordonnees() appelle l'API de géocodage à chaque affichage de la liste, pour chaque trajet. Les mêmes villes de départ (souvent quelques-unes seulement sur un campus) sont géocodées encore et encore, d'une requête à l'autre comme au sein d'une même page. Le constat N+1 de la ligne 25 porte sur la boucle ; celui-ci porte sur l'absence de mémorisation des résultats.

**Preuve** :

```js
const { data } = await axios.get(process.env.GEOCODAGE_URL, {
```

**Correction** : Mémoriser les coordonnées par adresse : un Map en mémoire avec une durée de vie, ou mieux, des colonnes lat/lng dans la table trajets remplies une seule fois à la création du trajet.

<sub>Règle : `green.api-sans-cache` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-back:claude-cli</sub>

### GREEN-010 · Requêtes réseau ou base de données dans une boucle (N+1) · majeure

**Emplacement** : `routes/trajets.js:25`

**Problème** : Pour chaque trajet de la liste, un appel de géocodage `coordonnees()` est fait l'un après l'autre avec `await`. Une page de N trajets coûte donc N requêtes réseau en série, souvent pour les mêmes villes de départ. Cela allonge le temps de réponse de la page principale et sollicite inutilement le service de géocodage.

**Preuve** :

```js
for (const trajet of liste) {
```

**Correction** : Dédupliquer les villes avec `const villes = [...new Set(liste.map(t => t.depart))]`, puis les géocoder en un lot `await Promise.all(villes.map(coordonnees))`. Mettre le résultat en cache, en mémoire (Map avec TTL) ou en base (colonnes lat/lon), pour ne plus géocoder à chaque requête. Remplacer aussi `moment` par `Intl.DateTimeFormat('fr-FR', {...})`.

<sub>Référence : GreenIT 115 BP · Règle : `green.requete-boucle` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-011 · Réponses du serveur envoyées sans compression · majeure

**Emplacement** : `server.js:8`

**Problème** : Le serveur Express sert du HTML (vues EJS) et des fichiers statiques sans compression gzip ni brotli, et aucun proxy compressant n'apparaît dans le dépôt. Chaque réponse texte est donc transmise en entier, soit 60 à 80 % d'octets en trop sur le réseau.

**Preuve** :

```js
const app = express();
```

**Correction** : Installer le paquet `compression` et l'ajouter avant les autres middlewares : `const compression = require("compression"); app.use(compression());`. Autre solution : activer `gzip on;` ou brotli sur le proxy nginx de production.

<sub>Référence : RGESN 6.3 · Règle : `green.compression-absente` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-012 · Images bien plus grandes que leur taille d'affichage · majeure

**Emplacement** : `views/index.ejs:25`

**Problème** : Images bien plus grandes que leur taille d'affichage (3 images de public/img/avatars/ (chemin dynamique), jusqu'à 700 px de large pour 48 px affichés (jusqu'à 1,2 Mo)).

**Preuve** :

```html
<img src="/public/img/avatars/<%= t.avatar %>" class="avatar">
```

**Correction** : Redimensionner l'image à 96 px de large au plus (×2 pour les écrans haute densité) et proposer plusieurs tailles avec `srcset`/`sizes`.

<sub>Référence : RGESN 6.4 · Règle : `green.image-surdimensionnee` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-013 · Script carte.js inclus sur toutes les pages via le pied commun · majeure

**Emplacement** : `views/partials/pied.ejs:4`

**Problème** : carte.js est exécuté sur toutes les pages, y compris l'accueil. Il y initialise une carte Leaflet et ses tuiles, alors que seule la page trajet utilise la mise à jour des places et la fonction reserver(). Cela coûte du téléchargement, du temps de parsing et du travail CPU inutiles.

**Preuve** :

```html
<script src="/public/js/carte.js"></script>
```

**Correction** : Ne charger ce script que dans trajet.ejs, avec defer. Supprimer l'initialisation de la carte masquée et garder uniquement la logique des places et de la réservation.

<sub>Règle : `green.ressource-globale` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-front:claude-cli</sub>

### GREEN-014 · Services tiers chargés sans action de l'utilisateur · mineure

**Emplacements** : `views/partials/entete.ejs:10`, `views/trajet.ejs:16`, `public/js/carte.js:3`

**Problème** : Leaflet (JS ~145 Ko, CSS ~15 Ko) est chargé depuis unpkg.com dans l'en-tête partagé, donc sur toutes les pages (y compris /compte), même celles sans carte, avec un script bloquant le rendu dans le <head>. Cela ajoute des requêtes tierces et du poids inutiles à chaque visite.

**Preuve** :

```html
views/partials/entete.ejs:10 : <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
views/trajet.ejs:16 : <iframe src="https://www.openstreetmap.org/export/embed.html?bbox=-1.66,48.10,-1.62,48.13" width="100%" height="300"></iframe>
public/js/carte.js:3 : L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", { maxZoom: 19 }).addTo(carte);
```

**Correction** : Retirer Leaflet de l'en-tête commun et ne l'inclure (en `defer`, de préférence auto-hébergé) que dans les vues qui affichent une carte, ou le charger à la demande via une façade (image statique + bouton « Afficher la carte »).

<sub>Référence : RGESN 4.4 · Règle : `green.service-tiers` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-015 · Aucun index sur les colonnes de jointure et de tri des trajets · mineure

**Emplacements** : `db.js:8`, `db.js:11`

**Problème** : La liste des trajets joint sur conducteur_id et trie sur date, mais aucun index n'existe sur ces colonnes. Chaque affichage déclenche donc un tri complet en mémoire.

**Preuve** :

```js
db.js:8 : db.run(`CREATE TABLE IF NOT EXISTS trajets (id INTEGER PRIMARY KEY, conducteur_id INTEGER, depart TEXT,
db.js:11 : db.run(`CREATE TABLE IF NOT EXISTS commentaires (id INTEGER PRIMARY KEY, trajet_id INTEGER, auteur TEXT, texte TEXT)`);
```

**Correction** : Ajouter CREATE INDEX IF NOT EXISTS idx_trajets_date ON trajets(date) et CREATE INDEX IF NOT EXISTS idx_trajets_conducteur ON trajets(conducteur_id).

<sub>Règle : `green.index-manquant` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-back:claude-cli</sub>

### GREEN-016 · Images et iframes chargées même si elles ne sont pas affichées · mineure

**Emplacements** : `views/index.ejs:25`, `views/trajet.ejs:16`

**Problème** : Images et iframes chargées même si elles ne sont pas affichées (`<img>` sans `loading="lazy"`).

**Preuve** :

```html
views/index.ejs:25 : <img src="/public/img/avatars/<%= t.avatar %>" class="avatar">
views/trajet.ejs:16 : <iframe src="https://www.openstreetmap.org/export/embed.html?bbox=-1.66,48.10,-1.62,48.13" width="100%" height="300"></iframe>
```

**Correction** : Ajouter `loading="lazy"` (et `width`/`height` pour éviter les décalages) aux images et iframes situées sous la ligne de flottaison : elles ne seront téléchargées que si l'utilisateur défile jusqu'à elles.

<sub>Référence : RGESN 6.5 · Règle : `green.lazy-loading` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-017 · Recherche DOM refaite à chaque tour de la minuterie · mineure

**Emplacement** : `public/js/carte.js:11`

**Problème** : Les pastilles sont recherchées dans le DOM toutes les 2 secondes, alors que leur nombre est fixe (4 éléments générés côté serveur). En plus, la classe de chaque pastille est réécrite même quand la valeur reçue est identique, ce qui provoque des recalculs de style inutiles.

**Preuve** :

```js
var points = zonePlaces.querySelectorAll(".place");
```

**Correction** : Faire la recherche querySelectorAll une seule fois, en dehors de setInterval. Mémoriser la dernière valeur de d.places et ne modifier les classes que si elle a changé.

<sub>Règle : `green.dom-recalcule` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-front:claude-cli</sub>

### GREEN-018 · Ligne membre complète stockée en session · mineure

**Emplacement** : `routes/compte.js:16`

**Problème** : La ligne entière issue de SELECT * (hash du mot de passe, jeton, téléphone, avatar…) est stockée en session. Elle est donc sérialisée et réécrite à chaque requête, alors que seuls l'id et le prénom sont utilisés.

**Preuve** :

```js
req.session.membre = membre;
```

**Correction** : Ne stocker que l'id et le prénom, et sélectionner uniquement ces colonnes dans la requête de connexion.

<sub>Règle : `green.session-volumineuse` · Confirmé par agent LLM (claude-cli) · Source : enqueteur-back:claude-cli</sub>

### GREEN-019 · Ressources statiques servies sans politique de cache · mineure

**Emplacement** : `server.js:12`

**Problème** : Les fichiers statiques sont servis sans en-tête Cache-Control durable : à chaque visite, le navigateur revalide ou retélécharge CSS, JS et images, ce qui crée des requêtes et des transferts inutiles. Le gain reste modéré grâce aux ETag par défaut. Par ailleurs, servir `__dirname` expose aussi tout le code source du serveur.

**Preuve** :

```js
app.use(express.static(__dirname));
```

**Correction** : Placer les ressources dans un dossier dédié et leur donner une durée de cache : `app.use(express.static(path.join(__dirname, 'public'), { maxAge: '7d' }))`. Pour les fichiers dont le nom contient une empreinte, utiliser `{ maxAge: '1y', immutable: true }`.

<sub>Référence : RGESN 6.2 · Règle : `green.cache-absent` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-020 · Sessions créées et stockées pour chaque visiteur · mineure

**Emplacement** : `server.js:16`

**Problème** : Avec `saveUninitialized: true` et `resave: true`, une session est créée et stockée pour chaque visiteur, même anonyme ou robot, puis réécrite à chaque requête. De plus, `express.static` est monté avant le middleware de session, mais toutes les pages dynamiques déclenchent ces écritures inutiles dans le store.

**Preuve** :

```js
saveUninitialized: true,
```

**Correction** : Passer à `resave: false, saveUninitialized: false` : la session n'est alors créée qu'au moment où `req.session.membre` est défini (connexion), et elle n'est réécrite que si elle est modifiée.

<sub>Référence : RGESN 7.2 · Règle : `green.session-systematique` · Confirmé par agent LLM (claude-cli) · Source : scanner:greenit</sub>

### GREEN-021 · Scripts bloquants dans l'en-tête de la page · mineure

**Emplacement** : `views/partials/entete.ejs:10`

**Problème** : Scripts bloquants dans l'en-tête de la page (`<script src>` dans `<head>` sans `defer` ni `async`).

**Preuve** :

```html
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
```

**Correction** : Ajouter `defer` aux scripts de l'en-tête (ou les placer en fin de `<body>`) : la page s'affiche sans attendre leur téléchargement.

<sub>Référence : GreenIT 115 BP · Règle : `green.script-bloquant` · Confirmé par mesure outil · Source : scanner:greenit</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 16 fichiers texte, 4 assets, 0 dossiers générés, 1 manifestes
- **Modèle** : `claude-cli`
- **Candidats** : 46 (dont 16 mesures certaines, non soumises au juge)
- **Appels au modèle** : 35 (+ 0 réponses en cache, 0 échecs)
- **Faux positifs écartés par le juge** : 0
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 0
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 1, doublons supprimés : 7
- **Durée** : 122 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (4 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (4 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (4 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (4 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (4 gabarits)
- liens et boutons sans intitulé accessible (4 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (1 feuilles de style)
- outline supprimé sans style de focus de remplacement (1 feuilles de style)

Limites :

- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 20 fichiers examinés
- .env couvert par le .gitignore racine : non
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 10 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 9 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 9 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 5 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 5 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 9 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 5 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 0 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 0 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 5 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 7 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 7 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 7 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur
- npm audit absent ou sans package-lock.json : repli sur une liste de versions connues

### Vérifications · Green IT

- poids des images, vidéos et sons : 5 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (4 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (3 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 7 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache côté serveur : 1 serveur(s) Express, Fastify, Flask ou nginx
- polling : 1 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 0 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 6 boucles examinées (JS, Python)
- lectures en base sans limite : 4 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 0 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (2 domaine(s) distinct(s))
- scripts bloquants : 1 `<script src>` dans `<head>` examinés
- lecture automatique : 0 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 0 observateurs ou écouteurs de défilement examinés
- chargement différé : 5 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 0 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : 1 carte(s) ou graphique(s) examiné(s)
- sessions : 1 configuration(s) `express-session` examinée(s)
- dossiers générés : 0 trouvé(s)
- poids estimé de views/index.ejs : 3,3 Mo de ressources locales, 2 requêtes dont 0 externes (0 domaine(s), poids non mesuré)
- poids estimé de views/partials/entete.ejs : 2,2 Ko de ressources locales, 6 requêtes dont 3 externes (2 domaine(s), poids non mesuré)
- poids estimé de views/partials/pied.ejs : 925 o de ressources locales, 2 requêtes dont 0 externes (0 domaine(s), poids non mesuré)
- poids estimé de views/trajet.ejs : 1,2 Ko de ressources locales, 2 requêtes dont 1 externes (1 domaine(s), poids non mesuré)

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
