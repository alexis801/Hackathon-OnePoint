# Rapport d'audit · audit-01-vitrine

- **Date** : 04/12/2026 16:26
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli:haiku`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**42 constats** (91 emplacements), dont **4 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 32 ont été confirmés par un agent LLM, 10 sont des mesures d'outil.

> Les risques de sécurité dominent : une clé API Brevo est écrite en dur dans le code côté client et l'accès à l'espace bénévoles peut être contourné depuis le navigateur (SEC-001, SEC-002), ce qui permet d'envoyer des courriels au nom du club et de consulter des données. Le rendu non échappé du paramètre de recherche et l'envoi en HTTP du formulaire de contact exposent aussi les visiteurs à une exécution de code malveillant et à l'interception de leurs données personnelles. Côté accessibilité, la navigation au clavier et la lecture par lecteurs d'écran sont bloquées sur des éléments essentiels, ce qui exclut une partie des utilisateurs. Enfin, des images très lourdes et des requêtes inutiles alourdissent chaque visite, avec un gaspillage de bande passante (GREEN-001). Commencez par révoquer la clé Brevo et corriger le contrôle d'accès, puis traitez le XSS et le passage en HTTPS.
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 0 | 12 | 4 | 16 |
| Sécurité | 2 | 3 | 4 | 9 |
| Green IT | 2 | 9 | 6 | 17 |
| **Total** | **4** | **24** | **14** | **42** |

## À corriger en priorité

1. [SEC-001](#sec-001--secret-en-dur-dans-le-code--critique) · Secret en dur dans le code · `js/config.js:5` · **critique** — Une clé API exposée dans un fichier public permet à n'importe qui d'envoyer des courriels et d'accéder au compte Brevo, il faut la révoquer immédiatement.
1. [SEC-002](#sec-002--contrôle-daccès-des-bénévoles-uniquement-côté-navigateur--critique) · Contrôle d'accès des bénévoles uniquement côté navigateur · `js/admin.js:6` · **critique** — Le contrôle d'accès des bénévoles se fait dans le navigateur, donc n'importe qui peut accéder à l'espace protégé en modifiant un drapeau local.
1. [GREEN-001](#green-001--images-et-médias-trop-lourds--critique) · Images et médias trop lourds · `img/galerie-1.png` · **critique** — Une image de 2,1 Mo sur une page de galerie alourdit fortement chaque visite et constitue le plus gros gaspillage mesuré.
1. [GREEN-002](#green-002--pages-au-delà-du-budget-de-poids-ou-de-requêtes--critique) · Pages au-delà du budget de poids ou de requêtes · `galerie.html` · **critique** — La page galerie dépasse largement le budget de poids avec près de 11 Mo de ressources, ce qui ralentit le chargement pour tous les visiteurs.
1. [SEC-004](#sec-004--rendu-html-non-échappé-dune-valeur-dynamique--majeure) · Rendu HTML non échappé d'une valeur dynamique · `js/main.js:27` · **majeure** — Une valeur de l'URL insérée dans innerHTML permet d'exécuter du JavaScript dans le navigateur d'un visiteur via un simple lien piégé.
1. [SEC-005](#sec-005--formulaire-de-contact-envoyé-en-http--majeure) · Formulaire de contact envoyé en HTTP · `contact.html:37` · **majeure** — Le nom, l'adresse e-mail et le message des visiteurs transitent en clair, et la page peut être altérée en transit.
1. [A11Y-004](#a11y-004--élément-cliquable-inutilisable-au-clavier--majeure) · Élément cliquable inutilisable au clavier · `index.html:19` · **majeure** — Le menu principal est inaccessible au clavier et aux lecteurs d'écran, ce qui bloque la navigation d'une partie des utilisateurs sur tout le site.
1. [SEC-003](#sec-003--dépendance-avec-une-vulnérabilité-connue--majeure) · Dépendance avec une vulnérabilité connue · `package.json:10` · **majeure** — jQuery 3.4.1 est touché par une faille XSS connue et sa mise à jour vers 3.5.0 ou plus récent est simple à faire.

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Champ de formulaire sans étiquette · majeure

**Emplacements** : `inscription.html:33`, `inscription.html:34`, `inscription.html:35`, `inscription.html:47`, `inscription.html:48` + 1 autres

**Problème** : Les champs « nom », « prénom » et « date de naissance » n'ont ni label associé ni aria-label, seulement un placeholder. Les lecteurs d'écran ne peuvent pas annoncer leur rôle, et le placeholder disparaît à la saisie, ce qui gêne aussi les utilisateurs voyants.

**Preuve** :

```html
inscription.html:33 : <input type="text" name="nom" placeholder="Nom" class="obligatoire">
inscription.html:34 : <input type="text" name="prenom" placeholder="Prénom" class="obligatoire">
inscription.html:35 : <input type="text" name="naissance" placeholder="Date de naissance (JJ/MM/AAAA)" class="obligatoire">
inscription.html:47 : <input type="email" name="email" placeholder="E-mail" class="obligatoire">
inscription.html:48 : <input type="tel" name="telephone" placeholder="Téléphone">
… + 1 autres
```

**Correction** : Ajouter un label visible pour chaque champ, par exemple <label for='nom'>Nom</label> avec <input id='nom' type='text' name='nom' class='obligatoire'>. Répéter pour prénom et naissance. Le placeholder peut rester comme indication complémentaire.

<sub>Référence : WCAG 1.3.1, 4.1.2 · RGAA 11.1 · Règle : `a11y.champ-sans-label` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-002 · Image sans alternative textuelle · majeure

**Emplacements** : `galerie.html:28`, `galerie.html:29`, `galerie.html:30`, `galerie.html:31`, `index.html:18`

**Problème** : Les quatre images de la galerie n'ont pas d'attribut alt, donc un lecteur d'écran annonce seulement le nom de fichier ou rien. Les visiteurs non voyants ne savent pas ce que montrent les photos des temps forts de la saison.

**Preuve** :

```html
galerie.html:28 : <img src="img/galerie-1.png">
galerie.html:29 : <img src="img/galerie-2.png">
galerie.html:30 : <img src="img/galerie-3.png">
galerie.html:31 : <img src="img/galerie-4.png">
index.html:18 : <a href="index.html"><img src="img/logo.png" class="logo"></a>
```

**Correction** : Ajouter un alt décrivant chaque photo, par exemple : <img src="img/galerie-1.png" alt="Remise des trophées du tournoi des familles">. Faire de même pour les trois autres images, en décrivant leur contenu réel.

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-003 · Contraste de texte insuffisant · majeure

**Emplacements** : `css/style.css:101`, `css/style.css:143`, `css/style.css:181`

**Problème** : Le texte blanc (#fff) sur le fond orange #f5a623 a un ratio de contraste d'environ 2,03:1, alors que le minimum WCAG/RGAA est de 4,5:1 pour du texte courant. Les utilisateurs malvoyants ou daltoniens peuvent avoir du mal à lire le libellé de ce bouton secondaire.

**Preuve** :

```css
css/style.css:101 : color: #fff;
css/style.css:143 : color: #aaa;
css/style.css:181 : color: #ccc;
```

**Correction** : Foncer le fond uniquement pour ce bouton, par exemple `background: #b35c00;` (ratio d'environ 4,7:1 avec le blanc), ou remplacer la couleur du texte par une couleur foncée sur fond orange. Vérifier le ratio avec un outil de contraste. Ne pas modifier `--orange` s'il sert ailleurs.

<sub>Référence : WCAG 1.4.3 · RGAA 3.2 · Règle : `a11y.contraste` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-004 · Élément cliquable inutilisable au clavier · majeure

**Emplacements** : `index.html:19`, `index.html:50`, `index.html:52`

**Problème** : Le bouton burger est un <div> avec onclick, sans rôle, sans tabindex et sans gestion du clavier : il est impossible d'ouvrir le menu de navigation principal au clavier ou avec un lecteur d'écran. Le menu de navigation devient donc inaccessible aux utilisateurs qui ne peuvent pas utiliser la souris.

**Preuve** :

```html
index.html:19 : <div class="burger" onclick="basculerMenu()">☰</div>
index.html:50 : <div class="fleche gauche" onclick="carrouselPrecedent()">‹</div>
index.html:52 : <div class="fleche droite" onclick="carrouselSuivant()">›</div>
```

**Correction** : Remplacer le <div> par un vrai bouton : <button class="burger" type="button" onclick="basculerMenu()" aria-label="Menu" aria-controls="menu" aria-expanded="false">☰</button>, et mettre à jour aria-expanded dans basculerMenu(). Le texte « ☰ » seul n'est pas un nom accessible fiable, d'où l'aria-label.

<sub>Référence : WCAG 2.1.1 · RGAA 7.3 · Règle : `a11y.clic-sans-clavier` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-005 · Scores mis à jour automatiquement non annoncés · majeure

**Emplacements** : `index.html:69`, `inscription.html:62`, `index.html:47`

**Problème** : Les scores en direct se mettent à jour seuls sans zone aria-live, ce qui rend l'information inaccessible aux lecteurs d'écran. Si la mise à jour est fréquente, il faut aussi offrir un moyen de la suspendre.

**Preuve** :

```html
index.html:69 : <p id="scores-direct" class="scores"></p>
inscription.html:62 : <p id="message-formulaire"></p>
index.html:47 : <p id="resultat-recherche"></p>
```

**Correction** : Ajouter aria-live="polite" (avec un débit raisonnable) et prévoir un bouton pour arrêter les mises à jour.

<sub>Règle : `a11y.live-absent` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-006 · Iframe de carte sans titre accessible · majeure

**Emplacement** : `contact.html:32`

**Problème** : L'iframe Google Maps n'a pas d'attribut title. Un lecteur d'écran ne peut pas annoncer son contenu ni sa fonction.

**Preuve** :

```html
<iframe class="carte"
```

**Correction** : Ajouter title="Plan d'accès au gymnase, Montreuil" sur l'iframe.

<sub>Règle : `a11y.iframe-sans-titre` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-007 · Indicateur de focus supprimé · majeure

**Emplacement** : `css/style.css:15`

**Problème** : La règle globale `*:focus { outline: none; }` supprime l'indicateur de focus du clavier sur tous les éléments, et aucun style de remplacement n'est défini dans le fichier. Un utilisateur clavier ne voit plus où se trouve le focus, ce qui rend la navigation difficile voire impossible.

**Preuve** :

```css
outline: none;
```

**Correction** : Supprimer la règle `outline: none` ou la remplacer par un indicateur visible, par exemple : `*:focus-visible { outline: 3px solid #005fcc; outline-offset: 2px; }`.

<sub>Référence : WCAG 2.4.7 · RGAA 10.7 · Règle : `a11y.focus-masque` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-008 · Zoom bloqué sur mobile · majeure

**Emplacement** : `index.html:5`

**Problème** : Zoom bloqué sur mobile (viewport : width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no).

**Preuve** :

```html
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
```

**Correction** : Retirer user-scalable=no et maximum-scale : l'utilisateur doit pouvoir agrandir jusqu'à 200 %.

<sub>Référence : WCAG 1.4.4 · RGAA 10.4 · Règle : `a11y.zoom-bloque` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

### A11Y-009 · Lien sans intitulé accessible · majeure

**Emplacement** : `index.html:18`

**Problème** : Le lien vers l'accueil ne contient que l'image du logo, et cette image n'a pas d'attribut alt. Un lecteur d'écran annoncera donc un lien sans nom, et l'utilisateur ne saura pas où il mène. Le lien « Accueil » du menu reste accessible, ce qui limite l'impact.

**Preuve** :

```html
<a href="index.html"><img src="img/logo.png" class="logo"></a>
```

**Correction** : Ajouter un alt décrivant la destination sur l'image, car c'est elle qui fournit l'intitulé : `<a href="index.html"><img src="img/logo.png" alt="Retour à l'accueil" class="logo"></a>`. Ne pas ajouter aria-hidden à cette image, car elle porte le nom du lien.

<sub>Référence : WCAG 2.4.4, 4.1.2 · RGAA 6.2 · Règle : `a11y.lien-vide` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-010 · Vidéo en lecture automatique en boucle sans moyen d'arrêt · majeure

**Emplacement** : `index.html:31`

**Problème** : La vidéo démarre seule, tourne en boucle et n'a ni contrôle visible ni attribut controls. Un contenu animé qui dure plus de 5 secondes doit pouvoir être mis en pause (WCAG 2.2.2). Une vidéo sans piste de contrôle ne permet pas non plus d'arrêter le mouvement au clavier.

**Preuve** :

```html
<video src="https://media.club-tilleuls.example/video/presentation-saison-4k.mp4" autoplay loop muted playsinline></video>
```

**Correction** : Ajouter controls (ou un bouton pause accessible au clavier) et ne pas lancer la lecture en boucle sans contrôle ; retirer autoplay ou le limiter à la vidéo courte de moins de 5 s.

<sub>Règle : `a11y.media-sans-controle` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-011 · Langue de la page déclarée en anglais · majeure

**Emplacement** : `inscription.html:2`

**Problème** : La page est entièrement en français, mais l'attribut lang annonce l'anglais. Les lecteurs d'écran peuvent prononcer le contenu avec une mauvaise voix et les traductions automatiques sont faussées.

**Preuve** :

```html
<html lang="en">
```

**Correction** : Remplacer par <html lang="fr">.

<sub>Règle : `a11y.lang-incorrect` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-012 · Champs obligatoires signalés uniquement par la couleur · majeure

**Emplacement** : `inscription.html:28`

**Problème** : L'obligation est indiquée seulement par la couleur rouge (bordure .obligatoire). Les champs n'ont ni required ni aria-required, et le texte ne donne pas de repère non chromatique. Ce n'est pas perceptible pour les daltoniens ni pour les lecteurs d'écran.

**Preuve** :

```html
<p>Les champs en <span class="rouge">rouge</span> sont obligatoires.</p>
```

**Correction** : Écrire « (obligatoire) » ou « * » dans le texte, ajouter required ou aria-required="true" sur chaque champ concerné.

<sub>Règle : `a11y.info-couleur-seule` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-013 · Hiérarchie de titres incohérente · mineure

**Emplacements** : `index.html:40`, `index.html:57`, `index.html:74`

**Problème** : La page contient deux balises <h1> (« Bougez avec le COT » et « Actualités du club »), ce qui brouille la structure du document pour les lecteurs d'écran et la navigation par titres. L'impact reste limité, car la hiérarchie reste compréhensible et le contenu accessible.

**Preuve** :

```html
index.html:40 : <h1>Actualités du club</h1>
index.html:57 : <h3>Prochains matchs</h3>
index.html:74 : <h5>Basket</h5>
```

**Correction** : Garder un seul <h1> pour le sujet principal de la page et passer l'autre en <h2>. Par exemple, ligne 40 : <h2>Actualités du club</h2>. Si « Actualités » est le sujet de la page, c'est le titre à conserver en <h1> et le titre de la bannière doit devenir un <h2> ou un élément sans rôle de titre.

<sub>Référence : WCAG 1.3.1, 2.4.6 · RGAA 9.1 · Règle : `a11y.titres` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-014 · Lien ouvrant une nouvelle fenêtre sans avertissement · mineure

**Emplacement** : `galerie.html:38`

**Problème** : Le lien ouvre un nouvel onglet sans que l'utilisateur en soit averti, ce qui désoriente surtout les utilisateurs de lecteur d'écran et de navigation au clavier.

**Preuve** :

```html
<a href="https://www.facebook.com/" target="_blank">Toutes les photos sur notre page Facebook</a>
```

**Correction** : Ajouter « (nouvelle fenêtre) » au texte du lien ou un title explicite, et ne pas utiliser target="_blank" sans besoin.

<sub>Règle : `a11y.nouvelle-fenetre-sans-avertissement` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-015 · Langue de la page non déclarée · mineure

**Emplacement** : `index.html:2`

**Problème** : Langue de la page non déclarée (<html> sans attribut lang).

**Preuve** :

```html
<html>
```

**Correction** : Déclarer la langue principale : <html lang="fr">.

<sub>Référence : WCAG 3.1.1 · RGAA 8.3 · Règle : `a11y.lang-manquant` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

### A11Y-016 · Tableau de données sans cellules d'en-tête · mineure

**Emplacement** : `index.html:60`

**Problème** : Le tableau des prochains matchs utilise des <td> en gras pour les en-têtes au lieu de <th>, sans caption ni scope. Les lecteurs d'écran ne peuvent pas associer chaque cellule à son en-tête.

**Preuve** :

```html
<td><b>Date</b></td>
```

**Correction** : Utiliser <th scope="col"> pour la ligne d'en-têtes et ajouter une <caption> ou un titre associé à la table.

<sub>Règle : `a11y.tableau-sans-entete` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Sécurité

### SEC-001 · Secret en dur dans le code · critique

**Emplacements** : `js/config.js:5`, `contact.html:33`, `js/config.js:4`

**Problème** : La clé API Brevo est écrite en dur dans js/config.js, un fichier JavaScript côté client que tout visiteur peut lire dans le navigateur. N'importe qui peut la récupérer et envoyer des courriels ou consulter le compte Brevo au nom du club.

**Preuve** :

```js
js/config.js:5 : brevoApiKey: "xkey****",
contact.html:33 : src="https://www.google.com/maps/embed/v1/place?key=AIza****&q=Montreuil"
js/config.js:4 : googleMapsKey: "AIza****",
```

**Correction** : Révoquer la clé dans Brevo et en générer une nouvelle. Retirer brevoApiKey de config.js et appeler l'API Brevo depuis le serveur, en lisant la clé via process.env.BREVO_API_KEY. Si le dépôt Git contient l'ancienne valeur, purger l'historique avec git filter-repo.

<sub>Référence : OWASP A02 / A07, CWE-798 · Règle : `sec.secret-en-dur` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-002 · Contrôle d'accès des bénévoles uniquement côté navigateur · critique

**Emplacement** : `js/admin.js:6`

**Problème** : L'accès à l'espace bénévoles repose sur une comparaison faite dans le navigateur, avec un drapeau stocké dans localStorage (lignes 7 et 14-16). Le mot de passe est lisible dans js/config.js, et n'importe qui peut définir localStorage « benevole » à « oui » pour afficher le tableau de bord. Si les exports (inscriptions.csv, certificats.zip) ne sont pas protégés côté serveur, les données personnelles et les certificats médicaux sont accessibles sans authentification.

**Preuve** :

```js
if (saisie === CONFIG.motDePasseBenevoles) {
```

**Correction** : Faire vérifier l'identité côté serveur (session ou jeton signé, mot de passe haché, limitation des essais) et contrôler l'accès aux endpoints /export/ côté API. Supprimer le contrôle client qui ne sert qu'à l'affichage.

<sub>Règle : `sec.auth-cote-client` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-003 · Dépendance avec une vulnérabilité connue · majeure

**Emplacements** : `package.json:10`, `package.json:11`, `package.json:12`

**Problème** : La dépendance jquery est figée en 3.4.1, version touchée par CVE-2020-11022 (XSS via htmlPrefilter, corrigée en 3.5.0). Comme jquery est une dépendance de production côté navigateur, une donnée non fiable insérée dans le DOM par des méthodes jQuery peut conduire à l'exécution de script.

**Preuve** :

```json
package.json:10 : "jquery": "3.4.1",
package.json:11 : "lodash": "4.17.15",
package.json:12 : "moment": "2.29.1"
```

**Correction** : Mettre à jour jquery vers 3.5.0 au minimum, idéalement 3.7.1 ou plus récente : `"jquery": "3.7.1"`. Relancer ensuite les tests et vérifier les pages qui insèrent du HTML provenant de données externes.

<sub>Référence : OWASP A06, CVE-2020-11022 · Règle : `sec.dependance-vulnerable` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-004 · Rendu HTML non échappé d'une valeur dynamique · majeure

**Emplacements** : `js/main.js:27`, `js/main.js:69`

**Problème** : La valeur `q` vient du paramètre d'URL `?q=` (entrée utilisateur via `location.search`) et est concaténée dans `innerHTML` sans échappement. Un lien du type `?q=<img src=x onerror=...>` exécute du JavaScript dans le navigateur de la victime (XSS réfléchi).

**Preuve** :

```js
js/main.js:27 : document.getElementById("resultat-recherche").innerHTML =
js/main.js:69 : "<p>" + a.titre + " — " + formaterDate(a.date) + "</p>"
```

**Correction** : Construire le contenu sans HTML : `zone.textContent = trouvees.length + " résultat(s) pour ";` puis créer un `<strong>` avec `document.createElement("strong")`, lui affecter `strong.textContent = q` et l'ajouter à la zone avec `appendChild`.

<sub>Référence : OWASP A03, CWE-79 · Règle : `sec.xss` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-005 · Formulaire de contact envoyé en HTTP · majeure

**Emplacement** : `contact.html:37`

**Problème** : Le nom, l'adresse e-mail et le message du formulaire de contact partent en HTTP clair. La page elle-même est servie en HTTP par nginx (listen 80), donc une page modifiée en transit peut aussi rediriger la saisie.

**Preuve** :

```html
<form id="form-contact" action="http://api.club-tilleuls.example/contact" method="post">
```

**Correction** : Passer l'action en https:// et servir le site entier en HTTPS.

<sub>Règle : `sec.transport-non-chiffre` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-006 · Script tiers chargé sans intégrité (SRI) · mineure

**Emplacement** : `index.html:11`

**Problème** : jQuery est chargé depuis un CDN sans attribut integrity. Si le CDN ou le fichier est compromis, du code arbitraire s'exécute sur la page d'accueil et les pages qui chargent le script.

**Preuve** :

```html
<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.js"></script>
```

**Correction** : Ajouter integrity="sha384-..." et crossorigin="anonymous" pour chaque script et feuille de style CDN, ou héberger les bibliothèques localement.

<sub>Règle : `sec.sri-absent` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-007 · Données de santé et d'identité écrites dans la console · mineure

**Emplacement** : `js/inscription.js:23`

**Problème** : Toutes les données du formulaire sont journalisées, y compris les allergies et traitements, le téléphone, l'adresse et la date de naissance. Ces informations restent accessibles aux scripts tiers et aux personnes ayant accès au poste ou à des extensions de navigateur.

**Preuve** :

```js
console.log("Inscription :", Object.fromEntries(donnees));
```

**Correction** : Supprimer ce console.log ou ne journaliser que des informations non personnelles.

<sub>Règle : `sec.donnees-sensibles-log` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-008 · Listage automatique des répertoires activé · mineure

**Emplacement** : `nginx.conf:9`

**Problème** : nginx affiche le contenu des répertoires sans fichier index. Tout fichier présent sous la racine du site (sauvegardes, fichiers de configuration, anciens exports) devient découvrable sans lien.

**Preuve** :

```
autoindex on;
```

**Correction** : Supprimer autoindex on ou le passer à off, et retirer server_tokens on pour éviter d'exposer la version de nginx.

<sub>Règle : `sec.listing-repertoire` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-009 · CORS ouvert à toutes les origines · mineure

**Emplacement** : `nginx.conf:12`

**Problème** : Nginx renvoie `Access-Control-Allow-Origin: *` sur tout le site, donc n'importe quelle origine peut lire les réponses via le navigateur. Sans credentials, l'impact reste faible si le contenu est réellement public, mais la directive ouvre l'accès à toutes les origines sans que cela soit justifié.

**Preuve** :

```
        add_header Access-Control-Allow-Origin *;
```

**Correction** : Si le site n'a pas besoin d'être lu par d'autres domaines, supprimer cette ligne. Sinon, restreindre à l'origine attendue : `add_header Access-Control-Allow-Origin "https://app.exemple.fr" always;`.

<sub>Référence : OWASP A05, CWE-942 · Règle : `sec.cors-ouvert` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

## Green IT

### GREEN-001 · Images et médias trop lourds · critique

**Emplacements** : `img/galerie-1.png`, `img/galerie-2.png`, `img/galerie-3.png`, `img/galerie-4.png`, `img/logo.png`

**Problème** : Images et médias trop lourds (2,1 Mo, PNG, 1200×900 px).

**Preuve** :

```
img/galerie-1.png : 2,1 Mo, PNG, 1200×900 px
img/galerie-2.png : 2,8 Mo, PNG, 1200×900 px
img/galerie-3.png : 2,8 Mo, PNG, 1200×900 px
img/galerie-4.png : 2,4 Mo, PNG, 1200×900 px
img/logo.png : 857,9 Ko, PNG, 800×800 px
```

**Correction** : Redimensionner l'image à sa taille d'affichage (×2 au plus pour les écrans haute densité), la convertir en WebP ou AVIF et la compresser (qualité 75-80) : gain typique de 70 à 90 %.

<sub>Référence : RGESN 5.2 · Règle : `green.image-lourde` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-002 · Pages au-delà du budget de poids ou de requêtes · critique

**Emplacement** : `galerie.html`

**Problème** : Pages au-delà du budget de poids ou de requêtes (galerie.html : 10,9 Mo de ressources locales, 9 requêtes dont 1 externes (1 domaine(s), poids non mesuré) ; plus lourdes : img/galerie-2.png (2,8 Mo), img/galerie-3.png (2,8 Mo), img/galerie-4.png (2,4 Mo)).

**Preuve** :

```html
galerie.html : 10,9 Mo de ressources locales, 9 requêtes dont 1 externes (1 domaine(s), poids non mesuré) ; plus lourdes : img/galerie-2.png (2,8 Mo), img/galerie-3.png (2,8 Mo), img/galerie-4.png (2,4 Mo)
```

**Correction** : Fixer un budget par écran (par exemple 1 Mo et 40 requêtes, cf. EcoIndex) et le tenir : optimiser les images les plus lourdes, retirer les bibliothèques et services tiers non indispensables.

<sub>Référence : RGESN 6.1 · Règle : `green.poids-page` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-003 · Bibliothèques lourdes pour quelques usages · majeure

**Emplacements** : `package.json:10`, `index.html:13`, `index.html:14`, `index.html:11`, `inscription.html:11` + 1 autres

**Problème** : jQuery 3.4.1 (environ 90 Ko minifié) est livré pour seulement 6 appels répartis sur 3 lignes de js/inscription.js. Chaque visite de la page d'inscription télécharge donc une bibliothèque lourde pour un usage très limité.

**Preuve** :

```json
package.json:10 : "jquery": "3.4.1",
index.html:13 : <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.js"></script>
index.html:14 : <script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment-with-locales.js"></script>
index.html:11 : <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.js"></script>
inscription.html:11 : <script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment-with-locales.js"></script>
… + 1 autres
```

**Correction** : Remplacer les appels jQuery par document.querySelector, classList, addEventListener et fetch, puis retirer "jquery" de dependencies pour économiser environ 90 Ko par chargement. Si jQuery reste nécessaire ailleurs, le charger seulement sur les pages qui l'utilisent.

<sub>Référence : RGESN 3.1 · Règle : `green.dependance-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-004 · Format d'image inadapté au contenu · majeure

**Emplacements** : `img/galerie-1.png`, `img/galerie-2.png`, `img/galerie-3.png`, `img/galerie-4.png`, `img/logo.png`

**Problème** : Format d'image inadapté au contenu (PNG RGB sans transparence (photo probable), 1200×900 px, 2,1 Mo).

**Preuve** :

```
img/galerie-1.png : PNG RGB sans transparence (photo probable), 1200×900 px, 2,1 Mo
img/galerie-2.png : PNG RGB sans transparence (photo probable), 1200×900 px, 2,8 Mo
img/galerie-3.png : PNG RGB sans transparence (photo probable), 1200×900 px, 2,8 Mo
img/galerie-4.png : PNG RGB sans transparence (photo probable), 1200×900 px, 2,4 Mo
img/logo.png : PNG RGB sans transparence (photo probable), 800×800 px, 857,9 Ko
```

**Correction** : Pour une photo, utiliser WebP ou AVIF (ou JPEG à défaut) : le PNG est sans perte et pèse souvent 3 à 5 fois plus. Garder le PNG pour les logos et images avec transparence.

<sub>Référence : RGESN 5.1 · Règle : `green.format-image` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-005 · Trop de polices de caractères téléchargées · majeure

**Emplacements** : `contact.html:7`, `galerie.html:7`, `index.html:8`, `inscription.html:7`

**Problème** : Trop de polices de caractères téléchargées (4 familles Google Fonts (Montserrat, Open Sans, Bebas Neue, Pacifico), 17 graisses demandées).

**Preuve** :

```html
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Montserrat:wght@100..900&family=Open+Sans:wght@300..800&family=Bebas+Neue&family=Pacifico&display=swap">
```

**Correction** : Se limiter à 1 ou 2 familles et aux graisses réellement utilisées (400 et 700 en général), préférer les polices système (`font-family: system-ui, sans-serif`) ou auto-héberger en WOFF2 avec `font-display: swap`.

<sub>Référence : RGESN 4.8 · Règle : `green.polices` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-006 · Dépendances déclarées mais jamais importées · majeure

**Emplacements** : `package.json:11`, `package.json:12`, `package.json:9`

**Problème** : Dépendances déclarées mais jamais importées (`lodash` n'est importé dans aucun fichier du dépôt).

**Preuve** :

```json
package.json:11 : "lodash": "4.17.15",
package.json:12 : "moment": "2.29.1"
package.json:9 : "bootstrap": "3.3.7",
```

**Correction** : Retirer `lodash` de `dependencies` (`npm uninstall lodash`) : il alourdit l'installation, les images Docker et, côté navigateur, potentiellement le bundle.

<sub>Référence : RGESN 6.5 · Règle : `green.dependance-inutilisee` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-007 · Services tiers chargés sans action de l'utilisateur · majeure

**Emplacement** : `contact.html:32`

**Problème** : L'iframe Google Maps est chargée à chaque ouverture de la page contact, sans action de l'utilisateur. Elle transfère des ressources lourdes et des cookies de suivi vers Google, alors qu'une seule carte est affichée. Le fichier est en production et le signalement est confirmé par le scanner.

**Preuve** :

```html
<iframe class="carte"
```

**Correction** : Remplacer l'iframe par une façade légère : une image statique de la carte avec un bouton « Afficher la carte », qui ne crée l'iframe qu'au clic. À défaut, ajouter au minimum `loading="lazy"` à l'iframe pour différer son chargement sous la ligne de flottaison.

<sub>Référence : RGESN 4.4 · Règle : `green.service-tiers` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-008 · Requêtes réseau ou base de données dans une boucle (N+1) · majeure

**Emplacement** : `js/main.js:33`

**Problème** : Le même point d'API `/actualites` est appelé une fois par catégorie, et chaque appel télécharge la liste complète pour ne garder ensuite qu'une partie des articles. Le réseau et le temps de chargement sont gaspillés à chaque ouverture de la page, en proportion du nombre de catégories.

**Preuve** :

```js
var promesses = CONFIG.categories.map(function (categorie) {
```

**Correction** : Faire un seul `fetch(CONFIG.apiUrl + "/actualites")`, puis regrouper par catégorie côté client, par exemple : `return fetch(CONFIG.apiUrl + "/actualites").then(r => r.json()).then(toutes => CONFIG.categories.map(c => toutes.filter(a => a.categorie === c)));`. Si l'API le permet, filtrer aussi côté serveur (`/actualites?categorie=...`) pour réduire le volume transféré.

<sub>Référence : GreenIT 115 BP · Règle : `green.requete-boucle` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-009 · Interrogation périodique du serveur (polling) · majeure

**Emplacement** : `js/main.js:105`

**Problème** : Un setInterval relance rafraichirScores à intervalle fixe, même si les scores n'ont pas changé ni que l'onglet est caché, ce qui génère des requêtes réseau répétées inutiles à chaque visite de la page. Le gaspillage est réel, mais limité à une page visitée et non à plusieurs Mo.

**Preuve** :

```js
setInterval(rafraichirScores, CONFIG.rafraichissementScores);
```

**Correction** : Suspendre le polling quand l'onglet est caché et espacer l'intervalle, par exemple : `document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') rafraichirScores(); });` et remplacer l'intervalle de CONFIG.rafraichissementScores par au moins 60000 ms, ou passer à un mécanisme poussé par le serveur (SSE/WebSocket).

<sub>Référence : GreenIT 115 BP · Règle : `green.polling` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-010 · Réponses du serveur envoyées sans compression · majeure

**Emplacement** : `nginx.conf:1`

**Problème** : Le bloc server sert un site statique (HTML, CSS, JavaScript) sans compression : nginx envoie les fichiers texte non compressés, ce qui alourdit chaque visite et consomme de la bande passante inutilement. Le contexte ne montre aucun proxy ni option de compression ailleurs.

**Preuve** :

```
server {
```

**Correction** : Ajouter dans le bloc http (ou dans ce server) : `gzip on; gzip_vary on; gzip_min_length 1024; gzip_types text/css application/javascript application/json image/svg+xml;`. Vérifier avec `nginx -t` puis `curl -H 'Accept-Encoding: gzip' -I https://…` pour confirmer l'en-tête `Content-Encoding: gzip`. Brotli reste une option complémentaire si le module est disponible.

<sub>Référence : RGESN 6.3 · Règle : `green.compression-absente` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-011 · Images du dossier /img/ interdites de cache · majeure

**Emplacement** : `nginx.conf:17`

**Problème** : La directive no-store interdit au navigateur de conserver les images. Elles sont donc retéléchargées à chaque visite, alors que les visuels d'un club changent rarement. Cela multiplie les transferts réseau inutiles pour les mêmes octets.

**Preuve** :

```
add_header Cache-Control "no-store";
```

**Correction** : Remplacer par un cache long et immuable, par exemple add_header Cache-Control "public, max-age=31536000, immutable"; et renommer les fichiers lors de leur modification pour invalider le cache.

<sub>Règle : `green.cache-no-store` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-012 · Scripts bloquants dans l'en-tête de la page · mineure

**Emplacements** : `index.html:11`, `index.html:12`, `index.html:13`, `index.html:14`, `inscription.html:10` + 1 autres

**Problème** : Scripts bloquants dans l'en-tête de la page (`<script src>` dans `<head>` sans `defer` ni `async`).

**Preuve** :

```html
index.html:11 : <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.js"></script>
index.html:12 : <script src="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/3.3.7/js/bootstrap.js"></script>
index.html:13 : <script src="https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.js"></script>
index.html:14 : <script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment-with-locales.js"></script>
inscription.html:10 : <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.js"></script>
… + 1 autres
```

**Correction** : Ajouter `defer` aux scripts de l'en-tête (ou les placer en fin de `<body>`) : la page s'affiche sans attendre leur téléchargement.

<sub>Référence : GreenIT 115 BP · Règle : `green.script-bloquant` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-013 · Images et iframes chargées même si elles ne sont pas affichées · mineure

**Emplacements** : `contact.html:32`, `galerie.html:28`, `galerie.html:29`, `galerie.html:30`, `galerie.html:31`

**Problème** : Images et iframes chargées même si elles ne sont pas affichées (`<iframe>` sans `loading="lazy"`).

**Preuve** :

```html
contact.html:32 : <iframe class="carte"
galerie.html:28 : <img src="img/galerie-1.png">
galerie.html:29 : <img src="img/galerie-2.png">
galerie.html:30 : <img src="img/galerie-3.png">
galerie.html:31 : <img src="img/galerie-4.png">
```

**Correction** : Ajouter `loading="lazy"` (et `width`/`height` pour éviter les décalages) aux images et iframes situées sous la ligne de flottaison : elles ne seront téléchargées que si l'utilisateur défile jusqu'à elles.

<sub>Référence : RGESN 6.5 · Règle : `green.lazy-loading` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-014 · Médias lus automatiquement · mineure

**Emplacement** : `index.html:31`

**Problème** : Médias lus automatiquement (`<video autoplay>` (vidéo d'arrière-plan muette en boucle)).

**Preuve** :

```html
<video src="https://media.club-tilleuls.example/video/presentation-saison-4k.mp4" autoplay loop muted playsinline></video>
```

**Correction** : Retirer `autoplay` : afficher une image de prévisualisation (`poster`) et laisser l'utilisateur lancer la lecture, avec `preload="none"`.

<sub>Référence : RGESN 4.1 · Règle : `green.lecture-auto` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-015 · Script de carrousel chargé mais jamais utilisé · mineure

**Emplacement** : `index.html:97`

**Problème** : Le fichier js/ancien-carrousel.js est téléchargé et exécuté à chaque chargement de l'accueil, mais rien ne l'utilise : js/main.js n'appelle jamais CarrouselEquipes.demarrer ni arreter, et aucun autre script n'y fait référence. Le carrousel réellement utilisé est afficherCarrousel dans js/main.js.

**Preuve** :

```html
<script src="js/ancien-carrousel.js"></script>
```

**Correction** : Supprimer la balise script de index.html et, si le code n'est plus nécessaire, le fichier js/ancien-carrousel.js.

<sub>Règle : `green.code-mort-charge` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-016 · Écouteurs d'événements fréquents sans limitation · mineure

**Emplacement** : `js/main.js:96`

**Problème** : Le gestionnaire `scroll` parcourt toutes les cartes `.section-carte` et appelle `getBoundingClientRect()` sur chacune à chaque événement de défilement, qui se déclenche plusieurs dizaines de fois par seconde. Chaque lecture de géométrie suivie d'une écriture de style force un recalcul de mise en page, ce qui consomme du CPU et de la batterie, surtout sur mobile.

**Preuve** :

```js
window.addEventListener("scroll", function () {
```

**Correction** : Regrouper le travail dans un `requestAnimationFrame` (une seule exécution par frame) ou utiliser un `IntersectionObserver` sur `.section-carte` pour ne traiter que les changements de visibilité. Par exemple : `var ticking = false; window.addEventListener("scroll", function () { if (!ticking) { ticking = true; requestAnimationFrame(function () { /* boucle existante */ ticking = false; }); } }, { passive: true });`

<sub>Référence : GreenIT 115 BP · Règle : `green.ecouteur-couteux` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-017 · Aucun en-tête de cache pour les ressources statiques · mineure

**Emplacement** : `nginx.conf:11`

**Problème** : Le bloc location / ne définit aucune durée de cache (expires ou Cache-Control) pour les fichiers statiques (CSS, JS, HTML). Ces ressources, qui changent peu, sont retéléchargées à chaque chargement de page.

**Preuve** :

```
location / {
```

**Correction** : Ajouter dans ce bloc une directive expires adaptée aux types de fichiers statiques, par exemple location ~* \.(css|js)$ { expires 30d; }, en gardant un cache court pour le HTML.

<sub>Règle : `green.cache-statique-absent` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 16 fichiers texte, 5 assets, 0 dossiers générés, 1 manifestes
- **Modèle** : `claude-cli:haiku`
- **Candidats** : 73 (dont 34 mesures certaines, non soumises au juge)
- **Appels au modèle** : 55 (+ 0 réponses en cache, 1 échecs)
- **Faux positifs écartés par le juge** : 0
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 1
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 1, doublons supprimés : 5
- **Durée** : 160 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (5 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (5 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (5 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (5 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (5 gabarits)
- liens et boutons sans intitulé accessible (5 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (1 feuilles de style)
- outline supprimé sans style de focus de remplacement (1 feuilles de style)

Limites :

- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 21 fichiers examinés
- .env couvert par le .gitignore racine : sans objet (le projet n'utilise pas .env)
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 12 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 10 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 10 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 5 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 5 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 11 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 5 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 0 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 0 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 5 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 5 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 5 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 5 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur
- npm audit absent ou sans package-lock.json : repli sur une liste de versions connues

### Vérifications · Green IT

- poids des images, vidéos et sons : 6 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (5 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (8 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 4 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache côté serveur : 1 serveur(s) Express, Fastify, Flask ou nginx
- polling : 2 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 0 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 5 boucles examinées (JS, Python)
- lectures en base sans limite : 0 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 4 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (2 domaine(s) distinct(s))
- scripts bloquants : 6 `<script src>` dans `<head>` examinés
- lecture automatique : 1 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 1 observateurs ou écouteurs de défilement examinés
- chargement différé : 10 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 1 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : 0 carte(s) ou graphique(s) examiné(s)
- sessions : 0 configuration(s) `express-session` examinée(s)
- dossiers générés : 0 trouvé(s)
- poids estimé de admin.html : 5,1 Ko de ressources locales, 4 requêtes dont 0 externes (0 domaine(s), poids non mesuré)
- poids estimé de contact.html : 863,1 Ko de ressources locales, 5 requêtes dont 2 externes (2 domaine(s), poids non mesuré)
- poids estimé de galerie.html : 10,9 Mo de ressources locales, 9 requêtes dont 1 externes (1 domaine(s), poids non mesuré)
- poids estimé de index.html : 869,6 Ko de ressources locales, 13 requêtes dont 7 externes (3 domaine(s), poids non mesuré)
- poids estimé de inscription.html : 865,7 Ko de ressources locales, 9 requêtes dont 4 externes (2 domaine(s), poids non mesuré)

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
