# Rapport d'audit · audit-00-echauffement

- **Date** : 04/12/2026 16:23
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli:haiku`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**22 constats** (25 emplacements), dont **4 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 13 ont été confirmés par un agent LLM, 9 sont des mesures d'outil.

> Les risques dominants sont la fuite de données et le détournement de services : une clé d'API Google est écrite en clair dans le code (SEC-001), et un paramètre d'URL est injecté sans échappement dans la page, ce qui permet d'exécuter du script malveillant (SEC-002). Le poids du site, dont une image de 3,8 Mo et une requête envoyée chaque seconde, gaspille de la bande passante et des ressources serveur (GREEN-001). Le bouton de commande et le champ e-mail ne sont pas utilisables au clavier ou avec un lecteur d'écran, ce qui exclut une partie des visiteurs. Commencez par révoquer et déplacer la clé, corriger l'injection HTML, puis rendre le parcours de commande accessible.
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 0 | 5 | 4 | 9 |
| Sécurité | 1 | 1 | 1 | 3 |
| Green IT | 3 | 4 | 3 | 10 |
| **Total** | **4** | **10** | **8** | **22** |

## À corriger en priorité

1. [SEC-001](#sec-001--clé-dapi-google-en-dur--critique) · Clé d'API Google en dur · `script.js:1` · **critique** — Une clé d'API en clair peut être copiée par n'importe qui et utilisée à vos frais ou pour accéder à des services Google.
1. [GREEN-001](#green-001--images-et-médias-trop-lourds--critique) · Images et médias trop lourds · `img/devanture.png` · **critique** — Une image de 3,8 Mo est chargée à chaque visite et ralentit fortement l'affichage, surtout sur mobile et connexion lente.
1. [GREEN-002](#green-002--pages-au-delà-du-budget-de-poids-ou-de-requêtes--critique) · Pages au-delà du budget de poids ou de requêtes · `index.html` · **critique** — La page dépasse largement le poids de ressources attendu, ce qui pénalise chaque visite et la consommation réseau.
1. [GREEN-003](#green-003--interrogation-périodique-du-serveur-polling--critique) · Interrogation périodique du serveur (polling) · `script.js:59` · **critique** — Une requête toutes les secondes génère une charge serveur continue et inutile tant que le statut ne change pas.
1. [SEC-002](#sec-002--rendu-html-non-échappé-dune-valeur-dynamique--majeure) · Rendu HTML non échappé d'une valeur dynamique · `script.js:13` · **majeure** — Un lien piégé peut exécuter du script dans le navigateur des visiteurs, ce qui permet de voler des sessions ou des données saisies.
1. [A11Y-003](#a11y-003--élément-cliquable-inutilisable-au-clavier--majeure) · Élément cliquable inutilisable au clavier · `index.html:40` · **majeure** — Le bouton Commander n'est ni focusable ni activable au clavier, donc les visiteurs qui ne peuvent pas utiliser la souris ne peuvent pas commander.
1. [A11Y-004](#a11y-004--champ-de-formulaire-sans-étiquette--majeure) · Champ de formulaire sans étiquette · `index.html:49` · **majeure** — Le champ e-mail sans étiquette est annoncé sans nom par les lecteurs d'écran, ce qui empêche de comprendre et de remplir le formulaire.
1. [A11Y-005](#a11y-005--indicateur-de-focus-supprimé--majeure) · Indicateur de focus supprimé · `style.css:64` · **majeure** — Sans indicateur de focus, un utilisateur clavier ne voit pas où il se trouve dans les formulaires ni sur les boutons.

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Contraste de texte insuffisant · majeure

**Emplacements** : `style.css:28`, `style.css:78`

**Problème** : Le slogan est en #c9bfb3 sur #fffaf2, soit un ratio d'environ 1,74:1 (je l'ai recalculé, le chiffre de l'outil est juste). Ce texte courant, en italique, est très difficile à lire pour les personnes malvoyantes ou en faible luminosité, et il échoue même le seuil de 3:1 réservé aux grands textes.

**Preuve** :

```css
style.css:28 : color: #c9bfb3;
style.css:78 : color: #d8d0c6;
```

**Correction** : Foncer la couleur du texte, par exemple `color: #5c5249;` (ratio d'environ 7,3:1 sur #fffaf2). Vérifier ensuite avec un outil de contraste.

<sub>Référence : WCAG 1.4.3 · RGAA 3.2 · Règle : `a11y.contraste` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-002 · Image sans alternative textuelle · majeure

**Emplacement** : `index.html:13`

**Problème** : L'image du logo n'a pas d'attribut alt, donc les lecteurs d'écran peuvent annoncer le nom du fichier ou rien du tout. Aucune exception ne s'applique : le logo n'a pas alt="" et n'est pas étiqueté autrement.

**Preuve** :

```html
<img src="img/logo.png" class="logo">
```

**Correction** : Le nom de la boulangerie figure déjà dans le h1 juste après, donc le logo est redondant et peut être décoratif : utiliser alt="". Si le logo doit être annoncé, utiliser alt="Logo Au Fournil des Lilas" : <img src="img/logo.png" class="logo" alt="">

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-003 · Élément cliquable inutilisable au clavier · majeure

**Emplacement** : `index.html:40`

**Problème** : Le bouton « Commander » est un simple <div> avec onclick : il n'est ni focusable ni activable au clavier, et n'est pas annoncé comme bouton par les lecteurs d'écran. Un utilisateur clavier ou de lecteur d'écran ne peut donc pas ouvrir les informations de commande.

**Preuve** :

```html
<div class="bouton" onclick="ouvrirCommande()">Commander</div>
```

**Correction** : Remplacer le <div> par un <button> natif, qui gère le focus et les touches Entrée et Espace sans code supplémentaire : <button type="button" class="bouton" onclick="ouvrirCommande()">Commander</button>. Adapter au besoin le CSS de la classe .bouton pour réinitialiser les styles par défaut du bouton.

<sub>Référence : WCAG 2.1.1 · RGAA 7.3 · Règle : `a11y.clic-sans-clavier` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-004 · Champ de formulaire sans étiquette · majeure

**Emplacement** : `index.html:49`

**Problème** : Le champ e-mail n'a ni <label> ni aria-label : un lecteur d'écran l'annonce sans nom, et l'utilisateur ne voit plus à quoi sert le champ une fois qu'il a commencé à saisir. Le placeholder ne remplace pas une étiquette.

**Preuve** :

```html
<input type="email" name="email" placeholder="Votre e-mail">
```

**Correction** : Ajouter un libellé associé par l'attribut for, visible ou, à défaut, masqué visuellement mais lu par les lecteurs d'écran : <label for="newsletter-email">Votre adresse e-mail</label> puis <input type="email" id="newsletter-email" name="email" placeholder="Votre e-mail" autocomplete="email">. Un aria-label="Votre adresse e-mail" sur l'input convient aussi si aucun libellé visible n'est possible.

<sub>Référence : WCAG 1.3.1, 4.1.2 · RGAA 11.1 · Règle : `a11y.champ-sans-label` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-005 · Indicateur de focus supprimé · majeure

**Emplacement** : `style.css:64`

**Problème** : Le style supprime l'indicateur de focus natif sur tous les champs et boutons, sans style de remplacement. Un utilisateur clavier ne voit plus où se trouve le focus, ce qui rend les formulaires et les actions difficiles à utiliser (WCAG 2.4.7, 2.4.11).

**Preuve** :

```css
outline: none;
```

**Correction** : Remplacer la suppression par un indicateur visible, par exemple : input:focus-visible, button:focus-visible { outline: 3px solid #005fcc; outline-offset: 2px; }. Ne pas utiliser outline: none sans alternative visible.

<sub>Référence : WCAG 2.4.7 · RGAA 10.7 · Règle : `a11y.focus-masque` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-006 · Langue de la page non déclarée · mineure

**Emplacement** : `index.html:2`

**Problème** : Langue de la page non déclarée (<html> sans attribut lang).

**Preuve** :

```html
<html>
```

**Correction** : Déclarer la langue principale : <html lang="fr">.

<sub>Référence : WCAG 3.1.1 · RGAA 8.3 · Règle : `a11y.lang-manquant` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

### A11Y-007 · Hiérarchie de titres incohérente · mineure

**Emplacement** : `index.html:24`

**Problème** : Le titre « Bienvenue » passe directement du niveau h1 au niveau h4 : les niveaux h2 et h3 sont sautés. Les lecteurs d'écran et la navigation par titres donnent alors une structure de page fausse.

**Preuve** :

```html
<h4>Bienvenue</h4>
```

**Correction** : Remplacer la balise par <h2>Bienvenue</h2> pour qu'elle soit au niveau directement sous le h1. Si le style visuel doit rester celui d'un h4, le conserver avec une classe CSS plutôt qu'avec le niveau de titre.

<sub>Référence : WCAG 1.3.1, 2.4.6 · RGAA 9.1 · Règle : `a11y.titres` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-008 · Statut d'ouverture mis à jour sans annonce · mineure

**Emplacement** : `index.html:33`

**Problème** : Ce paragraphe affiche « Chargement… » puis reçoit probablement son contenu par JavaScript. Il n'a pas de aria-live ni de role="status", donc le changement d'état (ouvert ou fermé) n'est pas annoncé aux utilisateurs de lecteurs d'écran. Constat fondé sur le HTML seul.

**Preuve** :

```html
<p id="statut-ouverture">Chargement…</p>
```

**Correction** : Ajouter role="status" (ou aria-live="polite") à cet élément pour que la mise à jour soit annoncée sans déplacer le focus.

<sub>Règle : `a11y.mise-a-jour-non-annoncee` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-009 · Carte intégrée sans alternative textuelle · mineure

**Emplacement** : `index.html:56`

**Problème** : La carte est un conteneur vide injecté par JavaScript, sans titre, sans rôle ni étiquette. Les lecteurs d'écran n'ont aucune information sur ce contenu. L'adresse est écrite dans le pied de page, mais la section « Nous trouver » ne la donne pas en texte. Constat fondé sur le HTML seul.

**Preuve** :

```html
<div id="carte"></div>
```

**Correction** : Ajouter role="region" et aria-label="Carte : 12 rue des Lilas, 75019 Paris" sur le conteneur, et afficher l'adresse en texte dans la section, par exemple dans un paragraphe sous le titre « Nous trouver ».

<sub>Règle : `a11y.carte-sans-alternative` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Sécurité

### SEC-001 · Clé d'API Google en dur · critique

**Emplacement** : `script.js:1`

**Problème** : Clé d'API Google en dur (clé d'API Google).

**Preuve** :

```js
const MAPS_API_KEY = "AIza****";
```

**Correction** : Révoquer et régénérer ce secret (il reste dans l'historique Git), le lire depuis une variable d'environnement ou un gestionnaire de secrets (process.env.X, os.environ["X"]), puis purger l'historique (git filter-repo).

<sub>Référence : OWASP A02 / A07, CWE-798 · Règle : `sec.secret-en-dur` · Confirmé par mesure outil · Source : scanner:securite</sub>

### SEC-002 · Rendu HTML non échappé d'une valeur dynamique · majeure

**Emplacement** : `script.js:13`

**Problème** : Le paramètre d'URL `prenom`, contrôlé par l'utilisateur via `window.location.search`, est concaténé dans `innerHTML` sans échappement. Un lien du type `index.html?prenom=<img src=x onerror=...>` exécute du script dans le navigateur de la victime (XSS réfléchie).

**Preuve** :

```js
  document.getElementById("message-accueil").innerHTML =
```

**Correction** : Remplacer `innerHTML` par `textContent` : `document.getElementById("message-accueil").textContent = "Bonjour " + prenom + ", ravi de vous revoir !";`. Si du HTML est indispensable, assainir la valeur avec DOMPurify avant insertion, mais le texte brut suffit ici.

<sub>Référence : OWASP A03, CWE-79 · Règle : `sec.xss` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-003 · jQuery chargé depuis un CDN sans contrôle d'intégrité (SRI) · mineure

**Emplacement** : `index.html:9`

**Problème** : Le script jQuery est chargé depuis un CDN externe sans attribut `integrity` (SRI). Si le CDN ou le fichier était altéré, le code arbitraire serait exécuté dans le contexte de la page, qui manipule le DOM et des données utilisateur (par exemple le formulaire newsletter). Il n'y a pas de chemin d'attaque direct visible dans ce code, d'où la sévérité mineure.

**Preuve** :

```html
<script src="https://code.jquery.com/jquery-3.7.1.js"></script>
```

**Correction** : Ajouter un hash SRI et l'attribut crossorigin : `<script src="https://code.jquery.com/jquery-3.7.1.js" integrity="sha384-..." crossorigin="anonymous"></script>` (hash à récupérer depuis la source officielle), ou héberger jQuery localement.

<sub>Règle : `sec.ressource-externe-sans-sri` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Green IT

### GREEN-001 · Images et médias trop lourds · critique

**Emplacements** : `img/devanture.png`, `img/logo.png`

**Problème** : Images et médias trop lourds (3,8 Mo, PNG, 1600×1100 px).

**Preuve** :

```
img/devanture.png : 3,8 Mo, PNG, 1600×1100 px
img/logo.png : 775,2 Ko, PNG, 600×600 px
```

**Correction** : Redimensionner l'image à sa taille d'affichage (×2 au plus pour les écrans haute densité), la convertir en WebP ou AVIF et la compresser (qualité 75-80) : gain typique de 70 à 90 %.

<sub>Référence : RGESN 5.2 · Règle : `green.image-lourde` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-002 · Pages au-delà du budget de poids ou de requêtes · critique

**Emplacement** : `index.html`

**Problème** : Pages au-delà du budget de poids ou de requêtes (index.html : 4,6 Mo de ressources locales, 8 requêtes dont 2 externes (2 domaine(s), poids non mesuré) ; plus lourdes : img/devanture.png (3,8 Mo), img/logo.png (775,2 Ko), script.js (1,6 Ko)).

**Preuve** :

```html
index.html : 4,6 Mo de ressources locales, 8 requêtes dont 2 externes (2 domaine(s), poids non mesuré) ; plus lourdes : img/devanture.png (3,8 Mo), img/logo.png (775,2 Ko), script.js (1,6 Ko)
```

**Correction** : Fixer un budget par écran (par exemple 1 Mo et 40 requêtes, cf. EcoIndex) et le tenir : optimiser les images les plus lourdes, retirer les bibliothèques et services tiers non indispensables.

<sub>Référence : RGESN 6.1 · Règle : `green.poids-page` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-003 · Interrogation périodique du serveur (polling) · critique

**Emplacement** : `script.js:59`

**Problème** : Une requête `rafraichirStatut` est envoyée toutes les secondes, sans condition de changement ni suspension quand l'onglet est caché. Cela génère un trafic réseau et une charge serveur continus, inutiles tant que le statut ne change pas, et s'exécute à chaque visite de la page.

**Preuve** :

```js
setInterval(rafraichirStatut, 1000);
```

**Correction** : Espacer l'intervalle à 60 s minimum et suspendre le polling quand l'onglet est masqué : `setInterval(() => { if (document.visibilityState === 'visible') rafraichirStatut(); }, 60000);`. Idéalement, passer à une notification serveur (SSE ou WebSocket) pour supprimer le polling.

<sub>Référence : GreenIT 115 BP · Règle : `green.polling` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-004 · Format d'image inadapté au contenu · majeure

**Emplacements** : `img/devanture.png`, `img/logo.png`

**Problème** : Format d'image inadapté au contenu (PNG RGB sans transparence (photo probable), 1600×1100 px, 3,8 Mo).

**Preuve** :

```
img/devanture.png : PNG RGB sans transparence (photo probable), 1600×1100 px, 3,8 Mo
img/logo.png : PNG RGB sans transparence (photo probable), 600×600 px, 775,2 Ko
```

**Correction** : Pour une photo, utiliser WebP ou AVIF (ou JPEG à défaut) : le PNG est sans perte et pèse souvent 3 à 5 fois plus. Garder le PNG pour les logos et images avec transparence.

<sub>Référence : RGESN 5.1 · Règle : `green.format-image` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-005 · Bibliothèques lourdes pour quelques usages · majeure

**Emplacement** : `index.html:9`

**Problème** : jQuery 3.7.1 est chargé en version non minifiée (~280 Ko) depuis un CDN, de façon bloquante dans le `<head>`, à chaque visite, alors que le code n'en utilise que 3 fois (script.js lignes 31, 36 et 52). Le rendu de la page est retardé pour une bibliothèque lourde sous-exploitée.

**Preuve** :

```html
<script src="https://code.jquery.com/jquery-3.7.1.js"></script>
```

**Correction** : Remplacer les 3 usages par du JavaScript natif (`document.querySelector`, `addEventListener`, `classList`, `fetch`) et supprimer la balise. À défaut, charger la version minifiée `jquery-3.7.1.min.js` (~90 Ko) avec l'attribut `defer`.

<sub>Référence : RGESN 3.1 · Règle : `green.dependance-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-006 · Images bien plus grandes que leur taille d'affichage · majeure

**Emplacement** : `index.html:13`

**Problème** : Images bien plus grandes que leur taille d'affichage (img/logo.png : 600 px de large pour 120 px affichés (jusqu'à 775,2 Ko)).

**Preuve** :

```html
<img src="img/logo.png" class="logo">
```

**Correction** : Redimensionner l'image à 240 px de large au plus (×2 pour les écrans haute densité) et proposer plusieurs tailles avec `srcset`/`sizes`.

<sub>Référence : RGESN 6.4 · Règle : `green.image-surdimensionnee` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-007 · Services tiers chargés sans action de l'utilisateur · majeure

**Emplacement** : `script.js:41`

**Problème** : La bibliothèque Google Maps est chargée à chaque visite, même si la carte n'est pas consultée. Elle ajoute du JavaScript tiers, des requêtes vers Google et du poids réseau sur une page dont la carte sert à un seul usage.

**Preuve** :

```js
s.src = "https://maps.googleapis.com/maps/api/js?key=" + MAPS_API_KEY + "&callback=initCarte";
```

**Correction** : Ne charger l'API qu'à l'interaction ou à l'approche de la carte : afficher une image statique (WebP, environ 20 Ko) avec un bouton « Afficher la carte », ou observer le conteneur avec IntersectionObserver et appeler chargerCarte() seulement quand il entre dans la fenêtre. Vérifier aussi que chargerCarte() n'est pas déjà appelé au démarrage de la page.

<sub>Référence : RGESN 4.4 · Règle : `green.service-tiers` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-008 · Trop de polices de caractères téléchargées · mineure

**Emplacement** : `index.html:7`

**Problème** : Trop de polices de caractères téléchargées (3 familles Google Fonts (Playfair Display, Lobster, Roboto), 16 graisses demandées).

**Preuve** :

```html
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@100..900&family=Lobster&family=Roboto:wght@100;300;400;500;700;900&display=swap">
```

**Correction** : Se limiter à 1 ou 2 familles et aux graisses réellement utilisées (400 et 700 en général), préférer les polices système (`font-family: system-ui, sans-serif`) ou auto-héberger en WOFF2 avec `font-display: swap`.

<sub>Référence : RGESN 4.8 · Règle : `green.polices` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-009 · Scripts bloquants dans l'en-tête de la page · mineure

**Emplacement** : `index.html:9`

**Problème** : Scripts bloquants dans l'en-tête de la page (`<script src>` dans `<head>` sans `defer` ni `async`).

**Preuve** :

```html
<script src="https://code.jquery.com/jquery-3.7.1.js"></script>
```

**Correction** : Ajouter `defer` aux scripts de l'en-tête (ou les placer en fin de `<body>`) : la page s'affiche sans attendre leur téléchargement.

<sub>Référence : GreenIT 115 BP · Règle : `green.script-bloquant` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-010 · Images et iframes chargées même si elles ne sont pas affichées · mineure

**Emplacement** : `index.html:20`

**Problème** : Images et iframes chargées même si elles ne sont pas affichées (`<img>` sans `loading="lazy"`).

**Preuve** :

```html
<img src="img/devanture.png" alt="La devanture de la boulangerie, rue des Lilas">
```

**Correction** : Ajouter `loading="lazy"` (et `width`/`height` pour éviter les décalages) aux images et iframes situées sous la ligne de flottaison : elles ne seront téléchargées que si l'utilisateur défile jusqu'à elles.

<sub>Référence : RGESN 6.5 · Règle : `green.lazy-loading` · Confirmé par mesure outil · Source : scanner:greenit</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 7 fichiers texte, 2 assets, 0 dossiers générés, 0 manifestes
- **Modèle** : `claude-cli:haiku`
- **Candidats** : 22 (dont 11 mesures certaines, non soumises au juge)
- **Appels au modèle** : 16 (+ 0 réponses en cache, 0 échecs)
- **Faux positifs écartés par le juge** : 0
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 0
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 0, doublons supprimés : 2
- **Durée** : 56 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (1 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (1 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (1 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (1 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (1 gabarits)
- liens et boutons sans intitulé accessible (1 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (1 feuilles de style)
- outline supprimé sans style de focus de remplacement (1 feuilles de style)

Limites :

- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 9 fichiers examinés
- .env couvert par le .gitignore racine : sans objet (le projet n'utilise pas .env)
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 3 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 2 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 2 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 1 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 1 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 2 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 1 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 0 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 0 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 1 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 0 dépendances dans 0 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 0 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 0 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur

### Vérifications · Green IT

- poids des images, vidéos et sons : 3 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (2 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (2 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 0 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache : aucun serveur trouvé dans le dépôt
- polling : 1 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 0 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 1 boucles examinées (JS, Python)
- lectures en base sans limite : 0 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 1 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (1 domaine(s) distinct(s))
- scripts bloquants : 1 `<script src>` dans `<head>` examinés
- lecture automatique : 0 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 0 observateurs ou écouteurs de défilement examinés
- chargement différé : 3 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 0 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : aucun sélecteur `display: none` simple
- sessions : 0 configuration(s) `express-session` examinée(s)
- dossiers générés : 0 trouvé(s)
- poids estimé de index.html : 4,6 Mo de ressources locales, 8 requêtes dont 2 externes (2 domaine(s), poids non mesuré)

Limites :

- aucun serveur dans le dépôt : compression et cache HTTP relèvent de l'hébergeur, non vérifiables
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
