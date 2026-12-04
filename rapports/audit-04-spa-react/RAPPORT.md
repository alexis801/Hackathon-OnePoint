# Rapport d'audit · audit-04-spa-react

- **Date** : 04/12/2026 16:30
- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges, agents enquêteurs, agent rédacteur
- **Modèle** : `claude-cli:haiku`
- **Axes** : accessibilité (WCAG 2.2 / RGAA), sécurité (OWASP Top 10), green IT (RGESN / 115 bonnes pratiques)

## Synthèse

**41 constats** (63 emplacements), dont **6 critiques**. Chaque constat cite un fichier et une ligne vérifiés par le code ; 35 ont été confirmés par un agent LLM, 6 sont des mesures d'outil.

> Les risques dominants sont liés à la sécurité : un jeton administrateur est écrit en dur dans le code et embarqué dans le bundle client, ce qui permet à n'importe quel visiteur d'accéder à l'API admin et aux données personnelles des inscrits. Le workflow de déploiement peut aussi exécuter du code de pull request non fiable avec les secrets FTP. Les problèmes d'accessibilité (navigation impossible au clavier) excluent les utilisateurs clavier et lecteurs d'écran, et les images et rechargements inutiles gaspillent de la bande passante et du calcul. Il faut commencer par révoquer et retirer le jeton administrateur (SEC-003, SEC-002), puis sécuriser le pipeline de déploiement avant de traiter l'accessibilité et l'éco-conception.
>
> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>

| Axe | Critique | Majeure | Mineure | Total |
| --- | ---: | ---: | ---: | ---: |
| Accessibilité | 1 | 7 | 2 | 10 |
| Sécurité | 3 | 5 | 6 | 14 |
| Green IT | 2 | 5 | 10 | 17 |
| **Total** | **6** | **17** | **18** | **41** |

## À corriger en priorité

1. [SEC-003](#sec-003--secret-en-dur-dans-le-code--critique) · Secret en dur dans le code · `src/config.js:4` · **critique** — Jeton de compte de service réel lisible dans le code et l'historique : il doit être révoqué immédiatement, car il donne accès à l'administration.
1. [SEC-002](#sec-002--jeton-administrateur-embarqué-dans-le-bundle-client--critique) · Jeton administrateur embarqué dans le bundle client · `src/api.js:19` · **critique** — Le même jeton admin est envoyé depuis le navigateur, donc lisible par tout visiteur, ce qui expose les données personnelles des inscriptions.
1. [SEC-001](#sec-001--code-de-pr-non-fiable-exécuté-avec-les-secrets-ftp--critique) · Code de PR non fiable exécuté avec les secrets FTP · `.github/workflows/deploy.yml:4` · **critique** — Une pull request externe peut exécuter du code qui accède aux secrets FTP, ce qui permet de compromettre l'hébergement et de déployer du contenu malveillant.
1. [A11Y-001](#a11y-001--élément-cliquable-inutilisable-au-clavier--critique) · Élément cliquable inutilisable au clavier · `src/App.jsx:28` · **critique** — La navigation principale est inaccessible au clavier et aux lecteurs d'écran, ce qui bloque l'usage de l'application pour une partie des utilisateurs.
1. [GREEN-001](#green-001--images-et-médias-trop-lourds--critique) · Images et médias trop lourds · `public/img/bandeau-1.png` · **critique** — Une image de bandeau de 3,1 Mo est téléchargée à chaque visite, ce qui alourdit fortement la page, surtout sur mobile.
1. [GREEN-002](#green-002--effet-sans-tableau-de-dépendances--rechargement-des-événements-à-chaque-rendu--critique) · Effet sans tableau de dépendances : rechargement des événements à chaque rendu · `src/components/ListeEvenements.jsx:12` · **critique** — Le chargement des événements se relance après chaque rendu, ce qui génère des requêtes en boucle et une charge serveur inutile.
1. [SEC-007](#sec-007--rendu-html-non-échappé-dune-valeur-dynamique--majeure) · Rendu HTML non échappé d'une valeur dynamique · `src/components/ListeEvenements.jsx:34` · **majeure** — Du HTML non échappé est injecté dans le DOM ; une faille XSS permettrait de voler le jeton de session stocké dans localStorage.
1. [SEC-008](#sec-008--api-appelée-en-http-clair--majeure) · API appelée en HTTP clair · `src/config.js:1` · **majeure** — Les identifiants et le jeton de session transitent en HTTP clair et peuvent être interceptés ou modifiés sur le réseau.

<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats critiques y figurent (garanti par le code).</sub>

## Accessibilité

### A11Y-001 · Élément cliquable inutilisable au clavier · critique

**Emplacements** : `src/App.jsx:28`, `src/App.jsx:31`, `src/App.jsx:29`, `src/components/FiltreCategorie.jsx:14`, `src/components/FiltreCategorie.jsx:19` + 1 autres

**Problème** : Les onglets de navigation principale sont des <div> avec onClick, sans rôle, sans tabindex et sans gestion du clavier. Un utilisateur clavier ou de lecteur d'écran ne peut donc pas atteindre ni activer Agenda, Statistiques ou Administration.

**Preuve** :

```jsx
src/App.jsx:28 : <div className={vue === "agenda" ? "onglet actif" : "onglet"} onClick={() => setVue("agenda")}>Agenda</div>
src/App.jsx:31 : <div className={vue === "admin" ? "onglet actif" : "onglet"} onClick={() => setVue("admin")}>Administration</div>
src/App.jsx:29 : <div className={vue === "stats" ? "onglet actif" : "onglet"} onClick={() => setVue("stats")}>Statistiques</div>
src/components/FiltreCategorie.jsx:14 : <div className="filtre-bouton" onClick={() => setOuvert(!ouvert)}>
src/components/FiltreCategorie.jsx:19 : <div className="filtre-option" onClick={() => choisir(null)}>Toutes les catégories</div>
… + 1 autres
```

**Correction** : Remplacer chaque <div> par un <button type='button'> ayant le même className et onClick. Le bouton gère alors nativement le focus, Entrée et Espace. Pour signaler l'onglet actif, ajouter aria-current='page' lorsque vue === 'agenda' (et de même pour les autres onglets).

<sub>Référence : WCAG 2.1.1 · RGAA 7.3 · Règle : `a11y.clic-sans-clavier` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-002 · Image sans alternative textuelle · majeure

**Emplacements** : `src/App.jsx:26`, `src/components/Bandeau.jsx:20`, `src/components/ListeEvenements.jsx:29`

**Problème** : Le logo est une image porteuse d'identité (nom de l'application) sans alternative textuelle : un lecteur d'écran annoncera seulement « image » ou le nom de fichier, et l'utilisateur ne sait pas à quoi correspond cet élément.

**Preuve** :

```jsx
src/App.jsx:26 : <img src="/img/logo.svg" className="logo" />
src/components/Bandeau.jsx:20 : <img key={image.src} src={image.src} className={i === courant ? "visible" : "cachee"} />
src/components/ListeEvenements.jsx:29 : <img src={evenement.affiche} className="affiche" />
```

**Correction** : Ajouter un alt décrivant la marque, par exemple : <img src="/img/logo.svg" className="logo" alt="Nom de l'application" />. Remplacer « Nom de l'application » par le nom réel. Si le logo est répété à côté d'un texte identique, alt="" serait acceptable.

<sub>Référence : WCAG 1.1.1 · RGAA 1.1 · Règle : `a11y.img-sans-alt` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-003 · Champ de formulaire sans étiquette · majeure

**Emplacements** : `src/components/Connexion.jsx:37`, `src/components/Connexion.jsx:44`

**Problème** : Le champ e-mail de connexion n'a ni libellé, ni aria-label, ni aria-labelledby, ni id permettant un <label for>. Le placeholder disparaît à la saisie et n'est pas annoncé de façon fiable par les lecteurs d'écran, donc un utilisateur non voyant ne sait pas quoi saisir.

**Preuve** :

```jsx
<input
```

**Correction** : Ajouter un libellé visible associé par id : `<label htmlFor="email-connexion">Adresse e-mail</label>` puis `<input id="email-connexion" type="email" autoComplete="email" ... />`. Si un libellé visible est impossible, utiliser `aria-label="Adresse e-mail"` sur l'input.

<sub>Référence : WCAG 1.3.1, 4.1.2 · RGAA 11.1 · Règle : `a11y.champ-sans-label` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-004 · Contraste de texte insuffisant · majeure

**Emplacements** : `src/styles/app.css:90`, `src/styles/app.css:130`

**Problème** : Le texte des dates et lieux (#9aa5b1 sur fond blanc, soit 2,50:1) est en dessous du seuil de 4,5:1 exigé pour du texte courant. Corps en 0,85rem, il est difficile à lire pour les malvoyants et dans des conditions de faible luminosité.

**Preuve** :

```css
src/styles/app.css:90 : color: #9aa5b1;
src/styles/app.css:130 : color: #b0b8c1;
```

**Correction** : Foncer la couleur pour atteindre au moins 4,5:1, par exemple `color: #595959;` (environ 7:1 sur fond blanc). Vérifier ensuite le ratio réel avec le fond effectivement utilisé.

<sub>Référence : WCAG 1.4.3 · RGAA 3.2 · Règle : `a11y.contraste` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-005 · Bandeau qui défile automatiquement sans moyen de l'arrêter · majeure

**Emplacement** : `src/components/Bandeau.jsx:13`

**Problème** : Le bandeau change de contenu toutes les 3 secondes sans aucun bouton pause/arrêt et sans prise en compte des préférences utilisateur. C'est un contenu en mouvement qui démarre seul (critère WCAG 2.2.2). Le texte change aussi sans annonce.

**Preuve** :

```jsx
const minuteur = setInterval(() => setCourant((c) => (c + 1) % IMAGES.length), 3000);
```

**Correction** : Ajouter un bouton pause/lecture accessible au clavier, ou n'afficher qu'une image statique par défaut. Arrêter la rotation si prefers-reduced-motion est actif.

<sub>Règle : `a11y.carrousel-sans-controle` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-006 · Bouton sans intitulé accessible · majeure

**Emplacement** : `src/components/BoutonIcone.jsx:3`

**Problème** : Le bouton ne contient que l'icône `<i>`, sans texte, sans aria-label et sans title. Un lecteur d'écran annonce donc un bouton sans nom, et l'action reste inconnue pour un utilisateur non voyant.

**Preuve** :

```jsx
<button type="button" className="bouton-icone" onClick={onClick}>
```

**Correction** : Ajouter une prop de libellé (par exemple `label`) et l'utiliser comme aria-label, puis masquer l'icône aux technologies d'assistance : `<button type="button" className="bouton-icone" onClick={onClick} aria-label={label}>` et `<i className={"fa " + icone} aria-hidden="true"></i>`.

<sub>Référence : WCAG 4.1.2 · RGAA 11.9 · Règle : `a11y.bouton-vide` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:accessibilite</sub>

### A11Y-007 · Graphique sans alternative textuelle · majeure

**Emplacement** : `src/components/Graphique.jsx:41`

**Problème** : Les données de fréquentation sont uniquement présentées dans un canvas Chart.js, qui n'est pas lisible par les lecteurs d'écran. Il n'existe ni texte alternatif, ni résumé, ni tableau de données équivalent.

**Preuve** :

```jsx
<Bar data={donnees} />
```

**Correction** : Ajouter un tableau de données équivalent (visible ou masqué visuellement) ou un résumé textuel, et un aria-label ou role="img" décrivant le graphique sur le conteneur.

<sub>Règle : `a11y.graphique-sans-alternative` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-008 · Indicateur de focus supprimé globalement · majeure

**Emplacement** : `src/styles/app.css:15`

**Problème** : La règle *:focus supprime le contour et l'ombre de focus sur tous les éléments, avec !important. Les éléments interactifs (onglets, filtres, boutons) n'ont alors plus aucun indicateur visible au clavier. Les éléments non focusables comme les div cliquables aggravent le problème (critère WCAG 2.4.7). La règle automatique « outline supprimé » n'a pas remonté ce cas.

**Preuve** :

```css
outline: none !important;
```

**Correction** : Retirer cette règle globale. Si un style personnalisé est souhaité, fournir un indicateur de focus visible, par exemple :focus-visible { outline: 3px solid var(--bleu); outline-offset: 2px; }.

<sub>Règle : `a11y.focus-invisible` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### A11Y-009 · Langue de la page non déclarée · mineure

**Emplacement** : `index.html:2`

**Problème** : Langue de la page non déclarée (<html> sans attribut lang).

**Preuve** :

```html
<html>
```

**Correction** : Déclarer la langue principale : <html lang="fr">.

<sub>Référence : WCAG 3.1.1 · RGAA 8.3 · Règle : `a11y.lang-manquant` · Confirmé par mesure outil · Source : scanner:accessibilite</sub>

### A11Y-010 · Animation infinie sans possibilité de la désactiver · mineure

**Emplacement** : `src/styles/app.css:115`

**Problème** : Le bouton icône pulse en continu, sans respect de prefers-reduced-motion et sans moyen de l'arrêter. Le mouvement dure plus de 5 secondes et démarre automatiquement (critère WCAG 2.2.2 et 2.3.3).

**Preuve** :

```css
animation: pulsation 1.5s infinite;
```

**Correction** : Limiter l'animation, la supprimer dans un @media (prefers-reduced-motion: reduce), ou ne l'utiliser que pour signaler un changement ponctuel.

<sub>Règle : `a11y.animation-infinie` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Sécurité

### SEC-001 · Code de PR non fiable exécuté avec les secrets FTP · critique

**Emplacement** : `.github/workflows/deploy.yml:4`

**Problème** : Le déclencheur pull_request_target donne accès aux secrets du dépôt. Le checkout ref: github.event.pull_request.head.sha (ligne 15) récupère le code de la PR, puis npm install et npm run build l'exécutent. Une PR venant d'un fork peut donc exécuter du code arbitraire avec FTP_USER et FTP_PASSWORD, et l'étape de déploiement envoie ce code sur l'hébergement de production.

**Preuve** :

```yaml
pull_request_target:
```

**Correction** : Ne pas combiner pull_request_target avec un checkout du code de la PR. Utiliser pull_request, ou séparer la construction (sans secrets) du déploiement, qui ne doit se faire que sur push vers main.

<sub>Règle : `sec.deploiement-pull-request-target` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-002 · Jeton administrateur embarqué dans le bundle client · critique

**Emplacement** : `src/api.js:19`

**Problème** : adminApi envoie ADMIN_TOKEN depuis le navigateur. Tout visiteur peut lire ce jeton dans le bundle JavaScript (config.js) ou dans les requêtes réseau, puis appeler directement l'API admin (liste des inscriptions avec e-mails et téléphones, suppression). Le contrôle côté client de App.jsx n'offre aucune protection.

**Preuve** :

```js
headers: { Authorization: "Bearer " + ADMIN_TOKEN },
```

**Correction** : Retirer le jeton du front. Les opérations d'administration doivent passer par une authentification propre à chaque utilisateur, vérifiée côté serveur, avec des jetons de session révocables.

<sub>Règle : `sec.jeton-admin-expose-client` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-003 · Secret en dur dans le code · critique

**Emplacement** : `src/config.js:4`

**Problème** : La constante ADMIN_TOKEN, un jeton de compte de service qui ressemble à un JWT réel (préfixe eyJh), est écrite en dur dans src/config.js et exportée. Quiconque lit le code ou l'historique peut l'utiliser pour accéder à l'espace d'administration, et si ce fichier est embarqué dans le front, le jeton est visible par tous les visiteurs.

**Preuve** :

```js
export const ADMIN_TOKEN = "eyJh****";
```

**Correction** : Révoquer et régénérer ce jeton côté fournisseur, puis le retirer du code : lire la valeur via une variable d'environnement côté serveur (`process.env.ADMIN_TOKEN`) plutôt que de l'exporter depuis un module front. Si l'espace d'administration tourne dans le navigateur, déplacer l'appel vers un backend qui détient le jeton, et purger l'historique du dépôt s'il est versionné.

<sub>Référence : OWASP A02 / A07, CWE-798 · Règle : `sec.secret-en-dur` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-004 · Dépendance avec une vulnérabilité connue · majeure

**Emplacements** : `package.json:17`, `package.json:18`, `package.json:13`, `package.json:25`

**Problème** : La dépendance lodash en 4.17.20, déclarée dans `dependencies` donc utilisée en production, est affectée par CVE-2021-23337 (injection de commande via `_.template`). Si une chaîne issue de req.* ou d'un formulaire atteint `_.template`, un attaquant peut exécuter du code ; sans cet usage, l'impact reste limité.

**Preuve** :

```json
package.json:17 : "lodash": "4.17.20",
package.json:18 : "moment": "2.29.1",
package.json:13 : "axios": "0.21.1",
package.json:25 : "vite": "5.4.11"
```

**Correction** : Passer lodash à la version 4.17.21 ou plus récente : `"lodash": "4.17.21"`, puis relancer `npm install` et les tests, et vérifier qu'aucune entrée utilisateur n'est passée à `_.template`.

<sub>Référence : OWASP A06, CVE-2021-23337 · Règle : `sec.dependance-vulnerable` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-005 · Mot de passe FTP affiché dans les logs CI · majeure

**Emplacement** : `.github/workflows/deploy.yml:26`

**Problème** : Le script écrit le mot de passe FTP dans la sortie du job. GitHub masque les secrets, mais la valeur reste exposée si elle est transformée ou découpée, et ce log est visible par quiconque peut lire les runs (notamment depuis une PR).

**Preuve** :

```yaml
echo "Connexion FTP avec ${{ secrets.FTP_USER }} / ${{ secrets.FTP_PASSWORD }}"
```

**Correction** : Supprimer cette ligne d'echo. Ne pas afficher les identifiants dans les logs.

<sub>Règle : `sec.secret-journalise-ci` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-006 · Rôle administrateur lu depuis localStorage · majeure

**Emplacement** : `src/App.jsx:30`

**Problème** : Le rôle est lu depuis localStorage (App.jsx:16), que l'utilisateur peut modifier. Il suffit de changer role en admin pour afficher l'espace d'administration et son composant Administration. La protection repose uniquement sur l'interface.

**Preuve** :

```jsx
{utilisateur && utilisateur.role === "admin" && (
```

**Correction** : Vérifier le rôle côté serveur pour chaque requête. Ne pas se fier aux données stockées dans le navigateur pour décider des droits.

<sub>Règle : `sec.controle-acces-client` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-007 · Rendu HTML non échappé d'une valeur dynamique · majeure

**Emplacement** : `src/components/ListeEvenements.jsx:34`

**Problème** : La valeur `evenement.description`, qui vient des données des événements (probablement saisies par les associations ou récupérées d'une API), est injectée telle quelle dans le DOM via `dangerouslySetInnerHTML` sans assainissement. Une description contenant du script ou un gestionnaire d'événement HTML s'exécuterait chez chaque visiteur, ce qui constitue une XSS stockée.

**Preuve** :

```jsx
            <div className="description" dangerouslySetInnerHTML={{ __html: evenement.description }} />
```

**Correction** : Afficher la valeur comme texte, que React échappe : `<div className="description">{evenement.description}</div>`. Si du HTML mis en forme est nécessaire, assainir d'abord avec `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(evenement.description) }}`.

<sub>Référence : OWASP A03, CWE-79 · Règle : `sec.xss` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-008 · API appelée en HTTP clair · majeure

**Emplacement** : `src/config.js:1`

**Problème** : Les identifiants (e-mail et mot de passe envoyés à /auth/connexion) et le jeton Bearer transitent en clair. Un attaquant sur le réseau peut les intercepter ou les modifier.

**Preuve** :

```js
export const API_URL = "http://api.maison-assos.example/v1";
```

**Correction** : Utiliser HTTPS pour l'API et forcer la redirection HTTP vers HTTPS côté serveur.

<sub>Règle : `sec.http-en-clair` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-009 · Conteneur exécuté en root · mineure

**Emplacement** : `Dockerfile:1`

**Problème** : Le conteneur s'exécute en root, car l'image `node:latest` n'a pas d'instruction USER et le Dockerfile n'en ajoute pas. Si l'application est compromise, l'attaquant obtient les droits root dans le conteneur, ce qui facilite une évasion ou des écritures indésirables sur les volumes montés. L'impact reste limité car il s'agit d'une image de développement (serveur Vite).

**Preuve** :

```
FROM node:latest
```

**Correction** : Faire tourner le conteneur avec l'utilisateur `node` (UID 1000), fourni par l'image officielle, en plaçant `USER node` avant `npm install` et en copiant les fichiers avec `COPY --chown=node:node . .` pour que le serveur de dev puisse écrire son cache. Épingler aussi une version précise de l'image (par exemple `node:20-alpine`) au lieu de `latest`.

<sub>Référence : OWASP A05, CWE-250 · Règle : `sec.docker-root` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:securite</sub>

### SEC-010 · Serveur de développement Vite lancé dans le conteneur · mineure

**Emplacement** : `Dockerfile:8`

**Problème** : Le serveur de dev Vite est exposé sur toutes les interfaces. Il n'est pas conçu pour la production et peut divulguer des fichiers du projet selon sa version.

**Preuve** :

```
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
```

**Correction** : Construire l'application (vite build) et la servir avec un serveur statique dédié, sans dépendances de développement.

<sub>Règle : `sec.serveur-dev-en-production` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-011 · Scripts tiers chargés sans intégrité (SRI) · mineure

**Emplacement** : `index.html:9`

**Problème** : Le script est chargé depuis un domaine tiers sans attribut integrity. S'il est compromis, il s'exécute dans le contexte de l'application et peut voler le jeton de session.

**Preuve** :

```html
<script src="https://static.hotjar.example/c/hotjar-3812044.js?sv=6"></script>
```

**Correction** : Limiter les scripts tiers au strict nécessaire, ajouter une politique Content-Security-Policy, et utiliser integrity lorsque le fournisseur le permet.

<sub>Règle : `sec.script-tiers-sans-sri` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-012 · Réponses API journalisées dans la console · mineure

**Emplacement** : `src/api.js:13`

**Problème** : Chaque réponse est affichée dans la console, y compris les données personnelles (inscriptions, e-mails, téléphones) et les données d'authentification renvoyées par l'API.

**Preuve** :

```js
console.log("API", reponse.config.url, reponse.data);
```

**Correction** : Supprimer ce log, ou le limiter au développement.

<sub>Règle : `sec.journalisation-donnees` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-013 · Jeton de session stocké dans localStorage · mineure

**Emplacement** : `src/components/Connexion.jsx:13`

**Problème** : Le jeton est accessible à tout script de la page. Combiné au rendu HTML non échappé (ListeEvenements.jsx), une faille XSS permettrait de le voler.

**Preuve** :

```jsx
localStorage.setItem("jeton", data.jeton);
```

**Correction** : Utiliser un cookie HttpOnly, Secure, SameSite pour la session, ou au minimum corriger les XSS.

<sub>Règle : `sec.jeton-localstorage` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

### SEC-014 · Sourcemaps publiés en production · mineure

**Emplacement** : `vite.config.js:11`

**Problème** : Les fichiers .map sont générés et envoyés avec dist sur l'hébergement, ce qui expose le code source complet de l'application.

**Preuve** :

```js
sourcemap: true,
```

**Correction** : Désactiver les sourcemaps en production ou ne pas les déployer.

<sub>Règle : `sec.sourcemap-production` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur:claude-cli:haiku</sub>

## Green IT

### GREEN-001 · Images et médias trop lourds · critique

**Emplacements** : `public/img/bandeau-1.png`, `public/img/bandeau-2.png`, `public/img/bandeau-3.png`

**Problème** : Images et médias trop lourds (3,1 Mo, PNG, 1920×800 px).

**Preuve** :

```
public/img/bandeau-1.png : 3,1 Mo, PNG, 1920×800 px
public/img/bandeau-2.png : 3,8 Mo, PNG, 1920×800 px
public/img/bandeau-3.png : 3,8 Mo, PNG, 1920×800 px
```

**Correction** : Redimensionner l'image à sa taille d'affichage (×2 au plus pour les écrans haute densité), la convertir en WebP ou AVIF et la compresser (qualité 75-80) : gain typique de 70 à 90 %.

<sub>Référence : RGESN 5.2 · Règle : `green.image-lourde` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-002 · Effet sans tableau de dépendances : rechargement des événements à chaque rendu · critique

**Emplacement** : `src/components/ListeEvenements.jsx:12`

**Problème** : Le useEffect n'a pas de second argument (tableau de dépendances, fermé en ligne 13 par `});`). Il s'exécute donc après chaque rendu. Or setEvenements provoque un nouveau rendu, qui relance l'effet : les données sont redemandées au serveur en boucle.

**Preuve** :

```jsx
api.get("/evenements").then((reponse) => setEvenements(reponse.data));
```

**Correction** : Ajouter un tableau de dépendances vide `[]` (ou `[categorie]` si le filtrage doit passer par le serveur) à l'appel useEffect de la ligne 11-13.

<sub>Règle : `green.requete-en-boucle` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-003 · Bibliothèques lourdes pour quelques usages · majeure

**Emplacements** : `package.json:13`, `package.json:16`, `package.json:17`, `package.json:18`

**Problème** : `axios` 0.21.1 est ajouté comme dépendance de production pour seulement 2 appels dans `src/api.js`, ce qui alourdit le bundle sans bénéfice proportionné. La version 0.21.1 est aussi ancienne et exposée à des failles connues, comme CVE-2023-45857 (fuite du jeton XSRF avant 1.6.0).

**Preuve** :

```json
package.json:13 : "axios": "0.21.1",
package.json:16 : "jquery": "3.6.0",
package.json:17 : "lodash": "4.17.20",
package.json:18 : "moment": "2.29.1",
```

**Correction** : Remplacer les deux appels de `src/api.js` par `fetch` natif (poids ajouté : 0 Ko), puis retirer `axios` de `package.json`. Si axios doit rester, le passer au moins à une version 1.x récente, car 0.21.1 n'est plus maintenue.

<sub>Référence : RGESN 3.1 · Règle : `green.dependance-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-004 · Format d'image inadapté au contenu · majeure

**Emplacements** : `public/img/bandeau-1.png`, `public/img/bandeau-2.png`, `public/img/bandeau-3.png`

**Problème** : Format d'image inadapté au contenu (PNG RGB sans transparence (photo probable), 1920×800 px, 3,1 Mo).

**Preuve** :

```
public/img/bandeau-1.png : PNG RGB sans transparence (photo probable), 1920×800 px, 3,1 Mo
public/img/bandeau-2.png : PNG RGB sans transparence (photo probable), 1920×800 px, 3,8 Mo
public/img/bandeau-3.png : PNG RGB sans transparence (photo probable), 1920×800 px, 3,8 Mo
```

**Correction** : Pour une photo, utiliser WebP ou AVIF (ou JPEG à défaut) : le PNG est sans perte et pèse souvent 3 à 5 fois plus. Garder le PNG pour les logos et images avec transparence.

<sub>Référence : RGESN 5.1 · Règle : `green.format-image` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-005 · Services tiers chargés sans action de l'utilisateur · majeure

**Emplacements** : `index.html:8`, `index.html:10`

**Problème** : Trois traceurs tiers (Google Tag Manager/Analytics, Hotjar, Facebook Pixel) sont chargés à chaque ouverture de la page, sans action de l'utilisateur. Cela ajoute des requêtes réseau et du temps de script à chaque visite, et pose un problème de consentement (RGPD).

**Preuve** :

```html
index.html:8 : <script src="https://www.googletagmanager.com/gtag/js?id=G-4KD82LQZ1M"></script>
index.html:10 : <script src="https://connect.facebook.net/fr_FR/fbevents.js"></script>
```

**Correction** : Supprimer les traceurs non indispensables, ou ne les charger qu'après consentement explicite de l'utilisateur (bandeau de consentement, puis injection dynamique du script). Si un traceur reste nécessaire, l'utiliser en version différée (`async` ou `defer`) plutôt qu'en balise bloquante, et envisager une mesure d'audience sans cookie, côté serveur ou via un outil auto-hébergé.

<sub>Référence : RGESN 4.4 · Règle : `green.service-tiers` · Confirmé par agent LLM (claude-cli:haiku) · Source : scanner:greenit</sub>

### GREEN-006 · Le conteneur lance le serveur de développement au lieu d'un build statique · majeure

**Emplacement** : `Dockerfile:8`

**Problème** : En production, le conteneur exécute le serveur Vite de développement, qui transforme les modules à la volée et consomme plus de CPU et de mémoire qu'un simple service de fichiers statiques. Il n'y a pas d'étape de build dans l'image.

**Preuve** :

```
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
```

**Correction** : Construire l'application dans une étape dédiée (npm run build) puis servir le dossier dist/ avec un serveur statique léger, par exemple via un Dockerfile multi-étapes.

<sub>Règle : `green.dockerfile-serveur-dev` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-007 · Bibliothèque de graphiques chargée sur toutes les pages · majeure

**Emplacement** : `src/App.jsx:7`

**Problème** : Graphique est importé statiquement, ce qui inclut chart.js et react-chartjs-2 dans le bundle principal. Ces bibliothèques ne servent que sur l'onglet Statistiques, mais sont téléchargées et analysées dès la première visite de l'agenda. Même remarque pour Administration (ligne 9).

**Preuve** :

```jsx
import Graphique from "./components/Graphique";
```

**Correction** : Charger le composant à la demande avec React.lazy et Suspense (`const Graphique = lazy(() => import("./components/Graphique"))`), afin que chart.js ne soit téléchargé que lorsque l'onglet Statistiques est ouvert.

<sub>Règle : `green.module-charge-partout` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-008 · Scripts bloquants dans l'en-tête de la page · mineure

**Emplacements** : `index.html:8`, `index.html:9`, `index.html:10`

**Problème** : Scripts bloquants dans l'en-tête de la page (`<script src>` dans `<head>` sans `defer` ni `async`).

**Preuve** :

```html
index.html:8 : <script src="https://www.googletagmanager.com/gtag/js?id=G-4KD82LQZ1M"></script>
index.html:9 : <script src="https://static.hotjar.example/c/hotjar-3812044.js?sv=6"></script>
index.html:10 : <script src="https://connect.facebook.net/fr_FR/fbevents.js"></script>
```

**Correction** : Ajouter `defer` aux scripts de l'en-tête (ou les placer en fin de `<body>`) : la page s'affiche sans attendre leur téléchargement.

<sub>Référence : GreenIT 115 BP · Règle : `green.script-bloquant` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-009 · Image de base non figée et volumineuse · mineure

**Emplacement** : `Dockerfile:1`

**Problème** : La balise latest est non figée et pointe vers une image complète, lourde à télécharger et à stocker. Chaque reconstruction peut aussi tirer une version différente, ce qui gâche le cache et réduit la reproductibilité.

**Preuve** :

```
FROM node:latest
```

**Correction** : Utiliser une variante slim ou alpine d'une version LTS précise, par exemple node:20-alpine, et adapter la version aux besoins du projet.

<sub>Règle : `green.image-base-lourde` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-010 · Copie de tout le contexte avant npm install, ce qui invalide le cache des dépendances · mineure

**Emplacement** : `Dockerfile:4`

**Problème** : Le code source est copié avant l'installation des dépendances. Chaque modification d'un fichier invalide la couche npm install, qui est alors rejouée intégralement. Sans .dockerignore visible, node_modules et dist/ sont aussi envoyés dans le contexte de build.

**Preuve** :

```
COPY . .
```

**Correction** : Copier d'abord package.json et package-lock.json, exécuter npm ci, puis copier le reste du code. Ajouter un .dockerignore qui exclut node_modules et dist.

<sub>Règle : `green.cache-couches-docker` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

### GREEN-011 · Dossiers générés versionnés dans le dépôt · mineure

**Emplacement** : `dist/`

**Problème** : Dossiers générés versionnés dans le dépôt (`dist/` est présent et absent du .gitignore).

**Preuve** :

```
`dist/` est présent et absent du .gitignore
```

**Correction** : Retirer `dist/` du dépôt (`git rm -r --cached dist/`) et l'ajouter au `.gitignore` : il se régénère à l'installation ou à la compilation.

<sub>Référence : GreenIT 115 BP · Règle : `green.dossier-genere` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-012 · Trop de polices de caractères téléchargées · mineure

**Emplacement** : `index.html:7`

**Problème** : Trop de polices de caractères téléchargées (3 familles Google Fonts (Poppins, Merriweather, Caveat), 14 graisses demandées).

**Preuve** :

```html
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Poppins:wght@100;200;300;400;500;600;700;800;900&family=Merriweather:wght@300;400;700;900&family=Caveat&display=swap" />
```

**Correction** : Se limiter à 1 ou 2 familles et aux graisses réellement utilisées (400 et 700 en général), préférer les polices système (`font-family: system-ui, sans-serif`) ou auto-héberger en WOFF2 avec `font-display: swap`.

<sub>Référence : RGESN 4.8 · Règle : `green.polices` · Confirmé par mesure outil · Source : scanner:greenit</sub>

### GREEN-013 · Carrousel actif en permanence, même onglet caché · mineure

**Emplacement** : `src/components/Bandeau.jsx:13`

**Problème** : Le carrousel tourne toutes les 3 secondes sans interruption, même quand l'onglet est masqué. Chaque tick provoque un rendu inutile et une animation de fondu.

**Preuve** :

```jsx
const minuteur = setInterval(() => setCourant((c) => (c + 1) % IMAGES.length), 3000);
```

**Correction** : Suspendre le minuteur quand document.hidden est vrai (écouter l'événement visibilitychange), ou utiliser l'API Page Visibility avant de relancer setInterval.

<sub>Règle : `green.minuteur-onglet-cache` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-014 · Interrogation périodique du serveur sans contrôle de visibilité · mineure

**Emplacement** : `src/components/Graphique.jsx:16`

**Problème** : Les statistiques sont redemandées au serveur à intervalle fixe, y compris lorsque l'onglet est caché ou que l'utilisateur ne regarde pas le graphique.

**Preuve** :

```jsx
const minuteur = setInterval(charger, RAFRAICHISSEMENT_MS);
```

**Correction** : Ne rafraîchir que si document.visibilityState === 'visible' (ou arrêter le minuteur sur visibilitychange), et envisager un rafraîchissement à la demande.

<sub>Règle : `green.polling-onglet-cache` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-015 · Affiches chargées sans chargement différé · mineure

**Emplacement** : `src/components/ListeEvenements.jsx:29`

**Problème** : Toutes les affiches de la liste sont téléchargées immédiatement, y compris celles situées hors de l'écran. L'attribut loading n'est pas utilisé.

**Preuve** :

```jsx
<img src={evenement.affiche} className="affiche" />
```

**Correction** : Ajouter loading="lazy" (et des dimensions width/height pour éviter les décalages de mise en page) à l'élément img.

<sub>Règle : `green.image-hors-viewport` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-016 · Animation infinie sur chaque bouton icône · mineure

**Emplacement** : `src/styles/app.css:115`

**Problème** : La classe .bouton-icone (bouton favori de chaque carte, bouton de retour en haut) pulse indéfiniment. Chaque bouton anime le rendu en permanence, ce qui consomme du CPU/GPU et de la batterie, sans action de l'utilisateur.

**Preuve** :

```css
animation: pulsation 1.5s infinite;
```

**Correction** : Supprimer l'animation, ou la limiter à un nombre fini d'itérations ou à un état de survol/focus, et désactiver les animations via prefers-reduced-motion.

<sub>Règle : `green.animation-infinie` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-front:claude-cli:haiku</sub>

### GREEN-017 · Source maps générées dans le build de production · mineure

**Emplacement** : `vite.config.js:11`

**Problème** : Les source maps sont produites et publiées avec chaque build de production. Elles alourdissent le dossier dist/ et les transferts sans bénéfice pour les utilisateurs finaux.

**Preuve** :

```js
sourcemap: true,
```

**Correction** : Désactiver sourcemap en production, ou le limiter à l'environnement de débogage, par exemple sourcemap: process.env.NODE_ENV !== 'production'.

<sub>Règle : `green.sourcemap-production` · Confirmé par agent LLM (claude-cli:haiku) · Source : enqueteur-back:claude-cli:haiku</sub>

## Méthode

Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.

- **Inventaire** : 21 fichiers texte, 3 assets, 1 dossiers générés, 2 manifestes
- **Modèle** : `claude-cli:haiku`
- **Candidats** : 37 (dont 12 mesures certaines, non soumises au juge)
- **Appels au modèle** : 33 (+ 0 réponses en cache, 0 échecs)
- **Faux positifs écartés par le juge** : 0
- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : 0
- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : 0, doublons supprimés : 4
- **Durée** : 135 s

### Vérifications · Accessibilité

- images sans alternative textuelle (img, area, input image) (10 gabarits)
- champs de formulaire sans label (for/id, label englobant, aria-label, title) (10 gabarits)
- langue de la page (<html lang>) et zoom bloqué (meta viewport) (10 gabarits)
- hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier (10 gabarits)
- éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs (10 gabarits)
- liens et boutons sans intitulé accessible (10 gabarits)
- contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1) (1 feuilles de style)
- outline supprimé sans style de focus de remplacement (1 feuilles de style)

Limites :

- JSX/TSX : expressions {…} non évaluées ; un intitulé fourni par une variable est supposé présent
- contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent
- analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés

### Vérifications · Sécurité

- fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : 24 fichiers examinés
- .env couvert par le .gitignore racine : sans objet (le projet n'utilise pas .env)
- secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe) : 16 fichiers examinés, regex
- requêtes SQL construites par concaténation ou interpolation : 13 fichiers examinés
- rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : 13 fichiers examinés
- exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : 12 fichiers examinés
- chemin de fichier construit depuis l'entrée utilisateur (readFile, createReadStream, sendFile, download, open, send_file, include/require PHP) : 12 fichiers examinés
- CORS ouvert à toutes les origines (Access-Control-Allow-Origin *, cors() sans options, origin '*' ou true, Flask CORS(app) sans origins) : 13 fichiers examinés
- cookies sans HttpOnly ou Secure (res.cookie, set_cookie, httpOnly/secure: false, SESSION_COOKIE_* = False, document.cookie de session) : 12 fichiers examinés
- conteneurs en root ou privilégiés (Dockerfile sans USER dans l'étape finale, USER root, privileged: true, user: root) : 1 Dockerfile et 0 fichiers compose examinés
- mode debug actif (DEBUG = True, app.run(debug=True), FLASK_DEBUG/APP_DEBUG, display_errors) : 2 fichiers examinés
- mots de passe hachés en MD5/SHA1 ou comparés en clair (hashlib, createHash, CryptoJS, md5()/sha1() PHP, MessageDigest ; ==/=== entre mots de passe) : 12 fichiers examinés
- dépendances aux versions vulnérables connues (table de 9 paquets npm/PyPI, npm audit si package-lock.json) : 12 dépendances dans 1 manifestes, table
- dépendances dépréciées ou abandonnées (liste de 11 paquets : request, node-uuid, tslint, pycrypto…) : 12 dépendances examinées
- versions de dépendances non figées (*, latest, x ou vide dans package.json ; ligne de requirements*.txt sans contrainte) : 12 dépendances examinées

Limites :

- gitleaks absent : repli sur regex pour les secrets en dur
- npm audit absent ou sans package-lock.json : repli sur une liste de versions connues

### Vérifications · Green IT

- poids des images, vidéos et sons : 4 fichiers mesurés (images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)
- format des images (3 : PNG photo, GIF animé, BMP/TIFF) et des polices (0 TTF/OTF/EOT)
- dimensions réelles et affichées des images (0 balises `<img>` comparées à `width` ou au CSS)
- dépendances déclarées : 10 paquets comparés à leurs imports réels
- bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)
- compression et cache : aucun serveur trouvé dans le dépôt
- polling : 2 appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)
- requêtes pendant la saisie : 4 écouteurs `input`/`keyup`/`onChange` examinés
- requêtes dans une boucle : 6 boucles examinées (JS, Python)
- lectures en base sans limite : 0 requêtes `SELECT *` ou ORM sans filtre examinées
- polices : 1 appels Google Fonts, 0 fichiers de police locaux
- services tiers : scripts et iframes externes recensés (3 domaine(s) distinct(s))
- scripts bloquants : 3 `<script src>` dans `<head>` examinés
- lecture automatique : 0 balises `<video>`/`<audio>` et options `autoplay` du JS
- défilement infini : 0 observateurs ou écouteurs de défilement examinés
- chargement différé : 3 balises `<img>`/`<iframe>` dans les gabarits
- écouteurs scroll/resize/mousemove : 0 examinés
- capteurs et notifications : 0 appels examinés
- composants initialisés dans un élément masqué : aucun sélecteur `display: none` simple
- sessions : 0 configuration(s) `express-session` examinée(s)
- dossiers générés : 1 trouvé(s)
- poids estimé de index.html : 1,1 Ko de ressources locales, 6 requêtes dont 4 externes (4 domaine(s), poids non mesuré)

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
