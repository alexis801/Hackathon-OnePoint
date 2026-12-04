# Audit accessibilité : audit-00-echauffement

## Résumé

L’audit statique de `index.html` et `style.css` révèle plusieurs problèmes avérés concernant la structure sémantique, les alternatives textuelles, les formulaires, le clavier, le focus et les contrastes. Le fichier `script.js` est référencé mais absent de la liste des fichiers du projet, ce qui compromet également le fonctionnement des contenus dynamiques.

## Problèmes détectés

### WCAG 1.3.1 — Information et relations / structure des titres

- **Gravité :** medium
- **Fichier :** `index.html`
- **Ligne :** 24
- **Élément :** `<h4>Bienvenue</h4>`
- **Confiance :** high

**Description :** Le premier titre de section est un niveau 4 alors que la page commence par un <h1> et que les autres sections utilisent des <h2>. Cette hiérarchie saute des niveaux et rend la structure de la page moins compréhensible pour les utilisateurs de technologies d’assistance.

**Correction proposée :** Remplacer <h4> par un niveau cohérent, probablement <h2>, puis vérifier la hiérarchie globale des titres.

### WCAG 1.3.1 — Langue de la page

- **Gravité :** high
- **Fichier :** `index.html`
- **Ligne :** 2
- **Élément :** `<html>`
- **Confiance :** high

**Description :** L’élément racine ne possède pas d’attribut `lang`. Les lecteurs d’écran ne peuvent donc pas déterminer explicitement que le contenu est en français.

**Correction proposée :** Ajouter `lang="fr"` sur l’élément `<html>`.

### WCAG 1.1.1 — Contenu non textuel

- **Gravité :** high
- **Fichier :** `index.html`
- **Ligne :** 13
- **Élément :** `<img class="logo">`
- **Confiance :** high

**Description :** Le logo n’a pas d’attribut `alt`. Son contenu et sa fonction ne sont pas exposés aux utilisateurs de lecteurs d’écran.

**Correction proposée :** Ajouter une alternative pertinente, par exemple `alt="Au Fournil des Lilas"`. Si le logo est purement décoratif et que le nom est déjà équivalent et immédiatement associé, utiliser `alt=""`.

### WCAG 2.1.1 et 4.1.2 — Utilisation au clavier et nom, rôle, valeur

- **Gravité :** high
- **Fichier :** `index.html`
- **Ligne :** 40
- **Élément :** `<div class="bouton" onclick="ouvrirCommande()">`
- **Confiance :** high

**Description :** Un `<div>` avec `onclick` n’est pas nativement accessible au clavier et n’expose pas le rôle de bouton. Les utilisateurs naviguant avec Tab ne disposent pas d’un contrôle activable de manière standard.

**Correction proposée :** Utiliser `<button type="button" onclick="ouvrirCommande()">Commander</button>`. Si un composant non natif est maintenu, il faudrait au minimum gérer le focus, `role="button"` et les événements clavier, mais le bouton natif est préférable.

### WCAG 1.3.1 et 3.3.2 — Étiquettes ou instructions

- **Gravité :** high
- **Fichier :** `index.html`
- **Ligne :** 49
- **Élément :** `<input type="email">`
- **Confiance :** high

**Description :** Le champ e-mail ne possède pas de `<label>` associé. Le placeholder seul ne constitue pas une étiquette suffisamment robuste, notamment lorsque la valeur est saisie ou pour les lecteurs d’écran.

**Correction proposée :** Ajouter un `<label for="email">Votre adresse e-mail</label>` et un `id="email"` correspondant sur l’input. Conserver éventuellement le placeholder comme exemple, pas comme seule étiquette.

### WCAG 2.4.7 — Visibilité du focus

- **Gravité :** high
- **Fichier :** `style.css`
- **Ligne :** 63
- **Élément :** `input:focus, button:focus`
- **Confiance :** high

**Description :** La règle supprime explicitement l’indicateur de focus avec `outline: none`, sans fournir de style de remplacement. Les utilisateurs au clavier peuvent perdre la position courante dans l’interface.

**Correction proposée :** Supprimer `outline: none` et définir un indicateur suffisamment visible, par exemple `outline: 3px solid #...; outline-offset: 2px;`, avec un contraste adapté.

### WCAG 1.4.3 — Contraste minimum

- **Gravité :** high
- **Fichier :** `style.css`
- **Ligne :** 28
- **Élément :** `.slogan`
- **Confiance :** high

**Description :** La couleur `#c9bfb3` est utilisée pour du texte sur le fond `#fffaf2`. Le contraste est insuffisant pour du texte courant selon le seuil AA.

**Correction proposée :** Choisir une couleur plus foncée et vérifier un ratio d’au moins 4,5:1 pour du texte normal (ou 3:1 pour un grand texte).

### WCAG 1.4.3 — Contraste minimum

- **Gravité :** high
- **Fichier :** `style.css`
- **Ligne :** 77
- **Élément :** `.mentions`
- **Confiance :** high

**Description :** La couleur `#d8d0c6` appliquée aux mentions sur le fond clair est très peu contrastée. Le texte du pied de page risque d’être difficilement lisible, notamment pour les personnes malvoyantes.

**Correction proposée :** Remplacer cette couleur par une teinte nettement plus foncée et vérifier le ratio de contraste avec le fond réel.

### WCAG 4.1.2 — Fonctionnement des composants et contenu dynamique

- **Gravité :** medium
- **Fichier :** `index.html`
- **Ligne :** 64
- **Élément :** `<script src="script.js"></script>`
- **Confiance :** high

**Description :** Le projet référence `script.js`, mais ce fichier n’apparaît pas dans les fichiers disponibles. Les fonctions et contenus associés (`ouvrirCommande()`, le statut d’ouverture, les horaires, le formulaire et potentiellement la carte) risquent donc de ne pas fonctionner, ce qui affecte l’accès aux informations et aux commandes pour tous les utilisateurs.

**Correction proposée :** Ajouter et vérifier `script.js`, ou supprimer la référence si elle est obsolète. Tester ensuite l’annonce et la mise à jour des contenus dynamiques, notamment avec un lecteur d’écran.
