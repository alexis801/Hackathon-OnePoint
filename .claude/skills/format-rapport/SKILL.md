---
name: format-rapport
description: Format commun des constats d'audit et échelle de sévérité (critique, majeure, mineure) partagés par les trois axes (accessibilité, sécurité, green IT). À utiliser pour écrire ou fusionner un rapport d'audit, et par toute skill audit-* avant de rédiger ses constats.
---

# Format du rapport d'audit

Les trois axes produisent leurs constats dans ce format, pour que le rapport final soit cohérent : un « critique » en sécurité doit peser autant qu'un « critique » en accessibilité.

> **À valider à 4 en début de journée.** L'échelle ci-dessous est une proposition de départ. Modifiez-la ensemble, puis ne la changez plus.

## Échelle de sévérité

On juge l'**impact**, pas le type de problème.

| Sévérité | Définition | Exemples |
| --- | --- | --- |
| **critique** | Exploitable ou bloquant tout de suite : fuite de données, compromission, utilisateur empêché de faire une action essentielle, gaspillage massif sur chaque visite. | Secret de production commité, injection SQL sur une route publique, bouton « Payer » inaccessible au clavier, image de 5 Mo sur la page d'accueil |
| **majeure** | Problème réel avec un impact significatif, mais limité ou conditionnel. | Dépendance avec CVE connue, champ de formulaire sans label, contraste insuffisant sur du texte courant, requête répétée toutes les secondes |
| **mineure** | Mauvaise pratique à faible impact ou cosmétique. | Saut de niveau de titre, police chargée en trop de graisses, CORS large sur une API publique en lecture seule |

## Format d'un constat

Chaque constat contient :

- **ID** : `A11Y-001`, `SEC-001`, `GREEN-001`… numérotés par axe
- **Titre** : une ligne
- **Sévérité** : `critique`, `majeure` ou `mineure`
- **Emplacement** : `chemin/relatif/fichier.ext:ligne`. Si aucune ligne n'est pertinente, le fichier seul.
- **Problème** : ce qui ne va pas et son impact concret
- **Preuve** : un extrait court du code ou la sortie d'une commande
- **Correction** : une piste actionnable, avec un exemple de code si c'est court

Modèle Markdown :

````markdown
### SEC-001 · Clé d'API commitée en clair · critique

**Emplacement** : `public/app.js:1`

**Problème** : la clé est exposée dans le JavaScript envoyé au navigateur ; n'importe quel visiteur peut la récupérer.

**Preuve** :
```js
const API_KEY = "hk_l****";
```

**Correction** : révoquer la clé, la déplacer côté serveur dans une variable d'environnement, et faire passer les appels par le backend.
````

## Structure du rapport final

Un fichier par dépôt audité : `rapports/<nom-du-depot>/RAPPORT.md`.

1. **Titre** : `Rapport d'audit · <dépôt>`, date, outil et modèle utilisés.
2. **Synthèse** : 3 à 5 phrases, puis un tableau du nombre de constats par axe et par sévérité.
3. **À corriger en priorité** : la liste des constats `critique`, tous axes confondus, avec lien vers leur section.
4. **Accessibilité**, **Sécurité**, **Green IT** : une section par axe, constats triés par sévérité. Si un axe n'a rien donné, l'écrire et dire ce qui a été vérifié.
5. **Méthode** : ce que les agents ont examiné (types de fichiers, commandes lancées) et les limites de l'audit.
6. **Échelle de sévérité** : recopier le tableau ci-dessus.

## Règles

- **Pas de constat inventé** : on ne cite qu'un fichier réellement lu et une ligne vérifiée.
- **Secrets masqués** : jamais un secret en entier dans le rapport, seulement les 4 premiers caractères puis `****`.
- **Un problème répété = un constat** qui liste les emplacements (au-delà de 5, les 5 premiers et « + N autres »), pas 40 constats identiques.
- **Chemins relatifs** à la racine du dépôt audité.
