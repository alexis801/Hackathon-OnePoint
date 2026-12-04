# Hackathon Epitech × onepoint

Vendredi 4 décembre, chez onepoint, 29 rue des Sablons, Paris. Accueil dès 9h00.

## La mission

Construire, en équipe, un **agent ou un workflow agentique** dont l'objectif est de **générer un rapport d'audit** d'un dépôt de code sur trois axes : **accessibilité, sécurité et green IT**.

Un ou plusieurs agents pilotent un modèle de langage à travers un **harness** (l'outil qui leur donne accès aux fichiers et au terminal) pour explorer le dépôt, repérer les mauvaises pratiques et écrire le rapport. Une fois lancés, les agents travaillent seuls : ce sont eux qui lisent les fichiers, pas vous.

Les dépôts à auditer sont fournis par l'orga le jour J.

### Les trois étapes

| | Étape | Ce que font les agents |
| --- | --- | --- |
| a | Explorer | Parcourir le dépôt : arborescence, pages, scripts, dépendances, configuration. |
| b | Détecter | Repérer des problèmes concrets sur les trois axes, avec le fichier et la ligne quand c'est possible. |
| c | Rapporter | Générer le rapport : chaque mauvaise pratique classée par axe, avec une sévérité (critique, majeure, mineure) et une piste de correction. |

Le rapport est le **livrable principal**, au format de votre choix, commité dans votre dépôt GitHub. Il peut indiquer une sévérité pour chaque mauvaise pratique, pour distinguer l'urgent du cosmétique.

## Les trois axes

### 01 · Accessibilité

- images sans attribut `alt`
- champs de formulaire sans label
- hiérarchie de titres incohérente
- contrastes insuffisants
- éléments inutilisables au clavier

### 02 · Sécurité

- secrets et clés d'API commités
- dépendances vulnérables ou abandonnées
- entrées utilisateur non validées
- injections (SQL, commandes, XSS)
- configurations trop permissives

### 03 · Green IT

- images et assets trop lourds
- dépendances obèses pour trois fonctions
- requêtes réseau inutiles ou répétées
- boucles et traitements coûteux
- polices et scripts tiers superflus

## Les règles

1. **L'outil d'IA est libre** : Codex, Claude, un modèle local, chaque équipe travaille avec ce qu'elle veut.
2. **Une stack locale offerte** : pour ne pas brûler vos abonnements, l'orga propose Ollama + `qwen3.5:4b`, à installer avant le jour J. C'est la seule stack qu'elle dépanne sur place.
3. **Pas d'excuse de setup** : « J'ai plus de tokens », « mon IA ne répond plus » : pas accepté.
4. **Le harness est libre** : en gratuit et open source, OpenCode et Hermes sont de bonnes solutions, mais tout harness est accepté.
5. **Les trois axes comptent** : le rapport couvre accessibilité, sécurité et green IT, pas seulement votre préféré.
6. **Le rendu** : le dernier commit poussé **avant 17h00** sur votre dépôt GitHub est évalué. Il contient le code de vos agents et les résultats de vos prompts. Pas de démo ni de présentation.

## Ce que vous livrez

- [ ] Le code de votre agent ou de votre workflow agentique, dans un dépôt GitHub
- [ ] Les résultats produits par vos agents sur le dépôt cible, commités dans ce même dépôt

## L'évaluation

Les critères sont présentés au briefing, le jour J. Le jury évalue le dernier commit avant 17h00 : le code des agents et les résultats qu'ils ont produits sur les trois axes. Gagnants annoncés à 17h30 (trophée et médailles).

## Déroulé de la journée

| Heure | Étape |
| --- | --- |
| 9h00 | Accueil et café |
| 9h30 | Briefing : sujet, règles, critères d'évaluation |
| 10h00 | Formation des équipes, chaque équipe vérifie que son outil d'IA est prêt |
| 10h30 | Développement. Premier objectif : un agent qui lit le dépôt et sort quelque chose, même modeste |
| 12h30 | Pause déjeuner |
| 13h30 | Développement, dernière ligne droite : on consolide, on teste le rapport sur un vrai dépôt |
| **17h00** | **Fin des commits et rendu** |
| 17h30 | Résultats et clôture |

## Conseils de l'orga

1. **Commence petit** : un axe, un dépôt minuscule, un rapport de trois lignes. Tu élargiras ensuite.
2. **Teste tôt, teste souvent** : un agent qui tourne à 11h vaut mieux qu'un agent parfait à 16h.
3. **Petit modèle, petites tâches** : `qwen3.5:4b` se perd dans les consignes longues. Donne-lui une seule tâche courte à la fois (un fichier, un axe) et laisse ton code ou ton workflow enchaîner les étapes.
4. **Surveille la mémoire** : `ollama ps` montre ce que le modèle consomme. Si la machine rame, ferme le reste.

## Check-list

- [ ] Un portable et son chargeur
- [ ] Un outil d'IA qui tiendra toute la journée (service habituel ou stack locale)
- [ ] Si stack locale : Ollama installé, modèle téléchargé (4,7 Go, pas sur le Wi-Fi de l'événement), harness testé avec
- [ ] Git et l'environnement de dev habituel
- [ ] Un compte GitHub pour pousser le rendu
