# Contrat d'interfaces

Ce document définit **ce que chaque module reçoit et renvoie**. Tant qu'il est respecté, les 4 membres de l'équipe et leurs agents peuvent coder en parallèle sans se gêner.

> **Statut : BROUILLON. À figer à 10h30.**
> Une fois figé, toute modification se décide à 4 (voir la règle d'or n°2 dans `AGENTS.md`).
> Pour chaque section, remplacez les `TODO(équipe)` par votre décision. Les questions en commentaire sont là pour vous aider à trancher, supprimez-les une fois la décision prise.

## 0. Stack

<!--
TODO(équipe):
- Quel langage ? Lequel les 4 maîtrisent-ils, et lequel a les meilleures
  bibliothèques pour appeler des modèles et lancer des outils externes ?
- Quelles bibliothèques autorisées ? (client LLM, validation de schéma, CLI)
- Quelles versions minimales, sur Ubuntu ET macOS ?
-->
TODO(équipe)

## 1. Format d'un constat

<!--
Le format actuel est proposé dans `.claude/skills/format-rapport/SKILL.md`
(champs, ID, échelle de sévérité). Une fois validé :
1. déplacez-le ici, sous forme de schéma (JSON Schema, dataclass, modèle pydantic…) ;
2. remplacez la section correspondante de la skill par un lien vers ce fichier.
Il ne doit exister qu'une seule source.

Questions :
- Un constat garde-t-il la trace de l'outil qui l'a trouvé (gitleaks, semgrep, agent seul) ?
- Garde-t-on un niveau de confiance ? Qui le remplit : l'outil ou l'agent ?
- Comment représente-t-on un problème présent à plusieurs emplacements ?
-->
TODO(équipe)

## 2. Interface d'un module d'axe

<!--
C'est la décision la plus importante : chacun des trois axes l'implémente.

Questions :
- Qu'est-ce qu'un module d'axe reçoit ? (chemin du dépôt ? liste de fichiers déjà filtrée ? configuration ?)
- Que renvoie-t-il ? (des candidats bruts ? des constats déjà jugés ?)
- Qui appelle l'agent qui juge : le module d'axe, ou l'orchestrateur ?
- Que se passe-t-il si un outil externe (gitleaks, axe-core…) n'est pas installé ?
- Que se passe-t-il si le modèle renvoie une réponse invalide ?
-->
TODO(équipe)

## 3. Candidat (sortie des outils, entrée des agents)

<!--
Questions :
- Quels champs a un candidat avant jugement par un agent ?
- Quel extrait de code l'agent reçoit-il : la ligne seule ? N lignes autour ? Le fichier entier ?
  (pensez à la taille de contexte de qwen3.5:4b)
-->
TODO(équipe)

## 4. Client LLM

<!--
Une seule fonction ou classe que tout le monde appelle, quel que soit le modèle derrière.

Questions :
- Quelle signature ? (messages en entrée, texte ou JSON en sortie ?)
- Comment chacun choisit-il son modèle et sa clé sans les commiter ? (variables d'environnement ? fichier local ignoré par Git ?)
- Comment obtient-on une réponse structurée de façon fiable, même avec un petit modèle
  qui ne sait pas bien appeler des outils ?
- Que fait-on en cas d'erreur réseau, de limite de débit ou de réponse vide ?
-->
TODO(équipe)

## 5. Outils donnés aux agents

<!--
Liste fermée, en lecture seule (règle d'or n°3).

Questions :
- Quelle liste ? (ex. list_files, read_file, grep, file_size, report_finding)
- Quelle signature et quelle limite de sortie pour chacun ? (un grep qui renvoie 5 000 lignes remplit le contexte)
- Comment empêche-t-on un outil de lire en dehors du dépôt audité (`../../etc/passwd`) ?
-->
TODO(équipe)

## 6. Orchestration et sorties

<!--
Questions :
- Quelle commande lance un audit, avec quels arguments ?
- Les axes tournent-ils en parallèle ou l'un après l'autre ?
- Où sont écrits les résultats ? (proposition : `rapports/<depot>/`)
- Quels fichiers sont produits ? (RAPPORT.md, constats JSON, SARIF, trace d'exécution…)
-->
TODO(équipe)

## Historique des changements

| Heure | Changement | Validé par |
| --- | --- | --- |
| | | |
