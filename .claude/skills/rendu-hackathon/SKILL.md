---
name: rendu-hackathon
description: Check-list de rendu du hackathon Epitech × onepoint avant 17h00 - rapports commités, trois axes couverts, README, push GitHub. À lancer avec /rendu-hackathon avant le dernier commit.
disable-model-invocation: true
---

# Check-list de rendu (avant 17h00)

Le jury évalue **le dernier commit poussé sur GitHub avant 17h00** : le code des agents et les résultats produits. Pas de démo ni de présentation. Passe chaque point, vérifie-le réellement (commande ou lecture de fichier), puis affiche un tableau ✅ / ❌ avec ce qu'il reste à faire.

## 1. Résultats des agents

- [ ] Un rapport existe pour **chaque dépôt cible** fourni par l'orga (`rapports/<depot>/RAPPORT.md`).
- [ ] Chaque rapport couvre **les trois axes** : accessibilité, sécurité, green IT (règle n°5). Un axe vide doit dire ce qui a été vérifié.
- [ ] Chaque constat a un emplacement `fichier:ligne`, une sévérité (`critique`/`majeure`/`mineure`) et une correction (voir la skill `format-rapport`).
- [ ] **Vérification par échantillon** : ouvre 3 constats au hasard dans le dépôt cible et confirme que le fichier et la ligne existent et que le problème est réel.
- [ ] Aucun secret en clair dans les rapports (`grep -rnE '(sk_live|AKIA|ghp_|-----BEGIN)' rapports/`).

## 2. Code des agents

- [ ] Le code des agents ou du workflow est commité (prompts, skills, agents, scripts).
- [ ] Le `README.md` explique en quelques lignes : l'architecture du workflow, l'outil d'IA et le modèle utilisés, la commande pour relancer un audit.
- [ ] Les dépôts cibles clonés ne sont **pas** commités en entier (seulement les rapports), sauf demande de l'orga.
- [ ] Aucun fichier personnel ou secret : `.env`, `.claude/settings.local.json`, clés d'API.

## 3. Git

- [ ] `git status` est propre, tout est commité.
- [ ] `git log origin/main..main` est vide : tout est poussé.
- [ ] Le dernier commit est visible sur GitHub (`gh repo view --web` ou `git ls-remote origin`).
- [ ] Le dépôt est accessible au jury (public, ou jury invité).

Rappel : viser un push de sécurité vers **16h30**, puis seulement des améliorations.
