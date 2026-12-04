# Audit agentique · accessibilité, sécurité, green IT

Hackathon Epitech × onepoint, 4 décembre. Notre outil reçoit **n'importe quel dépôt de code** et produit un **rapport d'audit** sur trois axes : accessibilité, sécurité et green IT. Chaque constat donne un emplacement `fichier:ligne`, une sévérité (critique, majeure, mineure), une preuve et une correction.

## Les rapports

| Dépôt audité | Rapport |
| --- | --- |
| ★ `audit-finale` (covoiturage de campus) | [`rapports/audit-finale/RAPPORT.md`](rapports/audit-finale/RAPPORT.md) |
| `audit-05-piscine` (piscine municipale) | [`rapports/audit-05-piscine/RAPPORT.md`](rapports/audit-05-piscine/RAPPORT.md) |
| Autres dépôts de test | [`rapports/`](rapports/) |

## Comment ça marche

Un pipeline en 6 étapes. Le **code** explore, détecte et vérifie. Les **agents LLM** jugent, enquêtent et rédigent. Chaque axe a ses propres agents, avec leur consigne, leur périmètre et leurs pièges de faux positifs.

```
                    dépôt audité (lecture seule, jamais exécuté)
                                      │
 1. Explorer     code    inventaire.py │ fichiers, tailles des assets, manifestes, dossiers générés
                                      ▼
 2. Détecter     code    axes/*.py     │ 3 scanners déterministes (parseur HTML, regex, tailles,
                                      │ contrastes calculés…) → des CANDIDATS avec fichier:ligne
                                      ▼
 3. Juger        AGENTS  juge.py       │ un agent juge par candidat, consigne propre à son axe :
                                      │ vrai problème ? sévérité ? correction ?
                                      ▼
 4. Enquêter     AGENTS  enqueteur.py  │ un agent enquêteur par axe LIT LES FICHIERS de son axe
                                      │ et cherche ce que les règles ratent (route sans auth, IDOR,
                                      │ composant sans clavier, requêtes redondantes…)
                                      ▼
 5. Vérifier     code    verification  │ anti-hallucination : l'extrait cité par l'enquêteur existe-t-il
                                      │ à cette ligne ? sinon rejet. Doublons, regroupement par règle
                                      ▼
 6. Rapporter    AGENT   redacteur.py  │ l'agent rédacteur écrit la synthèse et l'ordre des priorités
                 code    rapport.py      RAPPORT.md · constats.json · trace.jsonl
```

### Les agents

| Agent | Combien | Ce qu'il reçoit | Ce qu'il renvoie | Ce que le code contrôle |
| --- | --- | --- | --- | --- |
| **Juge** accessibilité / sécurité / green IT | 1 consigne par axe, 1 appel par candidat (en parallèle) | Le candidat et ±7 lignes de contexte numérotées | À corriger oui/non, sévérité, problème, correction | Fichier, ligne et preuve viennent du scanner, jamais du modèle |
| **Enquêteur** accessibilité / sécurité / green IT | 1 par axe, par lots de 60 000 caractères | Les fichiers source de son axe, numérotés, et les constats déjà trouvés | De nouveaux constats avec fichier, ligne et extrait exact | Extrait introuvable à ±3 lignes : constat rejeté. Doublon : supprimé |
| **Rédacteur** | 1 par rapport | Les constats vérifiés (ID, sévérité, titre, emplacement, problème) | Synthèse et priorités commentées | Les chiffres viennent du code. Un ID inventé fait rejeter la réponse. Les critiques sont toujours en tête |

L'enquêteur est actif par défaut avec un modèle fort (`claude-cli`, `codex-cli`). Avec le petit modèle local, le pipeline s'appuie sur les scanners et le juge, qui est conçu pour lui : une question courte, une réponse JSON minuscule. Sur `audit-finale`, `qwen3.5:4b` confirme 25 candidats réels sur 27 et rejette 4 faux positifs piégés sur 4.

### Nos choix, et pourquoi

- **Les outils trouvent, les LLM jugent.** Un parseur HTML trouve à coup sûr une image sans `alt`, avec la bonne ligne. Le LLM apporte ce que le code ne sait pas faire : distinguer un vrai problème d'un faux positif, évaluer l'impact, rédiger la correction.
- **Le LLM ne choisit jamais un emplacement.** Le fichier, la ligne et la preuve viennent du code. Quand l'enquêteur propose un constat, le vérificateur contrôle que l'extrait cité existe vraiment. **Aucun constat inventé dans le rapport.**
- **N'importe quel modèle.** Un client LLM unique avec plusieurs backends : Claude Code, Codex, Ollama (et Gemini). Le pipeline de base tourne même avec un petit modèle local (`qwen3.5:4b`) : une tâche courte par appel, une réponse JSON minuscule contrainte par un schéma.
- **Des agents sans outil, par choix.** Le dépôt audité n'est pas fiable : il peut contenir des secrets ou des instructions piégées (« ignore tes consignes… »). Plutôt que de donner à nos agents un accès libre aux fichiers et au terminal, le code leur fournit exactement ce qu'ils doivent lire : un candidat, ou les fichiers de leur axe pour l'enquêteur. Les CLI tournent dans un dossier temporaire vide, sans outil : un agent manipulé ne peut ni lire ailleurs ni exécuter quoi que ce soit. Rien n'est exécuté ni installé, et les secrets sont masqués avant d'atteindre un modèle ou un rapport.
- **Reproductible et économe.** Chaque réponse de modèle est mise en cache : relancer un audit ne recoûte rien. Chaque appel est tracé dans `trace.jsonl`.

Le détail des interfaces est dans [`docs/CONTRAT.md`](docs/CONTRAT.md).

## Utilisation

Python 3.10 ou plus. Seule dépendance : `pydantic` (et `pytest` pour les tests).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Choisir son modèle : variables exportées, ou fichier local.env (ignoré par Git, voir local.env.exemple)
export AUDIT_LLM=claude-cli        # claude-cli | codex-cli | ollama | gemini-api | aucun
# export AUDIT_MODELE=haiku        # optionnel : modèle du backend (qwen3.5:4b par défaut pour ollama)

python audit.py ../audit-finale                 # audit complet, 3 axes
python audit.py ../audit-finale --sans-enqueteur   # sans la passe d'enquête (active par défaut avec claude-cli et codex-cli)
python audit.py ../audit-00-echauffement --axes securite
AUDIT_LLM=aucun python audit.py ../audit-00-echauffement   # scanners seuls, sans LLM

python verifier_rapport.py ../audit-finale      # 3 constats tirés au hasard, ligne réelle affichée
python verifier_rapport.py ../audit-finale --tous   # contrôle de tous les emplacements cités

python -m pytest                                # tests (sans réseau ni modèle)
```

Options de `audit.py` : `--axes`, `--enqueteur` (forcer l'enquête avec un petit modèle), `--sans-enqueteur`, `--paralleles N` (appels au juge en parallèle, 1 avec ollama), `--sortie DOSSIER`, `--sans-cache`.

Sorties dans `rapports/<nom-du-depot>/` :

| Fichier | Contenu |
| --- | --- |
| `RAPPORT.md` | Le rapport : synthèse, tableau axe × sévérité, priorités, constats par axe, méthode, échelle de sévérité |
| `constats.json` | Les mêmes constats, au format machine (schéma `Constat` de `auditor/contrat.py`) |
| `trace.jsonl` | Un événement par ligne : étapes, chaque appel au modèle (durée, succès), faux positifs écartés, constats rejetés |

### Outils d'IA et modèles

| Backend (`AUDIT_LLM`) | Appel | Usage chez nous |
| --- | --- | --- |
| `claude-cli` | `claude -p`, sans outil, dans un dossier temporaire vide | **Rapports finaux** (juge et enquêteur) |
| `codex-cli` | `codex exec` en lecture seule, sortie contrainte par schéma JSON | Développement, alternative |
| `ollama` | API locale, sortie contrainte par schéma JSON | Développement avec `qwen3.5:4b` : le pipeline de base est conçu pour lui |
| `gemini-api` | API compatible OpenAI de Google AI Studio | Codé, non utilisé : réservé à un compte payant d'après nos essais |
| `aucun` | Pas d'appel : les candidats sont rapportés tels quels | Développement des scanners, tests |

Les réponses sont mises en cache dans `.cache/llm/` : relancer un audit identique ne refait aucun appel.

### Organisation du code

| Fichier | Rôle |
| --- | --- |
| `audit.py` | Point d'entrée en ligne de commande |
| `auditor/contrat.py` | Modèles de données partagés (pydantic), traduction de `docs/CONTRAT.md` |
| `auditor/inventaire.py` | Étape 1 : fichiers texte filtrés, assets et tailles, manifestes, dossiers générés |
| `auditor/axes/*.py` | Étape 2 : un scanner par axe, et les consignes de ses agents |
| `auditor/juge.py` | Étape 3 : un agent par candidat, réponse `Verdict` |
| `auditor/enqueteur.py` | Étape 4 : agents enquêteurs, un par axe (actifs par défaut avec un modèle fort) |
| `auditor/verification.py` | Étape 5 : anti-hallucination, doublons, regroupement |
| `auditor/redacteur.py` | Étape 6 : agent rédacteur (synthèse, priorités) |
| `auditor/rapport.py` | Étape 6 : `RAPPORT.md` et `constats.json` |
| `auditor/llm/` | Client LLM unique : backends, extraction et validation du JSON, relances, cache |
| `auditor/masquage.py` | Masque les secrets avant tout envoi à un modèle et dans les rapports |
| `verifier_rapport.py` | Contrôle des emplacements cités par un rapport |

## Ce que l'on vérifie

| Accessibilité (WCAG 2.2 / RGAA) | Sécurité (OWASP Top 10) | Green IT (RGESN 2024, 115 bonnes pratiques) |
| --- | --- | --- |
| Images sans `alt` | Secrets et fichiers sensibles commités | Images lourdes ou au format inadapté (RGESN 5.1, 5.2, 6.4) |
| Champs de formulaire sans label | Dépendances vulnérables ou abandonnées | Dépendances obèses ou jamais importées (3.1, 6.5) |
| Hiérarchie de titres incohérente | Injections SQL et de commandes | Cache et compression absents côté serveur (6.2, 6.3, 7.1) |
| Contrastes insuffisants (ratio calculé) | XSS (`innerHTML`, `<%-` EJS…) | Polling, requêtes à chaque frappe, requêtes en boucle, `SELECT *` (4.9) |
| Éléments inutilisables au clavier, focus masqué | Configurations permissives (CORS, cookies, Docker) | Lecture automatique, défilement infini, images sans `loading="lazy"` (4.1, 4.2, 6.5) |
| `lang` manquant, zoom bloqué, liens vides | Mots de passe en clair ou mal hachés | Polices et scripts tiers superflus (4.4, 4.8) |

La méthode détaillée de chaque axe est dans `.claude/skills/audit-*/SKILL.md`.

## Limites connues

- Analyse statique uniquement : l'application n'est jamais lancée, donc pas de mesure en navigateur (contrastes calculés seulement sur les couleurs écrites en dur, pas de mesure EcoIndex).
- Sans `npm audit` ni accès réseau, les vulnérabilités de dépendances se limitent à une liste de versions connues.
- La passe d'enquête dépend de la qualité du modèle. Ses constats sont vérifiés, mais un modèle faible en trouve moins.

---

## Plan de la journée (équipe)

> Section de travail : à retirer ou à réduire avant le rendu de 16h30.

### Décisions prises

1. **Python + pydantic**, bibliothèque standard pour le reste. Outils externes optionnels.
2. **Client LLM multi-backends** : `claude-cli`, `codex-cli`, `gemini-api` (finalement inutilisable sans compte payant), `ollama` (dénominateur commun de l'équipe), `aucun`. Chacun développe avec le modèle qu'il a.
3. **Aucun outil pour les agents en v1.** Le juge reçoit un candidat et son contexte. L'enquêteur (optionnel) reçoit les fichiers de son axe, et le code vérifie chacun de ses constats.
4. **Rapports finaux générés avec le modèle le plus fort** (Claude), sur un compte qui a encore du quota.

### Jalons

| Heure | Jalon | Critère de réussite |
| --- | --- | --- |
| **11h00** | Contrat validé à 4 | `docs/CONTRAT.md` figé, statut changé |
| **11h30** | Squelette sur `main` (P4) | `AUDIT_LLM=aucun python audit.py ../audit-00-echauffement` produit un `RAPPORT.md` (même vide) |
| **12h15** | Premier audit de bout en bout | Chaque axe a au moins 3 règles. Rapport sur `audit-finale` avec un vrai LLM, **commité** |
| 12h30–13h30 | Pause | |
| **15h00** | Enquêteur et vérification | `--enqueteur` fonctionne, les constats inventés sont rejetés |
| **15h30** | Gel des fonctionnalités | Plus que des corrections de bugs et de prompts |
| **16h15** | Rapports finaux | `audit-finale` et `audit-05-piscine` générés avec Claude, 3 constats par rapport vérifiés à la main |
| **16h30** | Rendu poussé | `/rendu-hackathon` passé, tout est sur `main` |
| 17h00 | Fin des commits | Rien de nouveau après 16h30 |

### P4 · Intégration (le chemin critique, tout le monde en dépend)

Dans cet ordre :

1. `contrat.py` (modèles pydantic), `requirements.txt`, `.gitignore` (`local.env`, `.cache/`, dépôts clonés), **poussés en premier** pour que P1, P2 et P3 puissent importer.
2. `inventaire.py`, `audit.py` et `orchestrateur.py` avec le backend `aucun` : squelette de bout en bout (jalon 11h30).
3. `rapport.py` : RAPPORT.md conforme à la skill `format-rapport`.
4. `llm/` : `demander()`, extraction du JSON, relance sur erreur de validation, cache, puis les backends `claude-cli`, `gemini-api`, `codex-cli` et `ollama`.
5. `juge.py`, puis `verification.py` (regroupement, doublons).
6. `enqueteur.py` et la vérification des extraits.
7. Ce README, `AGENTS.md` (commandes), puis les rapports finaux.

### P1 · Accessibilité · P2 · Sécurité · P3 · Green IT

Chacun dans `auditor/axes/<axe>.py`, selon l'interface de la section 2 du contrat. **Jusqu'à 11h30, codez contre `contrat.py` et testez votre `trouver_candidats()` seul**, avec un petit script ou `pytest` sur `tests/fixtures/`. Il n'est pas nécessaire d'attendre l'orchestrateur.

Règles par ordre de priorité (les 3 premières avant 12h15) :

| P1 · Accessibilité | P2 · Sécurité | P3 · Green IT |
| --- | --- | --- |
| 1. `img` sans `alt` | 1. Fichiers sensibles (`.env`, `*.db`, clés) commités, `.env` absent du `.gitignore` | 1. Images : poids (seuils de la skill) **et** format (photo en PNG, GIF animé) · RGESN 5.1, 5.2 |
| 2. Champs sans label | 2. Motifs de secrets dans le code (**masqués**) | 2. Dépendances lourdes ou jamais importées · RGESN 3.1, 6.5 |
| 3. `<html>` sans `lang`, zoom bloqué | 3. SQL concaténé ou en template literal | 3. Cache et compression absents (`Cache-Control`, `compression`, `gzip`) · RGESN 6.2, 6.3, 7.1 |
| 4. Hiérarchie des titres | 4. XSS : `innerHTML`, `<%-` en EJS, `dangerouslySetInnerHTML` | 4. Requêtes répétées : `setInterval` + `fetch`, `input`/`keyup` + `fetch` sans debounce · RGESN 4.9 |
| 5. `onclick` sur `div`/`span`, `outline: none` | 5. `exec`/`eval`, chemins construits depuis l'entrée | 5. Requêtes dans une boucle (N+1), `SELECT *` sans `LIMIT` ni pagination |
| 6. Liens et boutons vides | 6. CORS ouvert, cookies sans `httpOnly`, Docker en root | 6. Polices (> 2 familles ou trop de graisses) et scripts tiers, `script` sans `defer` · RGESN 4.4, 4.8 |
| 7. Contrastes (couleurs littérales, ratio calculé) | 7. Mots de passe en clair, MD5/SHA1, versions de dépendances connues | 7. `autoplay`, défilement infini, images sans `loading="lazy"` · RGESN 4.1, 4.2, 6.5 |
| | | Bonus : dossiers générés commités, poids total par page (6.1), géolocalisation et notifications au chargement (4.13, 6.6), appels LLM sans cache (4.12, 9.7) |
| + `CONSIGNE_JUGE` et `CONSIGNE_ENQUETEUR` (≤ 20 lignes chacune) | + idem | + idem |

**Méthode pour chaque règle** : écris un mini-cas piégé dans `tests/fixtures/`, le test, puis la règle. Vérifie ensuite sur `audit-00` à `audit-04` qu'elle ne produit pas de faux positifs en masse.

**À partir de 15h00** : P1, P2 et P3 relisent les rapports de `audit-finale` et `audit-05-piscine`, chacun pour son axe. Ils cherchent ce qui manque et ce qui est faux, puis corrigent les règles et les consignes.

### Règles de survie

- **Commit et push toutes les 30 à 45 minutes**, avec `git pull --rebase` avant.
- **Gardez du quota** : développez avec `AUDIT_LLM=aucun` ou `ollama`. Gardez au moins un compte Claude presque intact pour les rapports finaux de 16h.
- **Bloqué plus de 15 minutes ? Écrivez-le dans `TACHES.md`** et prévenez l'équipe.
