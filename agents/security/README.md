# Agents d'audit sécurité

Les agents écrivent chacun un JSON dans la même enveloppe que [`agents/Template.json`](../Template.json) (et que l'agent accessibilité), pour qu'un auditeur final les lise de la même façon :

| Agent | Fichier | État | Rôle |
| --- | --- | --- | --- |
| Juge | `reports/<nom-du-depot>/agent-juge.json` | disponible | Le scanner sécurité (`auditor/axes/securite.py`), et semgrep s'il est installé, trouvent les candidats ; le juge LLM (`auditor/juge.py`) tranche chaque candidat incertain : vrai problème ? sévérité ? correction ? |
| Enquêteur | `reports/<nom-du-depot>/agent-enqueteur.json` | disponible (`--enqueteur`) | Cherche ce que les regex ratent (route sans authentification, IDOR, injection indirecte…) ; chaque extrait cité est vérifié par le code. |
| Conformité | `reports/<nom-du-depot>/agent-conformite.json` | disponible | Associe chaque finding du juge et de l'enquêteur à l'OWASP Top 10 2021, une CWE et une fiche OWASP Cheat Sheet, sans créer de finding (`findings: []`, `mappings` rempli). |

Le moteur `auditor/` est réutilisé par import, sans copie. Le dépôt audité n'est jamais exécuté ni installé : il est lu à travers l'`Inventaire`.

### Champs propres à la sécurité

- `agent` : `juge`, `enqueteur` ou `conformite`.
- `id` : `SEC-JUGE-001`, `SEC-JUGE-002`… numérotés dans l'ordre (candidats certains d'abord) ; `SEC-ENQ-001`, `SEC-ENQ-002`… pour l'enquêteur.
- `category` : toujours `securite`.
- `severity` : critique → `critical`, majeure → `high`, mineure → `medium`.
- `mappings` (agent conformité) : `finding_id`, `owasp_top10` (ex. `"A03:2021 Injection"`), `cwe` (ex. `"CWE-89"`), `cheat_sheet`, `justification`, `mapping_confidence`. Toute référence incertaine vaut `null`.

| Origine du finding | `verification` | `confidence` |
| --- | --- | --- |
| Candidat certain (fait mesurable : `.env` commité, version `*`…) | `automated` | `high` |
| Candidat confirmé par le juge LLM | `mixed` | `medium` |
| Le modèle a échoué : candidat gardé tel quel | `automated` | `low` |
| `AUDIT_LLM=aucun` : candidat non jugé | `automated` | `low` |
| Proposé par l'enquêteur et vérifié par le code | `manual` | `medium` |

Un candidat que le juge classe en faux positif n'apparaît pas.

### semgrep (optionnel)

Si `semgrep` est installé (`shutil.which`), l'agent juge le lance **en lecture seule** sur le dépôt audité et ajoute ses résultats aux candidats du scanner, avant le juge. Sinon, l'agent continue comme avant et `limitations` contient « semgrep absent, non utilisé ».

- **Commande**, sans shell : `semgrep scan --config p/owasp-top-ten --json --metrics=off --quiet <racine>`, **délai 60 s**. Rien n'est installé ni exécuté dans le dépôt ; `--metrics=off` coupe l'envoi de statistiques.
- **Réseau nécessaire** : le jeu de règles `p/owasp-top-ten` est téléchargé depuis le registre semgrep. Hors ligne, `limitations` contient « semgrep : règles p/owasp-top-ten impossibles à télécharger (réseau nécessaire…) ».
- **`--sans-semgrep`** le désactive même s'il est installé (« semgrep désactivé (--sans-semgrep) » dans `limitations`).
- Chaque résultat devient un candidat incertain `sec.semgrep-<règle>` (ex. `sec.semgrep-formatted-sql-query`), jugé comme les autres (`mixed`/`medium` si le juge confirme, `automated`/`low` sans modèle). L'extrait est la **ligne réelle** du fichier, masquée, jamais la copie de semgrep. Sévérité proposée : `ERROR`/`WARNING` → majeure, `INFO` → mineure.
- Un résultat à ±2 lignes d'un candidat du scanner (même fichier) est écarté ; un fichier hors inventaire est ignoré ; au plus 50 candidats semgrep vont au juge.
- Délai dépassé, code d'erreur, JSON illisible : aucun candidat semgrep, la raison dans `limitations`, jamais d'exception. Quand semgrep a tourné, `manual_checks` donne le nombre de résultats, de candidats envoyés et de doublons écartés.
- L'agent conformité reprend l'OWASP 2021 et la CWE des **métadonnées semgrep** (validées par les listes fermées) avant de recourir au modèle.

### Agent enquêteur

Le juge ne voit que ce que les regex ont trouvé. L'enquêteur lit les fichiers source de l'axe sécurité (code, gabarits, configuration, `Dockerfile`, `package.json`…) et cherche ce qu'aucune règle ne peut voir seule : route sensible sans authentification (`sec.route-sans-auth`), IDOR (`sec.idor`), entrée utilisateur qui atteint un usage dangereux à travers plusieurs fonctions (`sec.injection-indirecte`), SSRF, redirection ouverte, JWT non vérifié, CSRF… (liste complète dans `CONSIGNE_ENQUETEUR` de `auditor/axes/securite.py`). Il reçoit la liste des constats du juge pour ne pas les répéter.

- **Désactivé par défaut**, même avec un modèle fort : il faut `--enqueteur`. Sans l'option, ou avec `AUDIT_LLM=aucun`, `agent-enqueteur.json` est quand même écrit, sans finding, et `summary` et `limitations` disent pourquoi (« enquêteur non demandé (--enqueteur) » ou « enquêteur impossible sans modèle (AUDIT_LLM=aucun) »).
- **Envoi des fichiers au modèle** : avec `--enqueteur`, les fichiers source du dépôt, numérotés et **secrets masqués**, sont envoyés au backend de `AUDIT_LLM` par lots de 60 000 caractères. Un avertissement l'affiche avant l'envoi. Avec un petit modèle local (`ollama`), `limitations` note « petit modèle, résultats de l'enquêteur limités ».
- **Anti-hallucination** : chaque constat proposé passe par `auditor.verification.verifier_enqueteur`. Il est rejeté si son extrait n'est pas à la ligne citée (±3 lignes) ou s'il double un constat du juge (même fichier, ligne à ±2). La preuve écrite est la ligne réelle du fichier, pas la copie du modèle. `limitations` donne le nombre de constats proposés, gardés et rejetés, avec le détail extraits introuvables / doublons.
- `regles` garde la correspondance `SEC-ENQ-NNN` → règle `sec.*` pour l'agent conformité.
- Un échec du modèle n'arrête pas l'agent : un lot en échec est sauté et compté dans `limitations`, une erreur imprévue est écrite dans `limitations` et le rapport reste valide.

### Agent conformité

Il lit les findings du juge et de l'enquêteur, avec leur règle `sec.*` (`ResultatAgent.regles`), et écrit **exactement une correspondance par finding**. Il ne crée, ne modifie ni ne supprime aucun finding.

| Règle du finding | Correspondance | `mapping_confidence` | Appel au modèle |
| --- | --- | --- | --- |
| `sec.semgrep-*` (semgrep) | Métadonnées `owasp`/`cwe` de la règle semgrep, validées (catégorie 2021 de la liste fermée, `^CWE-\d+$`) ; fiche de la table si la CWE y figure. Sinon, comme une règle hors table | `high` si OWASP et CWE valides, sinon `medium` | aucun |
| Une des 15 règles du scanner | Table `CORRESPONDANCES` de `agent/referentiels.py`, identique à [`docs/securite-owasp.md`](../../docs/securite-owasp.md) (un test le vérifie) | `high` | aucun |
| Hors table (règles de l'enquêteur : `sec.ssrf`, `sec.idor`…), avec un modèle | Proposée par le modèle, validée par le code | `medium` au plus ; `low` si une valeur est refusée ou sans catégorie OWASP | un par finding |
| Hors table, `AUDIT_LLM=aucun` ou échec du modèle | `null` partout | `low` | — |

- **Un appel court par finding** (`auditor.llm.demander`, étape `conformite`) : la consigne `CONSIGNE_CONFORMITE` fait moins de 20 lignes (« n'invente jamais d'identifiant, `null` en cas de doute, ne crée aucun finding ») ; le message ne contient que la règle, le titre, l'explication et l'extrait, masqués. Le `finding_id` est posé par le code, jamais par le modèle.
- **Validation par le code** : `owasp_top10` doit être une des 10 catégories 2021 (libellé officiel anglais, ex. `"A03:2021 Injection"` ; `A03:2021-Injection` ou le code seul sont normalisés, un code et un libellé qui ne vont pas ensemble sont refusés), `cwe` doit respecter `^CWE-\d+$`, `cheat_sheet` doit être dans la liste fermée `CHEAT_SHEETS` (30 fiches de l'OWASP Cheat Sheet Series). Une valeur refusée devient `null` et la correspondance passe en `low`.
- `manual_checks` liste ce qu'il faut vérifier pour chaque correspondance incertaine (« Vérifier la catégorie OWASP de SEC-ENQ-002 », « Vérifier la CWE de … », « Vérifier la fiche OWASP Cheat Sheet de … »).
- `limitations` rappelle que l'analyse est statique et que les références incertaines restent à `null`, et compte les correspondances laissées à `null` (sans modèle, échec du modèle) et les références refusées.
- `main.py` **lève `RuntimeError`** (code de sortie non nul, `agent-conformite.json` non écrit) si le rapport de conformité contient un finding ou cite un `finding_id` inconnu, comme l'agent accessibilité.

## Installation

Depuis la racine du dépôt :

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r agents/security/requirements.txt
```

Seul `pydantic` est nécessaire. Le modèle se configure comme pour `audit.py` : variables exportées ou fichier `local.env` à la racine (jamais commité), lu automatiquement.

## Lancement

Depuis la racine du dépôt :

```bash
python agents/security/main.py <chemin-du-depot> [--enqueteur] [--sans-semgrep] [--sortie DOSSIER] [--paralleles N]
AUDIT_LLM=aucun python agents/security/main.py tests/fixtures/sec-secret-en-dur --sortie /tmp/sec
```

Les JSON sont écrits dans `<sortie>/<nom-du-depot>/agent-juge.json`, `agent-enqueteur.json` et `agent-conformite.json` (par défaut `agents/security/reports/<nom>/`, exemple versionné : `reports/sec-secret-en-dur/`), avec la trace des appels dans `trace.jsonl` à côté (ignorée par Git). Le code de sortie n'est non nul que si le chemin du dépôt est invalide ou si l'agent conformité crée un finding ou cite un finding inconnu.

## Réglages

| Réglage | Effet |
| --- | --- |
| `AUDIT_LLM` | `claude-cli`, `codex-cli`, `gemini-api`, `ollama` ou `aucun` (défaut : scanners seuls). Une valeur inconnue replie sur `aucun` et l'écrit dans `limitations`. |
| `AUDIT_MODELE` | Modèle du backend (ex. `qwen3.5:4b` pour ollama). |
| `GEMINI_API_KEY`, `OLLAMA_URL` | Selon le backend. |
| `--paralleles N` | Candidats jugés en parallèle (défaut 4, toujours 1 avec ollama). |
| `--sortie DOSSIER` | Dossier des rapports. |
| `--sans-semgrep` | N'utilise pas semgrep, même s'il est installé. |
| `--enqueteur` | Lance l'agent enquêteur (envoie les fichiers source, secrets masqués, au modèle). Désactivé par défaut, même avec un modèle fort, contrairement à `audit.py`. |

gitleaks, `npm` et semgrep sont utilisés s'ils sont installés, avec repli sur les regex (ou le scanner seul pour semgrep) sinon (voir [`docs/securite.md`](../../docs/securite.md) §5).

## Limites

- L'analyse est statique : elle ne prouve pas qu'une faille est exploitable en production.
- Sans modèle (`AUDIT_LLM=aucun`), les candidats incertains sont rapportés sans jugement : faux positifs possibles, signalés dans `limitations`.
- Le juge ne voit que ±7 lignes autour du candidat ; une validation faite ailleurs peut lui échapper.
- L'enquêteur dépend fortement du modèle : avec un petit modèle, il trouve peu et se trompe souvent (les constats inventés sont rejetés, pas les erreurs de jugement sur une ligne réelle). Ses findings sont en `verification: manual` : à relire.
- Un fichier de plus de 60 000 caractères est tronqué pour l'enquêteur ; un constat d'enquêteur proche (±2 lignes) d'un constat du juge est écarté, même s'il décrit un autre problème.
- semgrep : il faut le réseau pour télécharger `p/owasp-top-ten` ; le délai de 60 s peut être dépassé sur un gros dépôt (aucun résultat semgrep alors). Ses résultats sont jugés comme les autres, mais un doublon à ±2 lignes d'un candidat du scanner est écarté même s'il décrit un autre problème. Tests : semgrep et sa sortie sont simulés, jamais lancés.
- Les règles du scanner et leurs limites sont décrites dans [`docs/securite.md`](../../docs/securite.md). Un résultat vide ne signifie pas que le dépôt est sûr.
- Correspondances : seules les 15 règles du scanner ont une correspondance certaine. Pour une règle de l'enquêteur, la correspondance vient du modèle (au mieux `medium`) ou reste à `null` ; une référence plausible mais fausse qui passe les listes fermées (ex. une CWE voisine) n'est pas détectée. La table retient une seule catégorie et une seule CWE par règle : la seconde est citée dans `justification`.
- Aucun secret en clair : extraits, explications, corrections et justifications passent par `auditor.masquage.masquer` (4 caractères puis `****`), même si le modèle recopie une valeur.
