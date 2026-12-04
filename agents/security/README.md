# Agents d'audit sécurité

Les agents écrivent chacun un JSON dans la même enveloppe que [`agents/Template.json`](../Template.json) (et que l'agent accessibilité), pour qu'un auditeur final les lise de la même façon :

| Agent | Fichier | État | Rôle |
| --- | --- | --- | --- |
| Juge | `reports/<nom-du-depot>/agent-juge.json` | disponible | Le scanner sécurité (`auditor/axes/securite.py`) trouve les candidats ; le juge LLM (`auditor/juge.py`) tranche chaque candidat incertain : vrai problème ? sévérité ? correction ? |
| Enquêteur | `reports/<nom-du-depot>/agent-enqueteur.json` | disponible (`--enqueteur`) | Cherche ce que les regex ratent (route sans authentification, IDOR, injection indirecte…) ; chaque extrait cité est vérifié par le code. |
| Conformité | `agent-conformite.json` | à venir | Associe chaque finding à l'OWASP Top 10, une CWE et une fiche OWASP Cheat Sheet, sans créer de finding. |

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

### Agent enquêteur

Le juge ne voit que ce que les regex ont trouvé. L'enquêteur lit les fichiers source de l'axe sécurité (code, gabarits, configuration, `Dockerfile`, `package.json`…) et cherche ce qu'aucune règle ne peut voir seule : route sensible sans authentification (`sec.route-sans-auth`), IDOR (`sec.idor`), entrée utilisateur qui atteint un usage dangereux à travers plusieurs fonctions (`sec.injection-indirecte`), SSRF, redirection ouverte, JWT non vérifié, CSRF… (liste complète dans `CONSIGNE_ENQUETEUR` de `auditor/axes/securite.py`). Il reçoit la liste des constats du juge pour ne pas les répéter.

- **Désactivé par défaut**, même avec un modèle fort : il faut `--enqueteur`. Sans l'option, ou avec `AUDIT_LLM=aucun`, `agent-enqueteur.json` est quand même écrit, sans finding, et `summary` et `limitations` disent pourquoi (« enquêteur non demandé (--enqueteur) » ou « enquêteur impossible sans modèle (AUDIT_LLM=aucun) »).
- **Envoi des fichiers au modèle** : avec `--enqueteur`, les fichiers source du dépôt, numérotés et **secrets masqués**, sont envoyés au backend de `AUDIT_LLM` par lots de 60 000 caractères. Un avertissement l'affiche avant l'envoi. Avec un petit modèle local (`ollama`), `limitations` note « petit modèle, résultats de l'enquêteur limités ».
- **Anti-hallucination** : chaque constat proposé passe par `auditor.verification.verifier_enqueteur`. Il est rejeté si son extrait n'est pas à la ligne citée (±3 lignes) ou s'il double un constat du juge (même fichier, ligne à ±2). La preuve écrite est la ligne réelle du fichier, pas la copie du modèle. `limitations` donne le nombre de constats proposés, gardés et rejetés, avec le détail extraits introuvables / doublons.
- `regles` garde la correspondance `SEC-ENQ-NNN` → règle `sec.*` pour l'agent conformité.
- Un échec du modèle n'arrête pas l'agent : un lot en échec est sauté et compté dans `limitations`, une erreur imprévue est écrite dans `limitations` et le rapport reste valide.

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
python agents/security/main.py <chemin-du-depot> [--enqueteur] [--sortie DOSSIER] [--paralleles N]
AUDIT_LLM=aucun python agents/security/main.py tests/fixtures/sec-secret-en-dur --sortie /tmp/sec
```

Les JSON sont écrits dans `<sortie>/<nom-du-depot>/agent-juge.json` et `agent-enqueteur.json` (par défaut `agents/security/reports/<nom>/`), avec la trace des appels dans `trace.jsonl` à côté (ignorée par Git). Le code de sortie n'est non nul que si le chemin du dépôt est invalide.

## Réglages

| Réglage | Effet |
| --- | --- |
| `AUDIT_LLM` | `claude-cli`, `codex-cli`, `gemini-api`, `ollama` ou `aucun` (défaut : scanners seuls). Une valeur inconnue replie sur `aucun` et l'écrit dans `limitations`. |
| `AUDIT_MODELE` | Modèle du backend (ex. `qwen3.5:4b` pour ollama). |
| `GEMINI_API_KEY`, `OLLAMA_URL` | Selon le backend. |
| `--paralleles N` | Candidats jugés en parallèle (défaut 4, toujours 1 avec ollama). |
| `--sortie DOSSIER` | Dossier des rapports. |
| `--enqueteur` | Lance l'agent enquêteur (envoie les fichiers source, secrets masqués, au modèle). Désactivé par défaut, même avec un modèle fort, contrairement à `audit.py`. |

gitleaks et `npm` sont utilisés s'ils sont installés, avec repli sur les regex sinon (voir [`docs/securite.md`](../../docs/securite.md) §5).

## Limites

- L'analyse est statique : elle ne prouve pas qu'une faille est exploitable en production.
- Sans modèle (`AUDIT_LLM=aucun`), les candidats incertains sont rapportés sans jugement : faux positifs possibles, signalés dans `limitations`.
- Le juge ne voit que ±7 lignes autour du candidat ; une validation faite ailleurs peut lui échapper.
- L'enquêteur dépend fortement du modèle : avec un petit modèle, il trouve peu et se trompe souvent (les constats inventés sont rejetés, pas les erreurs de jugement sur une ligne réelle). Ses findings sont en `verification: manual` : à relire.
- Un fichier de plus de 60 000 caractères est tronqué pour l'enquêteur ; un constat d'enquêteur proche (±2 lignes) d'un constat du juge est écarté, même s'il décrit un autre problème.
- Les règles du scanner et leurs limites sont décrites dans [`docs/securite.md`](../../docs/securite.md). Un résultat vide ne signifie pas que le dépôt est sûr.
- Aucun secret en clair : extraits, explications et corrections passent par `auditor.masquage.masquer` (4 caractères puis `****`), même si le modèle recopie une valeur.
