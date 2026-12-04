# Agents d'audit sécurité

Les agents écrivent chacun un JSON dans la même enveloppe que [`agents/Template.json`](../Template.json) (et que l'agent accessibilité), pour qu'un auditeur final les lise de la même façon :

| Agent | Fichier | État | Rôle |
| --- | --- | --- | --- |
| Juge | `reports/<nom-du-depot>/agent-juge.json` | disponible | Le scanner sécurité (`auditor/axes/securite.py`) trouve les candidats ; le juge LLM (`auditor/juge.py`) tranche chaque candidat incertain : vrai problème ? sévérité ? correction ? |
| Enquêteur | `agent-enqueteur.json` | à venir | Cherche ce que les regex ratent (route sans authentification, IDOR…), chaque extrait cité est vérifié par le code. |
| Conformité | `agent-conformite.json` | à venir | Associe chaque finding à l'OWASP Top 10, une CWE et une fiche OWASP Cheat Sheet, sans créer de finding. |

Le moteur `auditor/` est réutilisé par import, sans copie. Le dépôt audité n'est jamais exécuté ni installé : il est lu à travers l'`Inventaire`.

### Champs propres à la sécurité

- `agent` : `juge`, `enqueteur` ou `conformite`.
- `id` : `SEC-JUGE-001`, `SEC-JUGE-002`… numérotés dans l'ordre (candidats certains d'abord).
- `category` : toujours `securite`.
- `severity` : critique → `critical`, majeure → `high`, mineure → `medium`.
- `mappings` (agent conformité) : `finding_id`, `owasp_top10` (ex. `"A03:2021 Injection"`), `cwe` (ex. `"CWE-89"`), `cheat_sheet`, `justification`, `mapping_confidence`. Toute référence incertaine vaut `null`.

| Origine du finding | `verification` | `confidence` |
| --- | --- | --- |
| Candidat certain (fait mesurable : `.env` commité, version `*`…) | `automated` | `high` |
| Candidat confirmé par le juge LLM | `mixed` | `medium` |
| Le modèle a échoué : candidat gardé tel quel | `automated` | `low` |
| `AUDIT_LLM=aucun` : candidat non jugé | `automated` | `low` |

Un candidat que le juge classe en faux positif n'apparaît pas.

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

Le JSON est écrit dans `<sortie>/<nom-du-depot>/agent-juge.json` (par défaut `agents/security/reports/<nom>/`), avec la trace des appels dans `trace.jsonl` à côté (ignorée par Git). Le code de sortie n'est non nul que si le chemin du dépôt est invalide.

## Réglages

| Réglage | Effet |
| --- | --- |
| `AUDIT_LLM` | `claude-cli`, `codex-cli`, `gemini-api`, `ollama` ou `aucun` (défaut : scanners seuls). Une valeur inconnue replie sur `aucun` et l'écrit dans `limitations`. |
| `AUDIT_MODELE` | Modèle du backend (ex. `qwen3.5:4b` pour ollama). |
| `GEMINI_API_KEY`, `OLLAMA_URL` | Selon le backend. |
| `--paralleles N` | Candidats jugés en parallèle (défaut 4, toujours 1 avec ollama). |
| `--sortie DOSSIER` | Dossier des rapports. |
| `--enqueteur` | Réservé à l'agent enquêteur, pas encore disponible : l'option est notée dans `limitations`. L'enquêteur reste désactivé par défaut, même avec un modèle fort. |

gitleaks et `npm` sont utilisés s'ils sont installés, avec repli sur les regex sinon (voir [`docs/securite.md`](../../docs/securite.md) §5).

## Limites

- L'analyse est statique : elle ne prouve pas qu'une faille est exploitable en production.
- Sans modèle (`AUDIT_LLM=aucun`), les candidats incertains sont rapportés sans jugement : faux positifs possibles, signalés dans `limitations`.
- Le juge ne voit que ±7 lignes autour du candidat ; une validation faite ailleurs peut lui échapper.
- Les règles du scanner et leurs limites sont décrites dans [`docs/securite.md`](../../docs/securite.md). Un résultat vide ne signifie pas que le dépôt est sûr.
- Aucun secret en clair : extraits, explications et corrections passent par `auditor.masquage.masquer` (4 caractères puis `****`), même si le modèle recopie une valeur.
