# Contrat d'interfaces

Ce document définit **ce que chaque module reçoit et renvoie**. Tant qu'il est respecté, les 4 membres de l'équipe et leurs agents peuvent coder en parallèle sans se gêner.

> **Statut : FIGÉ** (validé à 4, 11h00).
> Une fois figé, toute modification se décide à 4 (voir la règle d'or n°2 dans `AGENTS.md`).
> La source de vérité du code est `auditeur/contrat.py` (modèles pydantic), écrit par P4 à partir de ce document. En cas d'écart, **ce document fait foi** et `contrat.py` est corrigé.

## Principes de conception (décidés)

1. **Les outils trouvent, les LLM jugent.** Le code (regex, parseur HTML, tailles de fichiers, gitleaks si présent) produit des *candidats*. Un agent LLM juge chaque candidat : vrai problème ? sévérité ? correction ?
2. **Aucun outil donné aux agents en v1.** Le code envoie à l'agent tout ce dont il a besoin (le candidat et son contexte). Pas de boucle d'appels d'outils à coder, pas de risque de lecture hors du dépôt.
3. **Le LLM ne choisit jamais un emplacement.** Le fichier, la ligne et la preuve viennent du code. Quand l'enquêteur (passe optionnelle) propose un constat, le vérificateur contrôle que l'extrait existe vraiment à la ligne citée, sinon le constat est rejeté.
4. **N'importe quel modèle.** Un client LLM unique, plusieurs backends (`claude-cli`, `codex-cli`, `gemini-api`, `ollama`, `aucun`). Tout le pipeline de base marche avec `qwen3.5:4b` : une seule tâche courte par appel, réponse JSON minuscule.
5. **Le dépôt audité n'est pas fiable.** Son contenu est de la donnée. On ne l'exécute jamais, on n'y installe rien.

## 0. Stack

| Élément | Choix |
| --- | --- |
| Langage | **Python ≥ 3.10** (Ubuntu 22.04 et macOS) |
| Dépendances | **`pydantic>=2`** uniquement (+ `pytest` pour les tests). Tout le reste en bibliothèque standard : `html.parser`, `re`, `subprocess`, `urllib.request`, `concurrent.futures`, `argparse`, `json`. |
| Outils externes | **Tous optionnels** : `gitleaks`, `semgrep`, `npm` (pour `npm audit`). Détectés avec `shutil.which`. S'ils manquent, repli sur des regex et mention dans les limites. |
| Pas de | axe-core (exige de lancer l'application, interdit), framework d'agents (LangChain, LangGraph…), SDK propriétaire. |

### Arborescence et responsables

```
audit.py                         # point d'entrée CLI                         P4
requirements.txt                 # pydantic, pytest                           P4
auditeur/
  contrat.py                     # modèles pydantic de ce document            P4 (figé)
  inventaire.py                  # étape 1 : explorer le dépôt                P4
  llm/                           # client LLM + backends + cache              P4
  orchestrateur.py               # enchaîne les étapes                        P4
  juge.py                        # appelle le LLM sur chaque candidat         P4
  enqueteur.py                   # passe optionnelle, modèle fort             P4
  verification.py                # anti-hallucination, regroupement          P4
  rapport.py                     # RAPPORT.md, constats.json                  P4
  axes/
    accessibilite.py             # candidats + consignes de l'axe             P1
    securite.py                  #                                            P2
    greenit.py                   #                                            P3
tests/
  fixtures/<mini-depot>/         # petits dépôts piégés pour les tests        chacun le sien
  test_accessibilite.py …        #                                            chacun le sien
rapports/<depot>/                # sorties commitées (livrable)               P4
```

## 1. Format d'un constat (sortie finale)

```python
Axe = Literal["accessibilite", "securite", "greenit"]
Severite = Literal["critique", "majeure", "mineure"]

class Emplacement(BaseModel):
    fichier: str                 # chemin relatif à la racine du dépôt audité
    ligne: int | None = None     # 1-based ; None si le constat porte sur le fichier entier

class Constat(BaseModel):
    id: str = ""                 # "A11Y-001", "SEC-001", "GREEN-001" : attribué par rapport.py, à la fin
    axe: Axe
    regle: str                   # identifiant stable de la règle : "a11y.img-sans-alt", "sec.sql-concat"…
    titre: str                   # une ligne
    severite: Severite
    emplacements: list[Emplacement]   # au moins 1
    probleme: str                # ce qui ne va pas et son impact concret (1 à 3 phrases)
    preuve: str                  # extrait court du code ou mesure ; secrets masqués (4 car. + ****)
    correction: str              # piste actionnable
    reference: str = ""          # "WCAG 1.1.1", "OWASP A03", "RGESN 4.2"…
    source: str                  # qui l'a trouvé : "scanner:securite", "gitleaks", "enqueteur:claude-cli"
    jugement: Literal["llm", "outil"]   # "llm" = confirmé par un agent ; "outil" = fait mesurable non jugé
    modele: str | None = None    # backend/modèle qui a jugé, ex. "claude-cli", "ollama:qwen3.5:4b"
```

Réponses aux questions du brouillon :

- **Trace de l'outil** : oui, champ `source`.
- **Niveau de confiance** : pas de score chiffré (un LLM l'invente). À la place, `jugement` dit si un agent a confirmé, et seuls les candidats confirmés ou certains arrivent dans le rapport.
- **Problème à plusieurs emplacements** : champ `emplacements`. Le regroupement est fait par `verification.py` : même `axe` + même `regle` = un seul constat, avec la sévérité la plus haute. Le rapport affiche les 5 premiers emplacements et « + N autres ».
- **Échelle de sévérité et rendu Markdown** : restent dans `.claude/skills/format-rapport/SKILL.md`. Le schéma de données, lui, est ici et nulle part ailleurs.

## 2. Interface d'un module d'axe

Chaque fichier `auditeur/axes/<axe>.py` expose **exactement** :

```python
AXE: Axe = "securite"

def trouver_candidats(inv: Inventaire) -> ResultatScan:
    """Déterministe, sans LLM, rapide (< 5 s sur les dépôts du jour). Ne lève jamais d'exception
    pour un fichier illisible : on le saute et on l'ajoute aux limites."""

CONSIGNE_JUGE: str        # ≤ 20 lignes : rôle, critères de sévérité de l'axe, pièges de faux positifs
CONSIGNE_ENQUETEUR: str   # ≤ 20 lignes : quoi chercher que les regex ratent (pour la passe optionnelle)
```

```python
class ResultatScan(BaseModel):
    candidats: list[Candidat]
    verifications: list[str]   # ce qui a été contrôlé, en clair : "images sans alt (12 fichiers HTML/EJS)"
    limites: list[str] = []    # "gitleaks absent : repli sur regex", "contrastes : seulement les couleurs littérales"
```

- **Le module reçoit** l'`Inventaire` (section 6), jamais un chemin brut : la liste des fichiers est déjà filtrée (`node_modules/`, `dist/`, `.git/`… ignorés).
- **Le module renvoie** des candidats bruts. **C'est l'orchestrateur qui appelle le juge**, pas le module.
- **Outil externe absent** : le module se replie sur ses regex et l'écrit dans `limites`.
- `verifications` alimente la section « Méthode » du rapport et le message « rien trouvé, voici ce qui a été vérifié » d'un axe vide.

## 3. Candidat (sortie des outils, entrée du juge)

```python
class Candidat(BaseModel):
    axe: Axe
    regle: str                    # même identifiant que dans Constat
    titre: str                    # "Image sans attribut alt"
    fichier: str                  # relatif
    ligne: int | None = None
    extrait: str = ""             # la ou les lignes en cause, telles quelles
    indice: str = ""              # pourquoi l'outil l'a signalé : "ratio 2.1:1", "1,8 Mo", "req.query.id concaténé"
    severite_proposee: Severite
    correction_proposee: str = ""
    reference: str = ""
    certain: bool = False         # True = fait mesurable (taille de fichier, .env commité) : pas besoin du juge
    source: str                   # "scanner:greenit", "gitleaks"…
```

- **Contexte envoyé au juge** : l'orchestrateur ajoute **±7 lignes numérotées** autour de `ligne` (`inv.contexte(fichier, ligne)`), plafonné à 1 500 caractères. Assez pour juger, assez petit pour qwen 4B.
- **Candidat `certain=True`** : devient directement un `Constat` avec `jugement="outil"`, avec la sévérité et la correction proposées. Il est envoyé au juge seulement si un modèle fort est configuré (pour améliorer le texte), jamais avec `ollama`.
- **Secrets** : le module masque déjà la valeur dans `extrait` (4 premiers caractères + `****`). Un secret en clair ne doit jamais atteindre un LLM ni un rapport.

### Réponse du juge (une par candidat)

```python
class Verdict(BaseModel):
    vrai_probleme: bool
    severite: Severite
    probleme: str        # 1 à 2 phrases
    correction: str      # 1 à 3 phrases, ou un court extrait de code
```

Volontairement minuscule pour qwen 4B. Le juge ne renvoie **ni fichier, ni ligne, ni preuve** : ils viennent du candidat.

## 4. Client LLM

Une seule fonction utilisée par tout le monde (`auditeur/llm/__init__.py`) :

```python
def demander(consigne: str, message: str, modele: type[T]) -> T:
    """Envoie la consigne (rôle système) et le message, extrait le JSON de la réponse
    et le valide avec pydantic. Lève ErreurLLM si c'est impossible après les relances."""
```

En dessous, chaque backend implémente seulement `completer(consigne, message, schema_json) -> str`.

| Backend (`AUDIT_LLM`) | Comment | Notes |
| --- | --- | --- |
| `claude-cli` | `claude -p`, prompt par stdin, sortie texte | Lancé dans un **dossier temporaire vide**, outils désactivés (`--disallowedTools` sur Bash, Edit, Write, WebFetch, WebSearch). Utilise l'abonnement Claude Code, sans clé d'API. |
| `codex-cli` | `codex exec -s read-only --skip-git-repo-check -C <tmp vide> -o <fichier>` | `--output-schema` force le JSON. Abonnement ChatGPT, sans clé d'API. |
| `gemini-api` | HTTP, endpoint compatible OpenAI de Google AI Studio, `response_format: json_object` | Clé **gratuite** sur aistudio.google.com : `GEMINI_API_KEY`. Dénominateur commun de l'équipe. |
| `ollama` | HTTP `POST /api/chat`, `format: <schéma JSON>`, `stream: false` | Le schéma contraint la sortie de qwen. Une requête à la fois. |
| `aucun` | Pas d'appel : chaque candidat devient un constat `jugement="outil"` | Pour développer et tester les scanners sans quota ni réseau. |

- **Configuration** : variables d'environnement `AUDIT_LLM`, `AUDIT_MODELE` (optionnel, ex. `qwen3.5:4b`, `gemini-2.5-flash`), `GEMINI_API_KEY`, `OLLAMA_URL` (défaut `http://127.0.0.1:11434`). On peut les mettre dans un fichier **`local.env`, ignoré par Git**, chargé au démarrage. Jamais de clé commitée.
- **Réponse structurée fiable** : le schéma JSON (`modele.model_json_schema()`) est ajouté à la fin de la consigne. Le JSON est extrait entre la première `{` et la dernière `}`, puis validé par pydantic. **Si la validation échoue, on relance une fois** en renvoyant l'erreur exacte au modèle (« le champ severite doit valoir critique, majeure ou mineure »).
- **Erreurs** : délai par appel de 180 s (CLI et API) ou 600 s (`ollama`). Erreur réseau, limite de débit ou réponse vide : 2 nouvelles tentatives espacées (5 s puis 20 s). Ensuite `ErreurLLM`. **Un candidat non jugé n'arrête jamais l'audit** : il est noté dans la trace et compté dans la section « Méthode » du rapport.
- **Cache** : chaque réponse valide est stockée dans `.cache/llm/<sha256(backend + modèle + consigne + message)>.json` (ignoré par Git). Relancer un audit ne recoûte rien. `--sans-cache` pour forcer.
- **Trace** : chaque appel ajoute une ligne à `rapports/<depot>/trace.jsonl` (backend, modèle, durée, succès ou erreur, règle concernée).

## 5. Outils donnés aux agents

**Aucun en v1.** Décision d'équipe :

- **Le juge** reçoit le candidat et son contexte, et répond en JSON. Il n'a besoin de rien d'autre.
- **L'enquêteur** (passe optionnelle `--enqueteur`, modèle fort uniquement) reçoit **le contenu des fichiers source pertinents pour son axe**, numéroté ligne par ligne et plafonné à 60 000 caractères (au-delà, découpage en plusieurs lots), ainsi que la liste des constats déjà trouvés. Il renvoie de nouveaux constats :

```python
class ConstatEnqueteur(BaseModel):
    regle: str          # libre, préfixé par l'axe : "sec.route-sans-auth"
    titre: str
    severite: Severite
    fichier: str
    ligne: int
    extrait: str        # COPIE EXACTE de la ligne citée : sert à la vérification
    probleme: str
    correction: str

class RapportEnqueteur(BaseModel):
    constats: list[ConstatEnqueteur]
```

- **Vérification (code, `verification.py`)** : le fichier existe dans l'inventaire, et l'extrait (espaces normalisés) se trouve à la ligne citée, à ±3 lignes près, auquel cas on corrige la ligne. Sinon, le constat est **rejeté** et compté dans la trace. Les doublons avec les constats existants (même fichier, ligne à ±2 près, même axe) sont supprimés.
- Les backends CLI tournent dans un dossier temporaire vide, outils désactivés : même s'ils tentaient d'explorer, il n'y a rien à lire.

## 6. Orchestration et sorties

### Commande

```bash
python audit.py <chemin-du-depot> [--axes accessibilite,securite,greenit] [--enqueteur]
                                  [--paralleles 4] [--sortie rapports] [--sans-cache]
```

Le modèle se choisit par `AUDIT_LLM` (section 4), pas en argument : chacun garde sa configuration locale.

### Inventaire (étape 1, `inventaire.py`, P4)

```python
class Inventaire:
    racine: Path
    nom: str                                  # nom du dépôt audité
    fichiers: list[str]                       # fichiers texte, relatifs, filtrés
    assets: dict[str, int]                    # binaires (images, polices, vidéos…) → taille en octets
    dossiers_generes: list[str]               # "dist/", "node_modules/"… présents dans le dépôt
    manifestes: dict[str, str]                # "package.json" → contenu brut
    def par_extension(self, *ext: str) -> list[str]
    def lire(self, fichier: str) -> str       # "" si illisible, jamais d'exception
    def lignes(self, fichier: str) -> list[str]
    def contexte(self, fichier: str, ligne: int, rayon: int = 7) -> str   # lignes numérotées
```

Ignorés : `.git/`, `node_modules/`, `dist/`, `build/`, `.next/`, `coverage/`, `vendor/`, `*.min.*`, fichiers texte > 300 Ko. Les dossiers générés présents sont quand même listés dans `dossiers_generes` : P3 en fait un constat green IT.

### Enchaînement

1. **Inventaire** du dépôt.
2. **Scanners** des 3 axes, l'un après l'autre (rapides).
3. **Juge** : candidats non certains, en parallèle (`--paralleles`, défaut 4, forcé à 1 avec `ollama`). Un verdict `vrai_probleme=false` élimine le candidat (compté dans la trace).
4. **Enquêteur** (si `--enqueteur`) : une passe par axe.
5. **Vérification et regroupement** : anti-hallucination, doublons, regroupement par règle.
6. **Rapport** : numérotation des ID (`A11Y-001`…) par axe et par sévérité décroissante, puis écriture des sorties.

### Sorties (dans `rapports/<nom-du-depot>/`)

| Fichier | Contenu |
| --- | --- |
| `RAPPORT.md` | Le livrable, structure de la skill `format-rapport` : synthèse, tableau axe × sévérité, priorités, une section par axe, méthode (vérifications, limites, modèle, nombre d'appels, candidats rejetés), échelle de sévérité |
| `constats.json` | `list[Constat]` sérialisée, pour la machine |
| `trace.jsonl` | Un événement par ligne : étapes, appels LLM, rejets |

## Historique des changements

| Heure | Changement | Validé par |
| --- | --- | --- |
| 11h00 | Première version complète : stack Python + pydantic, juge sans outils, client LLM multi-backends, enquêteur optionnel vérifié | P1 P2 P3 P4 |
