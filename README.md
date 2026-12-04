# Audit agentique · accessibilité, sécurité, green IT

Hackathon Epitech × onepoint, 4 décembre. Notre outil reçoit **n'importe quel dépôt de code** et produit un **rapport d'audit** sur trois axes : accessibilité, sécurité et green IT. Chaque constat donne un emplacement `fichier:ligne`, une sévérité (critique, majeure, mineure), une preuve et une correction.

## Les rapports

| Dépôt audité | Rapport | Modèle |
| --- | --- | --- |
| ★ `audit-finale` (covoiturage de campus) | [`rapports/audit-finale/RAPPORT.md`](rapports/audit-finale/RAPPORT.md) | Claude (modèle par défaut) |
| `audit-05-piscine` (piscine municipale) | [`rapports/audit-05-piscine/RAPPORT.md`](rapports/audit-05-piscine/RAPPORT.md) | Claude (modèle par défaut) |
| `audit-00-echauffement` | [`rapports/audit-00-echauffement/RAPPORT.md`](rapports/audit-00-echauffement/RAPPORT.md) | Claude haiku |
| `audit-01-vitrine` | [`rapports/audit-01-vitrine/RAPPORT.md`](rapports/audit-01-vitrine/RAPPORT.md) | Claude haiku |
| `audit-02-api-node` | [`rapports/audit-02-api-node/RAPPORT.md`](rapports/audit-02-api-node/RAPPORT.md) | Claude haiku |
| `audit-04-spa-react` | [`rapports/audit-04-spa-react/RAPPORT.md`](rapports/audit-04-spa-react/RAPPORT.md) | Claude haiku |

Chaque dossier contient aussi **`RAPPORT.pdf`** (version mise en page, produite par `python exporter_pdf.py`), `constats.json` (format machine) et `trace.jsonl` (chaque appel aux agents). Tous les emplacements cités ont été contrôlés par `verifier_rapport.py --tous`.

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
| **Enquêteur** accessibilité / sécurité / green IT | 1 par axe (2 pour le green IT : front et back), par lots de 60 000 caractères | Les fichiers source de son axe (ou de son côté, front ou back), numérotés, et les constats déjà trouvés | De nouveaux constats avec fichier, ligne et extrait exact | Extrait introuvable à ±3 lignes : constat rejeté. Doublon : supprimé |
| **Rédacteur** | 1 par rapport | Les constats vérifiés (ID, sévérité, titre, emplacement, problème) | Synthèse et priorités commentées | Les chiffres viennent du code. Un ID inventé fait rejeter la réponse. Les critiques sont toujours en tête |

L'enquêteur est actif par défaut avec un modèle fort (`claude-cli`, `codex-cli`). Avec le petit modèle local, le pipeline s'appuie sur les scanners et le juge, qui est conçu pour lui : une question courte, une réponse JSON minuscule. Sur `audit-finale`, `qwen3.5:4b` confirme 25 candidats réels sur 27 et rejette 4 faux positifs piégés sur 4.

### Le workflow de chaque axe

Les trois axes suivent le même pipeline. Ce qui change d'un axe à l'autre : le scanner, les consignes des agents (ajoutées au préambule commun du juge et de l'enquêteur) et les fichiers que lit l'enquêteur. Un candidat **certain** (fait vérifiable sans interprétation) devient un constat sans passer par le juge. Avec `AUDIT_LLM=aucun`, il n'y a ni juge ni enquêteur ni rédacteur : les candidats sont rapportés tels quels.

#### Accessibilité

```mermaid
flowchart TD
    D[("Dépôt audité<br/>lecture seule, jamais exécuté")] --> I["1 · Inventaire<br/>inventaire.py"]
    subgraph SC["2 · Scanner accessibilité · axes/accessibilite.py"]
        S1["Gabarits HTML, EJS, JSX, Vue…<br/>parseur HTML : images sans alt, champs sans label,<br/>lang, zoom bloqué, titres, clavier, liens vides"]
        S2["Feuilles CSS<br/>contrastes calculés (4.5:1 et 3:1), focus masqué"]
    end
    I --> S1
    I --> S2
    S1 --> C{"Candidat certain ?"}
    S2 --> C
    C -- "oui : lang manquant, zoom bloqué" --> V
    C -- non --> J["3 · Agent juge<br/>préambule commun + consigne accessibilité<br/>1 appel par candidat"]
    J -- "à corriger : non" --> X1["Écarté"]
    J -- "à corriger : oui" --> V
    I --> E["4 · Agent enquêteur accessibilité<br/>actif par défaut avec un modèle fort<br/>lit les gabarits et feuilles CSS"]
    E --> A{"5 · Extrait trouvé<br/>à ±3 lignes ?"}
    A -- non --> X2["Rejeté"]
    A -- oui --> V["5 · Vérification<br/>doublons, regroupement par règle"]
    V --> R["6 · Agent rédacteur<br/>synthèse et priorités, tous axes"]
    R --> O[["RAPPORT.md · constats.json · trace.jsonl"]]
```

#### Sécurité

```mermaid
flowchart TD
    D[("Dépôt audité<br/>lecture seule, jamais exécuté")] --> I["1 · Inventaire<br/>inventaire.py"]
    subgraph SC["2 · Scanner sécurité · axes/securite.py"]
        S1["Secrets<br/>gitleaks s'il est installé, sinon regex<br/>fichiers sensibles, .env hors .gitignore"]
        S2["Code<br/>injections SQL et de commandes, XSS,<br/>chemins de fichiers issus de l'entrée,<br/>CORS ouvert, cookies, debug, hachage faible"]
        S3["Dépendances et configuration<br/>npm audit s'il est installé, sinon table de versions,<br/>paquets abandonnés, versions non figées, Docker root"]
    end
    I --> S1
    I --> S2
    I --> S3
    S1 --> C{"Candidat certain ?"}
    S2 --> C
    S3 --> C
    C -- "oui : fichier sensible, version non figée,<br/>dépendance abandonnée…" --> V
    C -- non --> J["3 · Agent juge<br/>préambule commun + consigne sécurité<br/>1 appel par candidat"]
    J -- "à corriger : non" --> X1["Écarté"]
    J -- "à corriger : oui" --> V
    I --> E["4 · Agent enquêteur sécurité<br/>actif par défaut avec un modèle fort<br/>lit le code, les configurations, Dockerfile, package.json<br/>route sans auth, IDOR…"]
    E --> A{"5 · Extrait trouvé<br/>à ±3 lignes ?"}
    A -- non --> X2["Rejeté"]
    A -- oui --> V["5 · Vérification<br/>doublons, regroupement par règle"]
    V --> R["6 · Agent rédacteur<br/>synthèse et priorités, tous axes"]
    R --> O[["RAPPORT.md · constats.json · trace.jsonl"]]
```

#### Green IT

```mermaid
flowchart TD
    D[("Dépôt audité<br/>lecture seule, jamais exécuté")] --> I["1 · Inventaire<br/>inventaire.py"]
    subgraph SC["2 · Scanner green IT · axes/greenit.py · 26 règles RGESN"]
        S1["Médias<br/>en-têtes PNG, JPEG, GIF, WebP : poids, format,<br/>dimensions réelles, assets inutilisés, polices"]
        S2["Pages<br/>poids et nombre de requêtes, lazy loading,<br/>lecture auto, scripts bloquants, services tiers"]
        S3["Code front et back<br/>polling, requête à chaque frappe, requêtes en boucle,<br/>SELECT sans limite, écouteurs coûteux, appels IA"]
        S4["Serveur et dépendances<br/>compression, cache, sessions,<br/>dépendances lourdes ou inutilisées, dossiers générés"]
    end
    I --> S1
    I --> S2
    I --> S3
    I --> S4
    S1 --> C{"Candidat certain ?"}
    S2 --> C
    S3 --> C
    S4 --> C
    C -- "oui : mesures faites par le code<br/>poids, dimensions, dépendance jamais importée…" --> V
    C -- non --> J["3 · Agent juge<br/>préambule commun + consigne green IT<br/>1 appel par candidat"]
    J -- "à corriger : non" --> X1["Écarté"]
    J -- "à corriger : oui" --> V
    I -- "si modèle fort" --> P["Répartition des fichiers<br/>extension, dossier, scripts chargés par les pages, contenu"]
    P --> EF["4 · Enquêteur green IT front<br/>pages, gabarits, CSS, JS client :<br/>ressources inutiles, composants masqués,<br/>données redemandées, écouteurs et calculs coûteux"]
    P --> EB["4 · Enquêteur green IT back<br/>routes, données, configuration :<br/>N+1, API externe sans cache, lectures complètes,<br/>index manquant, données sans durée limite"]
    EF --> A{"5 · Extrait trouvé<br/>à ±3 lignes ?"}
    EB --> A
    A -- non --> X2["Rejeté"]
    A -- oui --> V["5 · Vérification<br/>doublons, regroupement par règle"]
    V --> R["6 · Agent rédacteur<br/>synthèse et priorités, tous axes"]
    R --> O[["RAPPORT.md · constats.json · trace.jsonl"]]
```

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
python exporter_pdf.py                          # RAPPORT.pdf mis en page pour chaque rapport (Chrome ou Chromium requis)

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
| `exporter_pdf.py` | Export de chaque rapport en PDF mis en page (bibliothèque standard + Chromium sans interface) |

## Ce que l'on vérifie

| Accessibilité (WCAG 2.2 / RGAA) | Sécurité (OWASP Top 10) | Green IT (RGESN 2024, 115 bonnes pratiques) |
| --- | --- | --- |
| Images sans `alt` | Secrets et fichiers sensibles commités | Images lourdes ou au format inadapté (RGESN 5.1, 5.2, 6.4) |
| Champs de formulaire sans label | Dépendances vulnérables ou abandonnées | Dépendances obèses ou jamais importées (3.1, 6.5) |
| Hiérarchie de titres incohérente | Injections SQL et de commandes | Cache et compression absents côté serveur (6.2, 6.3, 7.1) |
| Contrastes insuffisants (ratio calculé) | XSS (`innerHTML`, `<%-` EJS…) | Polling, requêtes à chaque frappe, requêtes en boucle, `SELECT *` (4.9) |
| Éléments inutilisables au clavier, focus masqué | Configurations permissives (CORS, cookies, Docker) | Lecture automatique, défilement infini, images sans `loading="lazy"` (4.1, 4.2, 6.5) |
| `lang` manquant, zoom bloqué, liens vides | Mots de passe en clair ou mal hachés | Polices et scripts tiers superflus (4.4, 4.8) |

La méthode détaillée de chaque axe est dans `.claude/skills/audit-*/SKILL.md`, et le fonctionnement des modules dans `docs/securite.md` et `docs/greenit.md`. L'axe accessibilité reprend le périmètre et les consignes des agents « structure » et « interactions » conçus par P1.

## Limites connues

- Analyse statique uniquement : l'application n'est jamais lancée, donc pas de mesure en navigateur (contrastes calculés seulement sur les couleurs écrites en dur, pas de mesure EcoIndex).
- Sans `npm audit` ni accès réseau, les vulnérabilités de dépendances se limitent à une liste de versions connues.
- La passe d'enquête dépend de la qualité du modèle. Ses constats sont vérifiés, mais un modèle faible en trouve moins.
