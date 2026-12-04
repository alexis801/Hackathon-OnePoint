# Axe sécurité

Documentation de référence du module `auditeur/axes/securite.py` (rôle P2). Historique : [`CHANGELOG.md`](../CHANGELOG.md).

## 1. Rôle de l'axe

| Étape | Qui | Quoi |
| --- | --- | --- |
| Trouver | `trouver_candidats(inv)` (ce module) | Candidats bruts : fichier, ligne, extrait masqué, sévérité proposée |
| Trancher | Juge LLM (`auditeur/juge.py`) avec `CONSIGNE_JUGE` | Vrai problème ? sévérité ? correction ? |
| Compléter | Enquêteur optionnel (`--enqueteur`) avec `CONSIGNE_ENQUETEUR` | Ce que les regex ratent, vérifié par le code |

Un candidat `certain=True` (fait mesurable, ex. `.env` commité) devient directement un constat `jugement="outil"`.
Interface exacte : [`docs/CONTRAT.md`](CONTRAT.md) §2 (module d'axe) et §3 (`Candidat`).

## 2. Garanties

- **Déterministe, sans LLM** : parcours trié, même entrée → même sortie.
- **Rapide** : moins de 5 s sur les dépôts du jour (testé).
- **Jamais d'exception** : une règle qui plante → `règle sec.xxx : erreur interne (…), ignorée` dans `limites`, ses résultats partiels sont annulés ; un fichier illisible → `<fichier> : fichier illisible, ignoré`.
- **Aucun secret en clair** : `extrait` et `indice` passent toujours par le masquage (`abcd****`).
- **Dépôt jamais exécuté** : lu uniquement à travers l'`Inventaire`.

## 3. Architecture du module

| Élément | Rôle |
| --- | --- |
| `REGLES` | Liste ordonnée de `(identifiant, fonction)` ; `trouver_candidats` les exécute une à une, chacune dans un `try/except Exception` |
| `_regle_xxx(inv, res)` | Une règle : ajoute des candidats, **une phrase** dans `res.verifications`, et ses `limites` |
| `_candidat(regle, titre, fichier, ligne, extrait, indice, severite, correction, reference, certain=False)` | Remplit `axe="securite"`, `source="scanner:securite"`, masque et tronque (300 car.) `extrait` et `indice` |
| `masquer_secret(valeur)` | 4 premiers caractères + `****` (réutilise `auditeur.masquage.masquer_valeur`) ; les lignes entières passent en plus par `auditeur.masquage.masquer` |
| `_tous_les_fichiers(inv)` | `inv.fichiers` + `inv.assets`, triés (les `.db`, `.sqlite` et binaires sont dans `assets`) |
| `_fichiers_code(inv, extensions=EXTENSIONS_CODE)` | Fichiers de code et de gabarits, triés |
| `_lire(inv, f, res)` | Contenu, ou `None` si illisible (noté une fois dans `limites`) |
| `_lignes(inv, fichiers, res)` | Itère `(fichier, n, ligne)` en sautant les illisibles |
| `_ligne(inv, f, n)` | Ligne `n` tronquée à 300 caractères, pour l'`extrait` |

## 4. Ajouter une règle

1. **Fixture piégée** `tests/fixtures/sec-<nom>/` : au moins un cas positif **et** un cas sain qui ne doit pas être signalé.
2. **Test** dans `tests/test_securite.py` (`Inventaire(FIXTURES / "sec-<nom>")`, sans LLM ni réseau).
3. **Règle** `_regle_<nom>(inv, res)` avec une docstring d'une à trois lignes, inscrite dans `REGLES`.
4. **Doc** : une ligne dans le tableau §6, une fiche §7, une puce dans `CHANGELOG.md` (le test `test_regles_documentees` le vérifie).

Conventions : identifiant `sec.<nom-en-kebab-case>`, stable (sert au regroupement des constats). Fichiers cités tels que dans `inv.fichiers` ou `inv.assets`, sinon l'orchestrateur ignore le candidat.

Pièges Git des fixtures :

| Piège | Parade |
| --- | --- |
| Le `.gitignore` racine ignore `.env.*` (seul `tests/fixtures/**/.env` est ré-autorisé) | `git add -f` sur les `.env.*` de fixture, **uniquement sous `tests/fixtures/`** |
| Un `.gitignore` posé dans une fixture s'applique au vrai dépôt | Vérifier `git status --ignored`, ou construire le cas dans `tmp_path` pendant le test |
| Faux secrets refusés par la protection de push GitHub | Valeurs visiblement factices (`factice-pour-les-tests-42`, `AKIAIOSFODNN7EXAMPLE`) ; si le push est refusé, changer la valeur, ne jamais contourner |
| Secret au format réaliste nécessaire | Le générer dans `tmp_path` pendant le test plutôt que le commiter |

## 5. Outils externes optionnels

Détectés avec `shutil.which`, jamais installés. Absents → repli sur regex et phrase dans `limites`.

| Outil | Usage | Repli |
| --- | --- | --- |
| `gitleaks` | Secrets dans le code | à venir (étape `sec.secret-en-dur`) |
| `npm audit` | Dépendances vulnérables, seulement avec `package-lock.json` | à venir (étape dépendances) |

## 6. Règles

| Identifiant | Détecte | Sévérité proposée | `certain` | Référence | Fixture |
| --- | --- | --- | --- | --- | --- |
| `sec.fichier-sensible` | `.env*` (hors modèles), `*.pem`, `*.key`, `id_rsa`, `*.p12`, `*.db`, `*.sqlite` commités | critique (secrets), majeure (bases) | oui | OWASP A02 / A05 | `sec-fichier-sensible/` |
| `sec.env-hors-gitignore` | Projet qui utilise `.env` sans motif qui l'ignore dans le `.gitignore` racine | majeure si un vrai `.env` est commité, sinon mineure | oui | OWASP A05 | `sec-env-hors-gitignore/` |

## 7. Fiches

### sec.fichier-sensible

- **Motifs** : `.env`, `.env.<x>` (`.env.local`, `.env.production`…) ; clés `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` ; bases `*.db`, `*.sqlite`, `*.sqlite3` (cherchées aussi dans `inv.assets`).
- **Sévérité** : `critique` pour `.env` et clés (secret directement exploitable) ; `majeure` pour les bases (données potentiellement personnelles, exploitation moins directe).
- **Extrait** : pour un `.env`, les noms de variables avec valeurs masquées (`DB_PASSWORD=fact****`) ; sinon nom et taille du fichier. `ligne=None`.
- **Cas sains écartés** : `.env.example`, `.env.exemple`, `.env.sample`, `.env.template`, `.env.dist`, `.env.defaults` ; `id_rsa.pub` ; `.pem` qui ne contient qu'un certificat public (`BEGIN CERTIFICATE` sans `PRIVATE KEY`).
- **Limites** : basé sur le nom ; ne voit pas `prod.env`, `credentials.json` ni l'historique Git (fichier supprimé mais encore dans un ancien commit).

### sec.env-hors-gitignore

- **Déclenchement** : le projet utilise `.env` (un fichier `.env*` présent, modèles compris, ou `dotenv` cité dans un manifeste) **et** le `.gitignore` racine est absent ou n'a aucun motif qui ignore `.env`.
- **Motifs reconnus** (`fnmatch` sur le nom `.env`, dernier motif gagnant) : `.env`, `/.env`, `**/.env`, `.env*`, `*.env`… ; `!.env` annule ; un motif de dossier (`.env/`) ou ancré dans un sous-dossier (`config/.env`) ne couvre pas.
- **Fichier cité** : `.gitignore` s'il existe, sinon le `.env` trouvé, sinon le manifeste qui cite `dotenv`.
- **Sévérité** : `majeure` si un vrai `.env` est commité (le secret est déjà exposé, cf. `sec.fichier-sensible`), sinon `mineure` (risque futur).
- **Cas sains écartés** : `.gitignore` qui couvre `.env` ; projet sans `.env` ni `dotenv`.
- **Limites** : `.gitignore` racine seulement (pas ceux des sous-dossiers, ni `.git/info/exclude`) ; seul le nom `.env` est testé, pas `.env.local`.

## 8. Consignes LLM

`CONSIGNE_JUGE` et `CONSIGNE_ENQUETEUR` sont **provisoires** (2 à 3 lignes) : voir l'étape « consignes », qui les réécrira (≤ 20 lignes chacune, lisibles par `qwen3.5:4b`).

## 9. Lancer l'axe seul

```bash
python -m pytest tests/test_securite.py
AUDIT_LLM=aucun python audit.py <dépôt> --axes securite
```
