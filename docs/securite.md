# Axe sécurité

Documentation de référence du module `auditor/axes/securite.py` (rôle P2). Historique : [`CHANGELOG.md`](../CHANGELOG.md). Correspondance règle → OWASP Top 10 → CWE : [`securite-owasp.md`](securite-owasp.md).

**Sommaire** : [1. Rôle](#1-rôle-de-laxe) · [2. Garanties](#2-garanties) · [3. Architecture](#3-architecture-du-module) · [4. Ajouter une règle](#4-ajouter-une-règle) · [5. Outils externes](#5-outils-externes-optionnels) · [6. Règles](#6-règles) · [7. Fiches](#7-fiches) · [8. Consignes LLM](#8-consignes-llm) · [9. Lancer l'axe seul](#9-lancer-laxe-seul) · [10. Agent sécurité](#10-agent-sécurité)

Fiches §7 : [fichier-sensible](#secfichier-sensible) · [env-hors-gitignore](#secenv-hors-gitignore) · [secret-en-dur](#secsecret-en-dur) · [sql-concat](#secsql-concat) · [xss](#secxss) · [exec-commande](#secexec-commande) · [chemin-entree](#secchemin-entree) · [cors-ouvert](#seccors-ouvert) · [cookie-sans-httponly](#seccookie-sans-httponly) · [docker-root](#secdocker-root) · [debug-actif](#secdebug-actif) · [hash-faible](#sechash-faible) · [dependance-vulnerable](#secdependance-vulnerable) · [dependance-abandonnee](#secdependance-abandonnee) · [version-non-figee](#secversion-non-figee)

## 1. Rôle de l'axe

| Étape | Qui | Quoi |
| --- | --- | --- |
| Trouver | `trouver_candidats(inv)` (ce module) | Candidats bruts : fichier, ligne, extrait masqué, sévérité proposée |
| Trancher | Juge LLM (`auditor/juge.py`) avec `CONSIGNE_JUGE` | Vrai problème ? sévérité ? correction ? |
| Compléter | Enquêteur optionnel (`--enqueteur`) avec `CONSIGNE_ENQUETEUR` | Ce que les regex ratent, vérifié par le code |

Un candidat `certain=True` (fait mesurable, ex. `.env` commité) devient directement un constat `jugement="outil"`.
Interface exacte : [`docs/CONTRAT.md`](CONTRAT.md) §2 (module d'axe) et §3 (`Candidat`).

## 2. Garanties

- **Déterministe, sans LLM** : parcours trié, même entrée → même sortie.
- **Rapide** : moins de 5 s sur les dépôts du jour (testé sur toutes les fixtures). Les outils externes ont un délai court (gitleaks 4 s) et `npm audit` n'est lancé que s'il reste assez de temps dans un budget de 4,5 s mesuré depuis le début de `trouver_candidats` (`BUDGET_SCAN`).
- **Jamais d'exception** : une règle qui plante → `règle sec.xxx : erreur interne (…), ignorée` dans `limites`, ses résultats partiels sont annulés ; un fichier illisible → `<fichier> : fichier illisible, ignoré`.
- **Aucun secret en clair** : `extrait` et `indice` passent toujours par le masquage (`abcd****`).
- **Dépôt jamais exécuté** : lu uniquement à travers l'`Inventaire`.

## 3. Architecture du module

| Élément | Rôle |
| --- | --- |
| `REGLES` | Liste ordonnée de `(identifiant, fonction)` ; `trouver_candidats` les exécute une à une, chacune dans un `try/except Exception` |
| `_regle_xxx(inv, res)` | Une règle : ajoute des candidats, **une phrase** dans `res.verifications`, et ses `limites` |
| `_candidat(regle, titre, fichier, ligne, extrait, indice, severite, correction, reference, certain=False)` | Remplit `axe="securite"`, `source="scanner:securite"`, masque et tronque (300 car.) `extrait` et `indice` |
| `masquer_secret(valeur)` | 4 premiers caractères + `****` (réutilise `auditor.masquage.masquer_valeur`) ; les lignes entières passent en plus par `auditor.masquage.masquer` |
| `_tous_les_fichiers(inv)` | `inv.fichiers` + `inv.assets`, triés (les `.db`, `.sqlite` et binaires sont dans `assets`) |
| `_fichiers_code(inv, extensions=EXTENSIONS_CODE)` | Fichiers de code et de gabarits, triés |
| `_lire(inv, f, res)` | Contenu, ou `None` si illisible (noté une fois dans `limites`) |
| `_lignes(inv, fichiers, res)` | Itère `(fichier, n, ligne)` en sautant les illisibles |
| `_ligne(inv, f, n)` | Ligne `n` tronquée à 300 caractères, pour l'`extrait` |
| `_lignes_suspectes(texte, indices=_INDICES_SECRETS)` | Index (0-based) des lignes qui contiennent un fragment du motif `indices` (en minuscules), cherché en une passe sur le texte entier : préfiltre rapide avant les motifs complets |
| `_SOURCES_UTILISATEUR` | Regex des entrées utilisateur, partagée par les règles d'injection (SQL, puis XSS, commandes, chemins) : `req.(params\|query\|body\|cookies\|headers)`, `request.(args\|form\|values\|json\|GET\|POST\|data\|files\|cookies)`, `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `ctx.query`, `ctx.request.body`, `params[…]` (Rails), avec l'accès qui suit (`req.query.id`, `request.args.get("id")`, `$_GET['id']`) |
| `_source_proche(lignes, i, rayon=10)` | Première entrée utilisateur trouvée sur la ligne `i` (0-based) puis en remontant jusqu'à `rayon` lignes ; `None` sinon. Sert à proposer `critique` plutôt que `majeure` |
| `_code_seul(ligne, ext)` | La ligne, même longueur, avec le contenu des chaînes remplacé par `_` et les commentaires par des espaces : une regex appliquée dessus ne trouve que du code, aux mêmes positions que dans la ligne |
| `_arguments(lignes, i, debut, ext)` | `(arguments, suite)` d'un appel dont la parenthèse ouvrante précède `lignes[i][debut]`, suivi sur 5 lignes au plus ; `_premier_argument(arguments, ext)` coupe à la première virgule de niveau 0 |
| `_est_constante(expression, ext)` | `True` si l'expression n'est faite que de littéraux sans interpolation (`""`, `'ls'`, `["a", 1]`) ; `False` dès qu'une variable, un appel, `${}`, une f-string ou `$x` PHP y entre |
| `_gravite_injection(fichier, lignes, i, valeur)` | `(sévérité, source, complément d'indice)` pour une injection : `critique` si une entrée utilisateur est dans la valeur ou proche, sinon `majeure`, plafonnée à `majeure` dans un fichier de test |
| `_est_commentaire(ligne)`, `_est_dockerfile(nom)`, `_est_compose(nom)` | Helpers des règles de configuration : ligne de commentaire entière (`//`, `/*`, `*`, `#`, `;`…), `Dockerfile`/`Containerfile`/`Dockerfile.*`/`*.dockerfile`, `docker-compose*.yml`/`compose*.yaml` |
| `_dependances(inv, res)` | Dépendances `_Dependance(manifeste, ecosysteme, nom, version, ligne, extrait)` lues dans `inv.manifestes` : `package.json` (`dependencies`, `devDependencies`, analysé avec `json`, ligne retrouvée dans le texte) et `requirements*.txt` (une ligne par paquet ; commentaires, options `-r`/`-e`/`--…` et URL ignorés) ; un `package.json` invalide est noté dans `limites`. Partagé par les trois règles de dépendances |
| `_version_minimale(plage)` | Plus petite version d'une plage npm en tuple d'entiers : `^4.16.0` → `(4, 16, 0)`, `~`, `>=`, `=`, `v1.2.3`, `4.x` → `(4, 0, 0)`, `a \|\| b` → la plus petite, `1.2.3 - 2.0.0` → `(1, 2, 3)` ; `None` si illisible (`github:…`, `file:`, `npm:`, `<2.0.0` sans borne basse, `*`, `latest`) |
| `_temps_restant()`, `BUDGET_SCAN` | Temps restant dans le budget de 4,5 s, mesuré depuis le début de `trouver_candidats` (`_debut_scan`), moins une marge pour les règles suivantes |

## 4. Ajouter une règle

1. **Fixture piégée** `tests/fixtures/sec-<nom>/` : au moins un cas positif **et** un cas sain qui ne doit pas être signalé.
2. **Test** dans `tests/test_securite.py` (`Inventaire(FIXTURES / "sec-<nom>")`, sans LLM ni réseau).
3. **Règle** `_regle_<nom>(inv, res)` avec une docstring d'une à trois lignes, inscrite dans `REGLES`.
4. **Doc** : une ligne dans le tableau §6, une fiche §7 (et son lien dans le sommaire), une ligne dans [`securite-owasp.md`](securite-owasp.md), une puce dans `CHANGELOG.md` (le test `test_regles_documentees` vérifie la doc et le CHANGELOG).

Conventions : identifiant `sec.<nom-en-kebab-case>`, stable (sert au regroupement des constats). Fichiers cités tels que dans `inv.fichiers` ou `inv.assets`, sinon l'orchestrateur ignore le candidat.

Pièges Git des fixtures :

| Piège | Parade |
| --- | --- |
| Le `.gitignore` racine ignore `.env.*` (seul `tests/fixtures/**/.env` est ré-autorisé) | `git add -f` sur les `.env.*` de fixture, **uniquement sous `tests/fixtures/`** |
| Un `.gitignore` posé dans une fixture s'applique au vrai dépôt | Vérifier `git status --ignored`, ou construire le cas dans `tmp_path` pendant le test |
| Faux secrets refusés par la protection de push GitHub | Valeurs visiblement factices (`factice-pour-les-tests-42`, `AKIAIOSFODNN7EXAMPLE`) ; si le push est refusé, changer la valeur, ne jamais contourner |
| Secret au format réaliste nécessaire | Le générer dans `tmp_path` pendant le test plutôt que le commiter |

## 5. Outils externes optionnels

Détectés avec `shutil.which`, jamais installés, toujours lancés sans shell et avec un délai court. Absents ou en erreur → repli (regex pour gitleaks, table de versions pour `npm audit`) et phrase dans `limites`. Les tests les simulent : la fixture autouse `sans_outils_externes` les rend absents, aucun test n'accède au réseau.

| Outil | Usage | Repli |
| --- | --- | --- |
| `gitleaks` | Secrets dans le code (`sec.secret-en-dur`) : `gitleaks detect --source <racine> --no-git --redact --no-banner --report-format json --report-path <tmp>`, sans shell, délai 4 s | Toujours les regex de la règle ; gitleaks absent, délai dépassé, code de sortie ≠ 0/1 ou rapport illisible → phrase dans `limites` (« gitleaks absent : repli sur regex… ») |
| `npm` (`npm audit`) | Dépendances vulnérables (`sec.dependance-vulnerable`), **seulement** si `npm` est installé **et** qu'un `package-lock.json` est à côté du `package.json` (dans `inv.fichiers` ou `inv.assets`, où vont les lockfiles de plus de 300 Ko). Les deux fichiers sont **copiés dans un dossier temporaire** (le `.npmrc` du dépôt audité n'est donc jamais lu), puis `npm audit --json --package-lock-only --ignore-scripts` y est lancé, sans shell. Délai : `min(3 s, temps restant)` ; sauté s'il reste moins de 1 s dans le budget de 4,5 s compté depuis le début du scan (gitleaks compris). **Jamais** `npm install` ni aucune autre commande | Table `_VERSIONS_VULNERABLES` pour ce manifeste. Phrases dans `limites` : « npm audit absent ou sans package-lock.json : repli sur une liste de versions connues », « npm audit sauté … plus assez de temps », délai dépassé, erreur (`OSError`), rapport `{"error": …}` (réseau ou registre indisponible) ou illisible |
| `semgrep` (agent sécurité seulement, pas `trouver_candidats`) | `agents/security/agent/semgrep.py`, appelé par l'agent juge : `semgrep scan --config p/owasp-top-ten --json --metrics=off --quiet <racine>`, sans shell, délai 60 s, `check=False`. Semgrep ne fait que lire le dépôt. **Réseau nécessaire** : le jeu `p/owasp-top-ten` est téléchargé depuis le registre semgrep. Chaque résultat devient un candidat incertain `sec.semgrep-<dernier segment du check_id>` (`source="semgrep"`), jugé comme les autres. Désactivable avec `--sans-semgrep` | Aucun candidat semgrep, l'agent continue avec le scanner seul. Phrase dans `limitations` : « semgrep absent, non utilisé », « semgrep désactivé (--sans-semgrep) », délai dépassé, code d'erreur, JSON illisible, « règles p/owasp-top-ten impossibles à télécharger (réseau nécessaire) » |

## 6. Règles

| Identifiant | Détecte | Sévérité proposée | `certain` | Référence | Fixture |
| --- | --- | --- | --- | --- | --- |
| `sec.fichier-sensible` | `.env*` (hors modèles), `*.pem`, `*.key`, `id_rsa`, `*.p12`, `*.db`, `*.sqlite` commités | critique (secrets), majeure (bases) | oui | OWASP A02 / A05 | `sec-fichier-sensible/` |
| `sec.env-hors-gitignore` | Projet qui utilise `.env` sans motif qui l'ignore dans le `.gitignore` racine | majeure si un vrai `.env` est commité, sinon mineure | oui | OWASP A05 | `sec-env-hors-gitignore/` |
| `sec.secret-en-dur` | Secret écrit dans le code ou la configuration : jeton reconnaissable, clé privée, affectation littérale à `password`/`secret`/`token`/`api_key`, URL avec mot de passe | critique (majeure dans un fichier de test) | jetons et clés privées : oui ; affectations, URL, gitleaks : non | OWASP A02 / A07, CWE-798 | `sec-secret-en-dur/` + jetons générés dans `tmp_path` |
| `sec.sql-concat` | Requête SQL construite avec une variable : concaténation (`+`, `.` en PHP), template literal `${}`, f-string, `%` ou `.format()` Python, interpolation PHP `"$id"`, `sprintf("…%s", x)` | critique si une entrée utilisateur est visible (ligne ou 10 lignes au-dessus), sinon majeure ; majeure au plus dans un fichier de test | non | OWASP A03, CWE-89 | `sec-sql-concat/` + syntaxes dans `tmp_path` |
| `sec.xss` | Rendu HTML non échappé d'une valeur dynamique : `innerHTML`/`outerHTML =`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html`, `<%-` EJS, `\|safe`, `{{{ }}}`, `echo $_GET` PHP | majeure | non | OWASP A03, CWE-79 | `sec-xss/` + syntaxes dans `tmp_path` |
| `sec.exec-commande` | Commande ou code exécuté avec une valeur dynamique : `exec`/`execSync`/`execFile`/`spawn(…, {shell: true})` de `child_process`, `eval`, `new Function`, `os.system`, `os.popen`, `subprocess(…, shell=True)`, `system`/`shell_exec`/`passthru`/backticks PHP | critique si une entrée utilisateur est visible, sinon majeure ; majeure au plus dans un fichier de test | non | OWASP A03, CWE-78 (commande), CWE-95 (`eval`) | `sec-exec-commande/` + syntaxes dans `tmp_path` |
| `sec.chemin-entree` | Fichier lu ou envoyé avec un chemin venu de l'entrée utilisateur : `readFile*`, `createReadStream`, `res.sendFile`, `res.download`, `open`, `send_file`, `include`/`require`/`file_get_contents`/`fopen` PHP | critique si le chemin est l'entrée telle quelle ou un `include` PHP, sinon majeure ; majeure au plus dans un fichier de test | non | OWASP A01, CWE-22 | `sec-chemin-entree/` + cas dans `tmp_path` |
| `sec.cors-ouvert` | CORS ouvert à toutes les origines : `Access-Control-Allow-Origin: *` (code, `.conf`, `.htaccess`), `cors()` sans options, `origin: '*'` ou `origin: true`, Flask `CORS(app)` sans `origins`, `CORS_ALLOW_ALL_ORIGINS = True` | majeure si des credentials sont autorisés dans le même fichier, sinon mineure | non | OWASP A05, CWE-942 | `sec-cors-ouvert/` + cas dans `tmp_path` |
| `sec.cookie-sans-httponly` | `res.cookie` sans options ou sans `httpOnly: true` (options lues sur 5 lignes), `httpOnly`/`secure: false` explicites, `set_cookie` sans `httponly=True`, `SESSION_COOKIE_HTTPONLY`/`SECURE = False`, cookie de session écrit par `document.cookie` | majeure si le nom évoque une session (`session`, `sid`, `token`, `auth`, `jwt`), sinon mineure | non | OWASP A05 / A07, CWE-1004 (CWE-614 pour `secure`) | `sec-cookie-sans-httponly/` + cas dans `tmp_path` |
| `sec.docker-root` | Étape finale d'un Dockerfile sans `USER` ou avec `USER root`/`0` ; `privileged: true` ou `user: root` dans un compose | mineure (Dockerfile, `user: root`), majeure (`privileged: true`) | non | OWASP A05, CWE-250 | `sec-docker-root/` + cas dans `tmp_path` |
| `sec.debug-actif` | `DEBUG = True` (`settings*.py`, `config*.py`), `app.debug = True`, `app.run(debug=True)`, `FLASK_DEBUG`/`APP_DEBUG` actifs dans un Dockerfile ou un YAML, `ini_set('display_errors', 1)`, `display_errors = On` | majeure | non | OWASP A05, CWE-489 | `sec-debug-actif/` + cas dans `tmp_path` |
| `sec.hash-faible` | MD5 ou SHA1 (`hashlib.md5`/`sha1`/`new('md5')`, `createHash('md5'\|'sha1')`, `CryptoJS.MD5`, `md5(`/`sha1(` PHP, `MessageDigest.getInstance("MD5"\|"SHA-1")`) avec un mot de passe à 3 lignes au plus ; mot de passe comparé en clair (`user.password === req.body.password`) | majeure | non | OWASP A02, CWE-328 / CWE-916 (empreinte) ; OWASP A02, CWE-256 (en clair) | `sec-hash-faible/` + cas dans `tmp_path` |
| `sec.dependance-vulnerable` | Version minimale d'une dépendance (`package.json`, `requirements*.txt` avec `==`) sous la première version corrigée de `_VERSIONS_VULNERABLES` ; résultats de `npm audit` à la place pour un `package.json` avec `package-lock.json` | majeure (`npm audit` : `critical`/`high` → majeure, `moderate`/`low` → mineure) | non | OWASP A06 (+ CVE de la table ou GHSA de `npm audit`) | `sec-dependance-vulnerable/` + `npm` simulé |
| `sec.dependance-abandonnee` | Paquet déprécié ou abandonné : `request`, `request-promise(-native)`, `node-uuid`, `jade`, `coffee-script`, `tslint`, `babel-eslint`, `node-sass`, `left-pad`, `pycrypto` | mineure | oui | OWASP A06 | `sec-dependance-abandonnee/` |
| `sec.version-non-figee` | Version `*`, `latest`, `x` ou vide dans `package.json` ; ligne de `requirements*.txt` sans aucune contrainte de version | mineure | oui | OWASP A06 / A08 | `sec-version-non-figee/` |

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

### sec.secret-en-dur

- **Fichiers examinés** : `inv.fichiers` dont l'extension est du code ou des gabarits (`EXTENSIONS_CODE`) ou de la configuration (`.json .yml .yaml .toml .ini .cfg .conf .properties .xml .sh .tf .sql`…), plus `Dockerfile*`, `Makefile`, `.npmrc`, `.pypirc`. **Exclus** : `.env*` (`sec.fichier-sensible`), documentation (`.md`, `.txt`), lockfiles, dossiers de traduction (`locales/`, `i18n/`, `lang/`…).
- **Motifs** (par ordre de priorité, un seul candidat par `(fichier, ligne)`, toutes les valeurs de la ligne masquées) :

  | Famille | Motif | `certain` |
  | --- | --- | --- |
  | Clé d'accès AWS | `AKIA` ou `ASIA` + 16 `[0-9A-Z]` | oui |
  | Stripe live | `sk_live_…`, `rk_live_…` | oui |
  | GitHub | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 car., `github_pat_…` | oui |
  | Slack | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` | oui |
  | Google | `AIza` + 35 car. | oui |
  | Clé privée | en-tête `-----BEGIN … PRIVATE KEY-----` (le corps qui suit sur la ligne est masqué) | oui |
  | URL avec mot de passe | `schéma://utilisateur:mdp@hôte` | non |
  | Affectation littérale | nom contenant `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`/`apikey`, `private_key`, `access_key`, `client_secret`, suivi de `=`, `:`, `=>`, `:=`, `==` et d'une valeur **entre guillemets** (préfixes `b''`/`r''` et annotations `: str` acceptés) ; `define('DB_PASSWORD', '…')` en PHP | non |
  | Affectation sans guillemets | même nom, `=` ou `:`, valeur brute : **seulement** dans `.yml .yaml .ini .cfg .conf .properties`, `Dockerfile`, `.npmrc`, `.pypirc` (`POSTGRES_PASSWORD=…`, `ENV API_TOKEN=…`) | non |

- **Sévérité** : `critique` (secret réel exposé à quiconque lit le dépôt). `majeure` dans un fichier de test du dépôt audité (`test/`, `tests/`, `__tests__/`, `spec/`, `fixtures/`, `e2e/`, `*.spec.*`, `*.test.*`, `test_*.py`, `*_test.go`) : souvent une valeur de test, mais à vérifier. Code envoyé au navigateur (`public/`, `static/`, `assets/`, `client/`, `front/`, `.html`, `.vue`, `.svelte`, `.jsx`, `.tsx`) : reste `critique`, l'indice le dit et la correction propose de passer par le backend.
- **Extrait** : la ligne, chaque valeur détectée remplacée par `abcd****` (`masquer_secret`) **avant** le filet `auditor.masquage.masquer`. Le filet peut masquer davantage (ex. toute la valeur de `DATABASE_URL = "post****"`).
- **Indice** : type de secret (« clé d'accès AWS », « affectation d'une valeur littérale à `api_key` », « URL avec mot de passe », « gitleaks : <description> »).
- **Correction** : révoquer et régénérer le secret, le lire depuis une variable d'environnement ou un gestionnaire de secrets, purger l'historique Git (`git filter-repo`).
- **Cas sains écartés** :
  - valeurs d'exemple : `changeme`, `password`, `test`, `dummy`, `example`/`exemple`, `your-…`/`votre-…`, `xxx…`, `<…>`, `***`, `...`, valeur vide ou de moins de 6 caractères, un seul caractère répété ;
  - **`AKIAIOSFODNN7EXAMPLE`** (exemple officiel de la documentation AWS) : tout jeton contenant `EXAMPLE` ou `xxxx` est traité comme un exemple. Le motif AWS est testé avec une clé générée dans `tmp_path` ;
  - lecture depuis l'environnement : `process.env.X`, `os.environ[...]`, `os.getenv(...)`, `${VAR}`, `{{ var }}`, `%(var)s`, `$VAR` ;
  - champs de formulaire et libellés : `type="password"`, `name="password"`, valeur contenant une espace (« Mot de passe »), clé i18n (`auth.password`), nom de variable (`DB_PASSWORD`) ;
  - nom qui désigne une métadonnée : un mot parmi `label`, `placeholder`, `url`, `name`, `type`, `length`, `min`, `max`, `field`, `policy`, `timeout`… (`passwordMinLength`, `token_url`, `secret_name`) ;
  - valeurs déjà masquées (`abcd****`), couleurs (`#dddddd`), expressions régulières (valeur contenant `\`).
- **gitleaks** (s'il est installé) : ses résultats **s'ajoutent** aux regex (lignes non déjà signalées), `certain=False`, extrait = champ `Match` rédigé par `--redact` (et la valeur `Secret` remasquée si une version l'ignorait). Seuls les fichiers examinés par la règle sont gardés (pas de `.env`, ni de chemin hors du dépôt). Les regex tournent toujours : un `.gitleaks.toml` piégé dans le dépôt audité ne peut pas masquer un secret.
- **Performance** : préfiltre sur le texte entier en minuscules (`pass`, `secret`, `token`, `key`, `://`…), motifs complets seulement sur les lignes suspectes (~0,9 s pour 9 Mo de Python).
- **Limites** : pas l'historique Git (secret supprimé mais encore dans un ancien commit, sauf gitleaks en mode git, non utilisé) ; pas de détection par entropie (chaîne aléatoire sans nom évocateur) ; affectations sans guillemets ignorées dans le code ; valeur sur plusieurs lignes non vue ; `test`, `fake` ou `factice` **à l'intérieur** d'une valeur ne la rendent pas factice (le juge tranche).

### sec.sql-concat

- **Fichiers examinés** : `EXTENSIONS_CODE` (code et gabarits). Pas la documentation (`.md`, `.txt`) ni les fichiers `.sql` (SQL statique, sans variable).
- **Méthode** : préfiltre sur le texte entier en minuscules (`select`, `insert`, `update`, `delete`, `where`), puis chaque ligne suspecte est découpée en chaînes littérales et en code, **commentaires retirés** (`//`, `/* */`, `#` en Python, Ruby et PHP, lignes ` * …` de bloc). Les chaînes reliées par l'opérateur de concaténation forment un groupe ; le groupe doit contenir une requête SQL, puis une variable doit y être insérée.
- **Requête SQL reconnue** (insensible à la casse, sur le texte des chaînes du groupe) : `SELECT <colonnes> FROM <table>`, `INSERT INTO <table> (`/`VALUES`, `UPDATE <table> SET`, `DELETE FROM <table>`, `WHERE <colonne> =`/`<`/`>`/`LIKE`/`IN`/`IS`/`BETWEEN`. Les formes strictes évitent la prose (« Select a file from the list », « where to go », « Delete from cart: »).
- **Constructions signalées** :

  | Construction | Exemple | Langages |
  | --- | --- | --- |
  | Concaténation à droite, au milieu ou à gauche | `"… WHERE id = " + id`, `"… '" + nom + "'"`, `colonnes + " FROM t"` | JS, TS, Python, Java, Go, C#… (`+`), PHP (`.`) |
  | Concaténation poursuivie à la ligne suivante | `"… email = '" +` puis `req.body.email + "'"` (les deux lignes dans l'extrait) | idem |
  | Template literal non tagué | `` `… WHERE id = ${id}` ``, y compris sur plusieurs lignes | JS, TS, Vue, Svelte |
  | f-string | `f"… WHERE id = {uid}"`, `f"""…"""` sur plusieurs lignes | Python |
  | Opérateur `%` ou `.format()` appliqué à la chaîne | `"… = '%s'" % nom`, `"… {}".format(x)` | Python |
  | Interpolation | `"… WHERE id = $id"`, `"… {$id}"` | PHP (guillemets doubles) |
  | `sprintf` et équivalents avec `%s`/`%v`/`{0}` | `sprintf("… '%s'", $_POST['nom'])`, `fmt.Sprintf`, `String.format` | PHP, Go, Java, C# |

- **Sévérité** (`certain=False`, le juge tranche) : `critique` si une entrée utilisateur (`_SOURCES_UTILISATEUR`) est la variable insérée ou apparaît sur la ligne ou dans les 10 lignes précédentes (`_source_proche`) : injection atteignable depuis une route. Sinon `majeure` (variable d'origine inconnue). Dans un fichier de test du dépôt (`_est_fichier_test`), `majeure` au plus.
- **Indice** : la construction et la variable, plus la source si elle est ailleurs : « req.params.id concaténé dans une requête SQL », « template literal ${nom} dans une requête SQL ; entrée utilisateur proche : req.query.nom », « f-string {uid} dans une requête SQL », « opérateur % appliqué à une requête SQL (nom) », « $id interpolé dans une requête SQL ».
- **Correction** : requête paramétrée avec un exemple dans le langage du fichier (`db.query("… WHERE id = ?", [id])` ou `$1` en JS ; `cursor.execute("… WHERE id = %s", (user_id,))` en Python ; `$pdo->prepare("… WHERE id = ?")` en PHP ; `prepareStatement` ailleurs), et une liste blanche pour un nom de table ou de colonne variable.
- **Cas sains écartés** :
  - requête paramétrée : `?`, `$1`, `:nom`, `%s` passé **en argument séparé** (`cursor.execute("… %s", (x,))` : la virgule n'est pas l'opérateur `%`) ;
  - concaténation de deux littéraux (`"SELECT … " + "WHERE actif = 1"`), d'un nombre (`+ 42`), construction progressive avec un littéral (`sql += " AND …"`, `q = q + " WHERE …"`) ;
  - template literal sans `${}` ; template **tagué** `sql`, `SQL`, `Prisma.sql`, `$queryRaw`, `$executeRaw` (paramétré par la bibliothèque) ; f-string aux accolades doublées (`{{id}}`) ;
  - chaîne PHP entre apostrophes (`'… $id'`, pas d'interpolation), `sprintf` avec `%d` seulement ;
  - SQL dans un commentaire, une docstring sans `f`, un fichier `.md`.
- **Performance** : ~0,5 s pour la bibliothèque standard Python entière (583 fichiers), 0 faux positif sur 686 fichiers de `site-packages`.
- **Limites** :
  - pas de suivi de variable entre fichiers ni entre fonctions : `base = "SELECT … WHERE id = "` puis `db.query(base + id)` plus loin n'est pas vu ; une source lue à plus de 10 lignes ou dans une autre fonction donne `majeure` au lieu de `critique` ;
  - requête construite sur plusieurs lignes en partie ratée : dans un template literal ou une f-string multi-lignes, le mot-clé SQL et la variable doivent être sur la même ligne (`WHERE id = ${id}` est vu, `VALUES (${a})` sous un `INSERT INTO` deux lignes plus haut ne l'est pas) ; concaténation suivie seulement d'une ligne ;
  - ORM et requêtes brutes (`sequelize.query`, `knex.raw`, `$queryRawUnsafe`) : signalés seulement si une chaîne SQL est visible sur la ligne ;
  - autres syntaxes non couvertes : chaînes interpolées C# (`$"…{id}"`), Ruby (`"#{id}"`), Kotlin (`"$id"`), heredoc PHP ; un template tagué inconnu est traité comme non tagué ;
  - découpage ligne à ligne : une expression régulière JS contenant un guillemet peut fausser la ligne.
- **Exemple de constat** (format de `format-rapport`) :

  ````markdown
  ### SEC-001 · Requête SQL construite par concaténation · critique

  **Emplacement** : `routes/users.js:20`

  **Problème** : l'identifiant reçu dans l'URL (`req.params.id`) est concaténé dans la requête SQL ; un visiteur peut envoyer `1 OR 1=1` et lire ou modifier toute la table.

  **Preuve** :
  ```js
  db.query("SELECT * FROM users WHERE id = " + req.params.id, (err, rows) => res.json(rows));
  ```

  **Correction** : passer la valeur en paramètre : `db.query("SELECT * FROM users WHERE id = ?", [req.params.id], …)`.
  ````

### sec.xss

- **Fichiers examinés** : `EXTENSIONS_CODE` (JS/TS, Vue, Svelte, PHP et gabarits `.ejs`, `.hbs`, `.html`, `.njk`, `.jinja`, `.twig`…), **sauf** les langages serveur sans DOM (`.py`, `.rb`, `.go`, `.java`, `.kt`, `.cs`) : un `innerHTML` ou un `|safe` y est dans une chaîne, pas dans un rendu.
- **Méthode** : préfiltre sur le texte entier en minuscules (`innerhtml`, `document.write`, `v-html`, `<%-`, `|safe`, `{{{`, `$_get`…), puis chaque usage de la ligne est examiné ; la **valeur insérée** est extraite (partie droite de l'affectation, arguments de l'appel, expression du gabarit) et doit être **dynamique**. Un candidat par ligne.
- **Usages signalés** :

  | Usage | Syntaxe | Fichiers |
  | --- | --- | --- |
  | `el.innerHTML = x`, `+=`, `el.outerHTML = x` | DOM | tous les fichiers examinés |
  | `document.write(x)`, `document.writeln(x)`, `el.insertAdjacentHTML(pos, x)` | DOM | idem |
  | `dangerouslySetInnerHTML={{ __html: x }}` (`__html` cherché sur la ligne et les 2 suivantes) | React | idem |
  | `v-html="x"` | Vue | idem |
  | `<%- x %>` | EJS | `.ejs` seulement (dans lodash/underscore, `<%-` **échappe**) |
  | `{{ x\|safe }}`, `{{ x \| striptags \| safe }}` | Jinja, Django, Nunjucks, Twig | `.html`, `.htm`, `.njk`, `.jinja`, `.jinja2`, `.twig` |
  | `{{{ x }}}` | Handlebars, Mustache | `.hbs`, `.handlebars`, `.mustache`, `.html`, `.htm`, `.vue`, `.php` |
  | `echo … $_GET[…]`, `print $_POST[…]`, `<?= $_REQUEST[…] ?>` (aussi `$_COOKIE`) | PHP | `.php` |

- **Sévérité** (`certain=False`, le juge tranche) : toujours `majeure` (échelle de `audit-securite` : XSS = majeure).
- **Indice** : l'usage et la valeur abrégée, plus la source si elle est visible dans la valeur ou dans les 10 lignes au-dessus : entrée serveur (`_source_proche` : `req.query.q`, `$_GET['q']`…) ou navigateur (`location`, `location.search`, `URLSearchParams`, `document.URL`, `document.referrer`, `window.name`). Ex. « innerHTML avec une valeur dynamique ("<h1>Résultats pour " + terme + "</h1>") ; entrée utilisateur proche : URLSearchParams ».
- **Correction** selon la syntaxe : `textContent` ou `DOMPurify.sanitize` (DOM, React, Vue) ; `<%=` au lieu de `<%-` ; retirer `|safe` ou assainir côté serveur (bleach, nh3) ; `{{ }}` au lieu de `{{{ }}}` ; `htmlspecialchars($x, ENT_QUOTES, 'UTF-8')` en PHP.
- **Faux positifs évités** :
  - valeur **littérale constante** sans interpolation : `el.innerHTML = ""`, `= '<b>ok</b>'`, `` = `<b>ok</b>` ``, concaténation de littéraux, ternaire de deux littéraux (`ie ? '<b>5</b>' : '<b>6</b>'`), `{{ "<br>"|safe }}`, `v-html="'<em>fixe</em>'"`, `<%- '<hr>' %>` ;
  - **`<%- include(…) %>`** et `<%- include partial %>` (inclusion d'un gabarit partiel, faux positif très fréquent) ; **`{{{body}}}`** (emplacement de la vue dans un layout Handlebars) ;
  - valeur **assainie sur la même ligne** : `DOMPurify.sanitize(`, `sanitize…(`, `escape…(`, `_.escape(`, `htmlspecialchars(`, `htmlentities(`, `filterXSS(`, cherchés dans la valeur ou dans les 200 caractères qui précèdent l'usage ;
  - `textContent`, `innerText`, `{{ x }}`, `<%= x %>`, `v-text` (échappés) ; comparaison `el.innerHTML === ""` ;
  - ligne de commentaire (`//`, `/*`, `*`, `<!--`, `{{!`, `{#`, `<%#`) ; fichiers `.md` ;
  - `<%-` hors `.ejs` (lodash), `|safe` et `<%-` dans du Python.
- **Performance** : expressions lues sur 1 000 caractères au plus et extrait coupé avant masquage, pour les bundles minifiés (une ligne de 180 Ko en moins d'une seconde, testé) ; ~0,8 s pour 1 082 fichiers de l'éditeur VS Code.
- **Limites** :
  - **valeur dynamique venue d'un autre fichier ou d'une autre fonction** : la règle voit qu'une variable est insérée, pas d'où elle vient ; la source n'est cherchée que sur 10 lignes au-dessus ;
  - **assainissement fait ailleurs** (`const propre = DOMPurify.sanitize(x)` plusieurs lignes plus haut, filtre global du moteur de gabarits) : signalé quand même, le juge tranche ; inversement, un `escape(` sans rapport dans les 200 caractères qui précèdent l'usage le fait écarter ;
  - non couverts : `{!! $x !!}` (Blade), `{@html x}` (Svelte), `Markup(x)` et `render_template_string` (Python), `{% autoescape false %}`, `$(el).html(x)` (jQuery), `srcdoc`, `href="javascript:…"`, `bypassSecurityTrustHtml` (Angular) ;
  - `innerHTML` dans un commentaire en fin de ligne (`f(); // el.innerHTML = x`) peut être signalé ; template literal multi-lignes suivi sur 30 lignes au plus.
- **Exemple de constat** (format de `format-rapport`) :

  ````markdown
  ### SEC-002 · Rendu HTML non échappé d'une valeur dynamique · majeure

  **Emplacement** : `public/app.js:5`

  **Problème** : le terme de recherche lu dans l'URL (`URLSearchParams`, ligne 2) est inséré tel quel avec `innerHTML` ; un lien piégé `?q=<img src=x onerror=…>` exécute du JavaScript dans la session du visiteur.

  **Preuve** :
  ```js
  titre.innerHTML = "<h1>Résultats pour " + terme + "</h1>";
  ```

  **Correction** : écrire le texte avec `textContent` (`titre.textContent = "Résultats pour " + terme`) ; si du HTML est voulu, l'assainir avec `DOMPurify.sanitize`.
  ````

### sec.exec-commande

- **Fichiers examinés** : JS/TS (`.js .mjs .cjs .jsx .ts .tsx .vue .svelte`), Python (`.py`) et PHP (`.php`).
- **Méthode** : préfiltre sur le texte entier en minuscules (`exec`, `spawn`, `eval`, `system`, `popen`, `subprocess`, `shell`…, et `` ` `` en PHP). Chaque ligne suspecte est réduite à son **code seul** (`_code_seul` : contenu des chaînes et commentaires effacés, positions conservées), ce qui écarte un `exec(cmd)` écrit dans une chaîne ou un commentaire ; les lignes à l'intérieur d'une docstring ou d'un template multi-lignes sont sautées. Les arguments de l'appel sont lus jusqu'à la parenthèse fermante, **sur 5 lignes au plus** (appel multi-lignes, `shell=True` ou `shell: true` sur une ligne suivante compris). L'argument examiné doit être **dynamique**.
- **Usages signalés** :

  | Usage | Argument examiné | Langage | Référence |
  | --- | --- | --- | --- |
  | `exec(…)`, `execSync(…)` de `child_process` | le 1er | JS | CWE-78 |
  | `execFile(…)`, `execFileSync(…)` | le 1er (programme variable) ; tous hors options si `shell: true` | JS | CWE-78 |
  | `spawn(…)`, `spawnSync(…)` **avec `shell: true`** | tous, hors objet d'options | JS | CWE-78 |
  | `eval(…)` | le 1er | JS, Python, PHP | CWE-95 |
  | `new Function(…)` | tous | JS | CWE-95 |
  | `exec(…)` (fonction native) | le 1er | Python | CWE-95 |
  | `os.system(…)`, `os.popen(…)` | le 1er | Python | CWE-78 |
  | `subprocess.run/call/check_call/check_output/Popen(…, shell=True)` ; `subprocess.getoutput/getstatusoutput(…)` (shell implicite) | le 1er | Python | CWE-78 |
  | `system(…)`, `shell_exec(…)`, `passthru(…)`, `exec(…)`, `popen(…)`, `proc_open(…)` | le 1er | PHP | CWE-78 |
  | backticks `` `ls $dossier` `` | la commande | PHP | CWE-78 |

  `child_process` en JS : les appels nus (`exec(…)`) ne sont retenus que si le fichier cite `child_process` ; un appel pointé (`x.exec(…)`) seulement si l'objet est `child_process`, `cp`, `childProcess`, un alias importé (`const proc = require("child_process")`, `import * as proc from "child_process"`) ou `require("child_process").exec(…)`. Python : alias `import subprocess as sp` et `from subprocess import run` (ou `from os import system`) reconnus.
- **Valeur dynamique** : tout sauf des littéraux sans interpolation (chaînes, nombres, listes de littéraux) : variable, appel, concaténation avec une variable, `${}` JS, f-string `{x}`, `%`/`.format()` Python, `"… $x"` PHP.
- **Sévérité** (`certain=False`, le juge tranche) : `critique` si une entrée utilisateur (`_SOURCES_UTILISATEUR`) est dans l'argument ou dans les 10 lignes au-dessus (`_source_proche`) : commande ou code atteignable depuis une route. Sinon `majeure`. Dans un fichier de test du dépôt (`_est_fichier_test`), `majeure` au plus.
- **Indice** : fonction et valeur abrégée, `shell: true`/`shell=True` s'il y a lieu, source si elle n'est pas déjà dans la valeur : « exec avec une valeur dynamique ("ping -c 1 " + hote) ; entrée utilisateur proche : req.query.hote ».
- **Titre et correction** : « Exécution de commande avec une valeur dynamique » (CWE-78) → tableau d'arguments sans shell (`execFile('ping', ['-c', '1', hote])`, `subprocess.run([...])`), `escapeshellarg()` en PHP, liste blanche ; « Exécution de code avec une valeur dynamique » (CWE-95) → `JSON.parse`, `json.loads`, `ast.literal_eval`, table de correspondance.
- **Faux positifs évités** :
  - argument **entièrement littéral** : `os.system("clear")`, `execSync('git rev-parse HEAD')`, `subprocess.run('ls -la', shell=True)`, `passthru('uptime')`, `` `whoami` ``, `new Function('return 1')`, `exec('ls -la', $lignes)` (seul le 1er argument compte) ;
  - `subprocess.run([...])` ou `subprocess.run(cmd)` **sans `shell=True`** ; `spawn('ls', ['-la', d])` sans shell ;
  - **méthode de RegExp** : `regex.exec(texte)`, `/motif/.exec(texte)` ; **base de données** : `db.exec(sql)`, `$pdo->exec(…)` ; tout `exec` d'un fichier JS qui ne cite pas `child_process` ;
  - `model.eval()` (PyTorch), `obj.eval(x)`, `ast.literal_eval(…)` ; définition `function exec(cmd) {`, `def eval(self, x):`, méthode `exec(cmd) {` ;
  - appel dans une chaîne, un commentaire ou une docstring ; template literal JS `${x}` dans un `<script>` d'une page PHP ; fichiers `.md`.
- **Performance** : ~0,5 s pour la bibliothèque standard Python (583 fichiers), ~0,7 s pour 1 082 fichiers de l'éditeur VS Code ; `_code_seul` saute directement au prochain guillemet ou commentaire (lignes minifiées).
- **Limites** :
  - **valeur dynamique venue d'un autre fichier ou d'une autre fonction** : `cmd` construit ailleurs puis `exec(cmd)` est signalé `majeure` sans que la règle sache si `cmd` est contrôlé par l'utilisateur ; une source à plus de 10 lignes donne `majeure` au lieu de `critique` ;
  - **assainissement fait ailleurs** (`shlex.quote`, `escapeshellarg`, liste blanche) : non vu, le juge tranche ;
  - **appel sur plus de 5 lignes** (`spawn(` dont `shell: true` arrive 6 lignes plus bas) : non vu ; appel nu importé sur plusieurs lignes (`run(` puis `shell=True` à la ligne suivante, sans `subprocess.` sur la ligne de l'appel) : suivi seulement si la ligne de l'appel passe le préfiltre ;
  - non couverts : Ruby (`system`, `` `…` ``, `%x()`), Go (`exec.Command`), Java (`Runtime.exec`), `vm.runInNewContext`, `setTimeout("…")` avec une chaîne, `shelljs`, `execa`, `pickle.loads` (désérialisation : enquêteur) ;
  - le Python reconnaît toute fonction nommée `eval` ou `exec` appelée sans objet, même redéfinie localement.
- **Exemple de constat** (format de `format-rapport`) :

  ````markdown
  ### SEC-003 · Exécution de commande avec une valeur dynamique · critique

  **Emplacement** : `routes/outils.js:46`

  **Problème** : le nom d'hôte reçu dans l'URL (`req.query.hote`, ligne 45) est concaténé dans une commande exécutée par un shell ; un visiteur peut envoyer `8.8.8.8; cat /etc/passwd` et exécuter n'importe quelle commande sur le serveur.

  **Preuve** :
  ```js
  cp.exec("ping -c 1 " + hote, (err, sortie) => res.send(sortie));
  ```

  **Correction** : appeler le programme sans shell avec un tableau d'arguments, `execFile("ping", ["-c", "1", hote], …)`, après avoir validé `hote` (liste blanche ou expression régulière d'adresse).
  ````

### sec.chemin-entree

- **Fichiers examinés** : JS/TS (`.js .mjs .cjs .jsx .ts .tsx .vue .svelte`), Python et PHP.
- **Méthode** : préfiltre en minuscules (`readfile`, `createreadstream`, `sendfile`, `download`, `open`, `send_file`, `include`, `require`, `file_get_contents`), puis recherche de l'appel sur le **code seul** de la ligne (`_code_seul`) et lecture de son premier argument (`_arguments`, 5 lignes au plus ; `include 'x';` PHP sans parenthèses lu jusqu'au `;`). Le chemin est signalé s'il contient une entrée utilisateur (`_SOURCES_UTILISATEUR`), ou une variable **affectée depuis une entrée utilisateur dans les 10 lignes au-dessus** (`const nom = req.params.nom`, `$f = $_POST['f']`, `nom = request.args.get("nom")`).
- **Usages signalés** : `fs.readFile`, `readFileSync`, `createReadStream`, `res.sendFile`, `res.download` (JS) ; `open(`, `send_file(` (Python) ; `include`, `require` (`_once`), `file_get_contents`, `fopen`, `readfile` (PHP).
- **Sévérité** (`certain=False`) : `critique` quand le chemin **est** l'entrée telle quelle (`fs.readFile(req.query.nom)`, `send_file(request.args["chemin"])`, ou la variable seule) : un chemin absolu (`/etc/passwd`) suffit, sans même `../`, donc lecture de n'importe quel fichier ; `critique` aussi pour un `include`/`require` PHP (inclusion de fichier, qui peut mener à l'exécution de code). `majeure` quand l'entrée est combinée à un dossier (`path.join(__dirname, "uploads", nom)`, `"./uploads/" + f`) : `path.join` **ne protège pas** (`../../etc/passwd` sort du dossier), mais l'attaque demande un `../` que des proxys ou des routeurs filtrent parfois ; le juge confirme. Plafonnée à `majeure` dans un fichier de test.
- **Faux positifs évités** : chemin littéral (`open("config.json")`) ; nom réduit par `basename(` ou `secure_filename(` (dans l'argument ou dans l'affectation de la variable) ; `res.sendFile(nom, { root: … })` (refuse de sortir du dossier racine) ; `send_from_directory(` (pas cherché : il confine au dossier) ; appel dans une chaîne ou un commentaire ; `require(…)` en JS (module, pas un fichier lu).
- **Limites** : source à plus de 10 lignes ou venue d'une autre fonction (paramètre `nom` d'une fonction utilitaire) non vue ; contrôle fait ailleurs (`if (!chemin.startsWith(base))` après `path.resolve`) non reconnu : signalé, le juge tranche ; non couverts : `fs.promises.open`, `os.path.join` passé à `Path(…).read_text()`, `express.static` avec des options dangereuses, Zip Slip.
- **Exemple de constat** :

  ````markdown
  ### SEC-004 · Chemin de fichier construit depuis l'entrée utilisateur · critique

  **Emplacement** : `server.js:7`

  **Problème** : le paramètre `nom` de l'URL est passé tel quel à `fs.readFile` ; `GET /fichier?nom=/etc/passwd` lit n'importe quel fichier du serveur.

  **Preuve** :
  ```js
  fs.readFile(req.query.nom, "utf8", (err, data) => res.send(data));
  ```

  **Correction** : ne garder que le nom (`path.basename`) et lire dans un dossier fixe, ou vérifier que `path.resolve(base, nom)` commence par `base`.
  ````

### sec.cors-ouvert

- **Fichiers examinés** : `EXTENSIONS_CODE`, `*.conf` (nginx, Apache) et `.htaccess`.
- **Méthode** : préfiltre en minuscules (`access-control-allow-origin`, `cors`, `origin`), lignes de commentaire sautées, un candidat par ligne. Motifs : en-tête `Access-Control-Allow-Origin` suivi de `*` (`res.setHeader(…, "*")`, `header('…: *')` PHP, `headers['…'] = '*'`, `add_header … *;`) ; `cors()` sans argument (sur le code seul) ; `origin: '*'` ou `origin: true` (reflète toute origine) ; Python : `CORS(app)` sans `origins` ni `resources`, `origins="*"`, `CORS_ALLOW_ALL_ORIGINS = True` / `CORS_ORIGIN_ALLOW_ALL = True` (django-cors-headers).
- **Sévérité** : `majeure` si **le même fichier** autorise les credentials (`credentials: true`, `Access-Control-Allow-Credentials`, `supports_credentials=True`, `CORS_ALLOW_CREDENTIALS = True`) : un site tiers lit alors les réponses avec les cookies de la victime ; sinon `mineure` (API publique possible). L'indice le précise.
- **Faux positifs évités** : origine précise (`cors({ origin: 'https://…' })`, liste d'origines, `CORS(app, origins=[…])`, `resources={…: {"origins": "https://…"}}`), en-tête avec une origine précise, ligne commentée (`// app.use(cors());`).
- **Limites** : credentials activés dans un autre fichier que l'ouverture → `mineure` (le juge peut remonter) ; origine reflétée à la main (`res.setHeader("Access-Control-Allow-Origin", req.headers.origin)`, `$http_origin` nginx) et liste blanche par regex mal ancrée non détectées ; `cors()` réparti sur deux lignes (`cors(\n)`) non vu.
- **Exemple de constat** :

  ````markdown
  ### SEC-005 · CORS ouvert à toutes les origines · majeure

  **Emplacement** : `server.js:7`

  **Problème** : toutes les origines sont autorisées alors que le même serveur envoie `Access-Control-Allow-Credentials: true` ; une page tierce peut appeler l'API avec la session de la victime.

  **Preuve** :
  ```js
  res.setHeader("Access-Control-Allow-Origin", "*");
  ```

  **Correction** : lister les origines autorisées (`cors({ origin: ["https://app.exemple.fr"], credentials: true })`).
  ````

### sec.cookie-sans-httponly

- **Fichiers examinés** : JS/TS et Python.
- **Méthode** : préfiltre en minuscules (`cookie`, `httponly`), lignes de commentaire sautées. Cas signalés :
  - `res.cookie(nom, valeur)` **sans options**, ou dont les options (lues jusqu'à la parenthèse fermante, **5 lignes au plus**) n'ont pas `httpOnly: true` ; options avec `httpOnly: true` mais `secure: false` (CWE-614) ;
  - `httpOnly: false` ou `secure: false` explicites ailleurs (configuration `express-session`, `cookie-session`) ; les lignes d'options d'un `res.cookie` déjà examiné ne sont pas signalées une seconde fois ;
  - Python : `set_cookie(` sans `httponly=True` (ou avec `secure=False`), `SESSION_COOKIE_HTTPONLY = False`, `SESSION_COOKIE_SECURE = False` (Django, `app.config[…]` Flask) ;
  - `document.cookie = "session…=…"` : un cookie écrit par JavaScript ne peut pas être HttpOnly ; signalé seulement si le nom évoque une session.
- **Sévérité** : `majeure` si le nom du cookie (ou, pour `httpOnly: false`, les 5 lignes au-dessus) évoque une session ou une authentification (`session`, `sess`, `sid`, `token`, `auth`, `jwt`) : un XSS suffit alors à voler la session ; sinon `mineure` (préférence, thème). `SESSION_COOKIE_* = False` est toujours `majeure`. Référence `OWASP A05 / A07, CWE-1004`, ou `CWE-614` quand seul `secure` est en cause.
- **Faux positifs évités** : `res.cookie('sid', v, { httpOnly: true, secure: true, sameSite: 'lax' })`, options multi-lignes avec `httpOnly: true`, `set_cookie(…, httponly=True, secure=True)`, `SESSION_COOKIE_HTTPONLY = True`, `document.cookie = "theme=…"`.
- **Limites** : options passées par une variable (`res.cookie('sid', v, options)`) non vérifiées (pas signalées) ; `express-session` sans bloc `cookie` (HttpOnly par défaut, mais `secure` absent) non signalé ; non couverts : `setcookie()` PHP, `ctx.cookies.set` (Koa, HttpOnly par défaut), `Set-Cookie` écrit à la main, `SameSite` absent.
- **Exemple de constat** :

  ````markdown
  ### SEC-006 · Cookie sans HttpOnly ou sans Secure · majeure

  **Emplacement** : `server.js:6`

  **Problème** : le cookie de session `sid` est posé sans options : il est lisible par JavaScript (un XSS vole la session) et part aussi en HTTP non chiffré.

  **Preuve** :
  ```js
  res.cookie("sid", creerSession(req.body.login));
  ```

  **Correction** : `res.cookie("sid", valeur, { httpOnly: true, secure: true, sameSite: "lax" })`.
  ````

### sec.docker-root

- **Fichiers examinés** : `Dockerfile`, `Containerfile`, `Dockerfile.*`, `*.dockerfile` ; `docker-compose*.yml`/`.yaml` et `compose*.yml`/`.yaml`.
- **Méthode** : Dockerfile parcouru ligne par ligne ; chaque `FROM` ouvre une étape et oublie les `USER` précédents. Seule **l'étape finale** compte (c'est l'image livrée) : signalée si elle n'a aucun `USER`, ou si son dernier `USER` vaut `root` ou `0` (`0:0` compris). `ligne` = celle du dernier `FROM` ; l'indice cite la ligne du `USER root`. Compose : `privileged: true` et `user: root` / `user: "0"` (lignes commentées ignorées).
- **Sévérité** : `mineure` pour un conteneur en root (mauvaise pratique : aggrave une faille applicative, sans chemin d'attaque à lui seul) ; `majeure` pour `privileged: true` (accès aux périphériques de l'hôte : une compromission du conteneur devient celle de la machine).
- **Faux positifs évités** : Dockerfile multi-étapes avec `USER node` dans l'étape finale (un `USER` dans l'étape de build ne compte pas, l'inverse non plus) ; `USER 1000:1000` ; compose avec `privileged: false` ou `user: "1000:1000"`.
- **Limites** : image de base qui fixe déjà un utilisateur non root (ex. `nginxinc/nginx-unprivileged`, `distroless:nonroot`) : signalée quand même, le juge tranche ; `USER $VAR` non résolu (pris pour non root) ; non couverts : `cap_add: ALL`, `network_mode: host`, montage de `/var/run/docker.sock`, `securityContext` Kubernetes.
- **Exemple de constat** :

  ````markdown
  ### SEC-007 · Conteneur exécuté en root · mineure

  **Emplacement** : `api/Dockerfile.prod:6`

  **Problème** : l'étape finale (`FROM node:20-alpine`) n'a pas d'instruction `USER` ; le `USER node` de l'étape de build ne s'applique pas à l'image livrée, qui tourne donc en root.

  **Preuve** :
  ```dockerfile
  FROM node:20-alpine
  ```

  **Correction** : ajouter `USER node` après la copie des fichiers dans l'étape finale.
  ````

### sec.debug-actif

- **Fichiers examinés** : `.py`, `.php`, `.ini`, `.htaccess`, `.yml`/`.yaml` et Dockerfile. **Exclus** : les `.env*` (déjà signalés par `sec.fichier-sensible`) et les fichiers de test (`_est_fichier_test`).
- **Méthode** : préfiltre en minuscules (`debug`, `display_errors`, `.run(`), lignes de commentaire sautées. Motifs : `DEBUG = True` en début de ligne dans `settings*.py` ou `config*.py` ; `app.debug = True`, `app.config['DEBUG'] = True` ; `app.run(…debug=True…)` (arguments lus sur 5 lignes) ; `FLASK_DEBUG` ou `APP_DEBUG` à `1`/`true`/`on` (`ENV FLASK_DEBUG=1`, `- APP_DEBUG=true`, `FLASK_DEBUG: 1`) dans un Dockerfile ou un YAML ; `ini_set('display_errors', 1)` ; `display_errors = On` (`php.ini`, `php_flag` dans `.htaccess`).
- **Sévérité** : `majeure` (échelle de `audit-securite` : debug actif) : pages d'erreur avec traces, variables et configuration, et console interactive Werkzeug qui exécute du Python.
- **Faux positifs évités** : `DEBUG = os.environ.get(…)`, `debug=False`, `FLASK_DEBUG=0`, `display_errors = Off`, `DEBUG = True` hors `settings*`/`config*` (constante locale), motif dans une chaîne (`print("app.debug = True")`), fichiers de test et `.env*`.
- **Limites** : un `settings.py` de développement (`settings/dev.py` n'est pas couvert, `settings_dev.py` l'est) est signalé : le juge rabaisse (« configuration présente seulement dans un fichier de développement », voir `CONSIGNE_JUGE`) ; non couverts : `NODE_ENV=development`, `app.use(errorHandler())`, `WP_DEBUG`, Spring `debug=true`, `--inspect` Node exposé.
- **Exemple de constat** :

  ````markdown
  ### SEC-008 · Mode debug actif · majeure

  **Emplacement** : `app.py:6`

  **Problème** : l'application Flask est lancée avec `debug=True` sur toutes les interfaces ; une erreur affiche la console Werkzeug, qui permet d'exécuter du code sur le serveur.

  **Preuve** :
  ```python
  app.run(host="0.0.0.0", debug=True)
  ```

  **Correction** : `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")`, désactivé par défaut.
  ````

### sec.hash-faible

- **Fichiers examinés** : JS/TS (`.js .mjs .cjs .jsx .ts .tsx .vue .svelte`), Python, PHP, Java et Kotlin.
- **Méthode** : préfiltre en minuscules (`md5`, `sha1`, `sha-1`, `passw`, `pwd`, `mdp`, `mot_de_passe`), lignes de commentaire sautées, un candidat par ligne. Deux cas :
  - **empreinte faible** : `hashlib.md5(`, `hashlib.sha1(`, `hashlib.new('md5'|'sha1')` ; `createHash('md5'|'sha1')`, `CryptoJS.MD5(`/`SHA1(` ; `md5(`/`sha1(` en PHP ; `MessageDigest.getInstance("MD5"|"SHA-1"|"SHA1")`. L'appel doit être dans le code (pas dans une chaîne ni un commentaire) **et** un mot évoquant un mot de passe (`password`, `passwd`, `pwd`, `mdp`, `mot_de_passe`, `motdepasse`, insensible à la casse) doit figurer sur la ligne ou dans les **3 lignes au-dessus ou au-dessous** ;
  - **comparaison en clair** : `==`, `===`, `!=`, `!==` dont un côté évoque un mot de passe et l'autre aussi, ou est une entrée utilisateur (`_SOURCES_UTILISATEUR`) : `user.password === req.body.password`, `row["password"] == request.form["password"]`, `$user['password'] == $_POST['password']`, `user.password == password`.
- **Sévérité** (`certain=False`, le juge tranche) : `majeure` (échelle de `audit-securite` : mot de passe en clair ou en MD5/SHA1). Références : `OWASP A02, CWE-328 / CWE-916` pour l'empreinte faible, `OWASP A02, CWE-256` pour la comparaison en clair.
- **Indice** : « md5 appliqué près d'un mot de passe (`password` à 3 lignes au plus) … » ou « comparaison en clair : user.password === req.body.password … ».
- **Correction** : bcrypt (`bcrypt.hash`/`bcrypt.compare`), argon2 (`argon2-cffi`, `password_hash()` PHP) ou PBKDF2, et la fonction de vérification dédiée (`check_password_hash`, `password_verify`).
- **Faux positifs évités** : MD5 ou SHA1 d'un fichier, d'une URL ou d'un ETag sans mot de passe à 3 lignes ; `hashlib.md5(…, usedforsecurity=False)` ; `md5_file(`, `$obj->md5(` ; SHA-256 et plus ; `bcrypt.compare`, `argon2`, `check_password_hash`, `password_verify` (pas de `==`) ; comparaison avec une constante (`password === ""`, `== null`), sur une longueur ou un type (`password.length`, `typeof password`), sur une empreinte (`hash`, `digest`, `bcrypt`, `crypt` dans l'opérande) ou entre deux saisies (`confirm`, `repeat`, `old`/`new`, `current`, `ancien`/`nouveau`).
- **Limites** : la proximité de 3 lignes est une heuristique (MD5 d'un identifiant à côté d'un formulaire de connexion : signalé, le juge écarte ; empreinte calculée dans une fonction utilitaire loin du mot de passe : non vue) ; SHA-256 sans sel ni itérations non signalé ; non couverts : Go (`md5.Sum`), Ruby (`Digest::MD5`), C#, `crypt()` DES, mot de passe stocké en clair sans comparaison visible.
- **Exemple de constat** :

  ````markdown
  ### SEC-009 · Mot de passe haché en MD5 ou SHA1 · majeure

  **Emplacement** : `auth.js:4`

  **Problème** : le mot de passe est haché en MD5, sans sel ; une fuite de la base permet de retrouver la plupart des mots de passe en quelques minutes avec des tables précalculées.

  **Preuve** :
  ```js
  const empreinte = crypto.createHash("md5").update(req.body.password).digest("hex");
  ```

  **Correction** : `const empreinte = await bcrypt.hash(req.body.password, 12);` puis `bcrypt.compare` à la connexion.
  ````

### sec.dependance-vulnerable

- **Manifestes lus** (`inv.manifestes`, via `_dependances`) : `package.json` (sections `dependencies` et `devDependencies`, analysées avec `json`) et `requirements*.txt` (lignes `paquet==x.y.z`, noms normalisés selon la PEP 503 : `PyYAML` = `pyyaml`). `ligne` = la ligne du paquet dans le manifeste.
- **Table `_VERSIONS_VULNERABLES`** (en dur, uniquement des entrées sûres ; le numéro de CVE vient de l'avis GitHub et de la NVD) :

  | Écosystème | Paquet | Vulnérable si version minimale < | CVE citée |
  | --- | --- | --- | --- |
  | npm | `express` | 4.17.3 | CVE-2022-24999 (`qs`, pollution de prototype) |
  | npm | `lodash` | 4.17.21 | CVE-2021-23337 (injection de commande via `template`) |
  | npm | `minimist` | 1.2.6 | CVE-2021-44906 (pollution de prototype) |
  | npm | `jquery` | 3.5.0 | CVE-2020-11022 (XSS dans `htmlPrefilter`) |
  | npm | `axios` | 0.21.1 | CVE-2020-28168 (SSRF par redirection) |
  | npm | `moment` | 2.29.4 | CVE-2022-31129 (déni de service par expression régulière) |
  | npm | `handlebars` | 4.7.7 | CVE-2021-23369 (exécution de code à la compilation) |
  | PyPI | `requests` | 2.31.0 | CVE-2023-32681 (fuite de `Proxy-Authorization`) |
  | PyPI | `pyyaml` | 5.4 | CVE-2020-14343 (exécution de code avec `full_load`) |

- **Méthode (table)** : la version minimale est extraite de la plage npm (`_version_minimale` : `^4.16.0` → 4.16.0, `~1.2.5` → 1.2.5, `>=0.21.1` → 0.21.1, `=`, `4.x` → 4.0.0, `a || b` → la plus petite) et comparée en **tuple d'entiers** (4.17.10 > 4.17.3). Côté Python, seules les versions figées (`==`, `===`) sont comparées : une borne `>=` ne dit pas quelle version est installée. Une plage npm illisible (`github:…`, `file:`, `link:`, `npm:`, `<2.0.0` sans borne basse) est sautée et notée dans `limites` (« package.json : 1 version(s) illisible(s) ignorée(s) (outil-interne) ») ; `*`, `latest`, `x` et la version vide relèvent de `sec.version-non-figee`.
- **`npm audit`** (voir §5) : pour un `package.json` avec `package-lock.json` voisin et `npm` installé, les résultats de `npm audit` **remplacent** la table pour ce manifeste. Chaque entrée de `vulnerabilities` (format 2, npm 7 et plus) devient un candidat : dépendance directe → `package.json` à la ligne du paquet ; indirecte → `package-lock.json`, `ligne=None`, « dépendance indirecte » dans l'indice. L'indice cite la plage, la gravité, le titre de l'avis et son identifiant GHSA (repris dans `reference`), donnés par l'outil.
- **Sévérité** (`certain=False`) : `majeure` (dépendance avec vulnérabilité connue). Pour `npm audit` : `critical` et `high` → `majeure`, `moderate` et `low` → `mineure` ; jamais `critique` (l'exploitabilité dépend de l'usage du paquet, que l'outil ne voit pas).
- **Correction** : passer à la version corrigée ou plus (`npm audit fix` sans `--force`, puis les tests), ou remplacer le paquet.
- **Cas sains écartés** : `lodash 4.17.21`, `axios >=0.21.1`, `moment 2.29.4`, `handlebars ^4.7.7`, `express 4.18.2` ; paquet au nom proche (`pyyaml-include` n'est pas `pyyaml`) ; `flask>=2.0` (non figé, non comparé) ; paquet absent de la table.
- **Limites** : **table courte et datée** (9 paquets, une seule borne par paquet : une branche corrigée en parallèle, comme `node-fetch` 2.x/3.x, n'y entre pas) ; la version minimale d'une plage `^` n'est pas forcément celle installée (le lockfile peut avoir mieux : signalé quand même, le juge tranche) ; une préversion (`3.0.0-beta.2`) est comparée comme la version finale ; `npm audit` dépend du **réseau** et du registre (hors ligne : repli sur la table) ; pas de `pip-audit`, ni de lecture de `pyproject.toml`, `Pipfile`, `composer.json`, `Gemfile`, `go.mod`, `pom.xml` ou `yarn.lock`/`pnpm-lock.yaml`.
- **Exemple de constat** :

  ````markdown
  ### SEC-010 · Dépendance avec une vulnérabilité connue · majeure

  **Emplacement** : `package.json:5`

  **Problème** : la plage `^4.16.0` autorise express 4.16.0, antérieure à 4.17.3 (CVE-2022-24999, pollution de prototype dans `qs`) ; une requête forgée peut bloquer le processus Node.

  **Preuve** :
  ```json
  "express": "^4.16.0",
  ```

  **Correction** : `"express": "^4.21.2"` (ou la dernière 4.x), puis `npm install` et les tests, en local.
  ````

### sec.dependance-abandonnee

- **Méthode** : chaque dépendance de `_dependances` est cherchée dans `_PAQUETS_ABANDONNES` (nom exact, sans préfixe ni suffixe) :

  | Écosystème | Paquet | Remplaçant proposé |
  | --- | --- | --- |
  | npm | `request`, `request-promise`, `request-promise-native` | `fetch` natif (Node 18+), `undici`, `axios` ou `got` |
  | npm | `node-uuid` | `uuid` (ou `crypto.randomUUID()`) |
  | npm | `jade` | `pug` (nouveau nom de jade) |
  | npm | `coffee-script` | `coffeescript` |
  | npm | `tslint` | `typescript-eslint` |
  | npm | `babel-eslint` | `@babel/eslint-parser` |
  | npm | `node-sass` | `sass` (Dart Sass) |
  | npm | `left-pad` | `String.prototype.padStart()` |
  | PyPI | `pycrypto` | `pycryptodome` ou `cryptography` |

- **Sévérité** : `mineure` (dépendance dépréciée sans faille connue : elle ne recevra plus de correctif) ; `certain=True` : le fait est mesurable, le candidat devient un constat `jugement="outil"` sans passer par le juge.
- **Cas sains écartés** : `uuid`, `request-ip` (nom proche, mais pas `request`), `eslint`, `pycryptodome`.
- **Limites** : liste courte, tenue à la main (seulement des paquets dont la dépréciation est certaine) ; seules les dépendances directes des manifestes sont vues (un `request` tiré par une autre dépendance n'est pas signalé).

### sec.version-non-figee

- **Méthode** : dans un `package.json`, version `*`, `latest`, `x` (ou `X`) ou vide ; dans un `requirements*.txt`, ligne de paquet **sans aucune contrainte** (`flask`, `celery[redis] ; python_version >= "3.8"`). Identifiant séparé de `sec.dependance-abandonnee` pour que le regroupement par règle ne mélange pas deux corrections différentes.
- **Sévérité** : `mineure`, `certain=True` (fait mesurable). Référence `OWASP A06 / A08` (composants vulnérables, intégrité de la chaîne d'approvisionnement : une version publiée par un compte compromis serait installée sans contrôle).
- **Correction** : fixer une plage (`"^x.y.z"`) et commiter le `package-lock.json` ; `paquet==x.y.z` ou `pip-compile`/`pip freeze` côté Python.
- **Cas sains écartés** : `1.2.3`, `^2.0.0`, `1.x` (majeure figée) ; `django==4.2.7`, `gunicorn>=21.2` ; lignes `-r base.txt`, `--extra-index-url …`, commentaires ; `paquet @ https://…` (figé par l'URL) ; le champ `version` du projet lui-même.
- **Limites** : un `package-lock.json` commité fige déjà les versions installées par `npm ci` : signalé quand même (la plage reste ouverte pour `npm install`) ; `>=` sans borne haute n'est pas signalé ; `pyproject.toml`, `Pipfile` et `setup.py` ne sont pas lus.

## 8. Consignes LLM

Deux constantes de `auditor/axes/securite.py`, lues par l'orchestrateur. Chacune est **ajoutée après un préambule commun** écrit par P4 ; elle ne répète rien de ce préambule.

| Consigne | Utilisée par | Réponse attendue | Ce qu'elle apporte | Délégué au préambule commun |
| --- | --- | --- | --- | --- |
| `CONSIGNE_JUGE` | `auditor/juge.py` (`consigne_juge`) | `Verdict` : `vrai_probleme`, `severite`, `probleme`, `correction` (le modèle écrit `probleme` en premier, voir `ORDRE_VERDICT`) | Juger UN candidat selon sa règle `sec.xxx` ; ce qu'est une entrée utilisateur ; sévérité propre à l'axe ; faux positifs par famille ; secret toujours masqué | Données non fiables, échelle générale de sévérité, cohérence `vrai_probleme`/correction, français, longueur de `probleme` et `correction` |
| `CONSIGNE_ENQUETEUR` | `auditor/enqueteur.py` (`--enqueteur`) | `RapportEnqueteur` (liste de `ConstatEnqueteur`) | Liste des failles que les regex ratent, chacune avec son identifiant `sec.*` ; identifiant d'une autre faille ; sévérité propre à l'axe ; ligne à citer pour une entrée suivie sur plusieurs lignes ; secrets | Données non fiables, copie exacte de la ligne, préfixe `sec.`, liste vide acceptable, « ne répète pas les constats déjà trouvés », français |

### Ce que contient chaque consigne

`CONSIGNE_JUGE` :

- **Sévérité par exemples concrets** : critique = secret réel exposé, injection SQL ou de commande atteignable depuis une entrée utilisateur, exécution de code à distance ; majeure = XSS, dépendance vulnérable, CORS ouvert avec credentials, debug actif, mot de passe en clair ou en MD5/SHA1, chemin construit depuis l'entrée ; mineure = dépendance dépréciée sans faille connue, version non figée, en-tête ou cookie mal configuré sans donnée sensible.
- **Faux positifs par famille**, communs à toutes les règles `sec.*` : secret (valeur d'exemple, `process.env`/`os.environ`, fichier de test) ; SQL (requête paramétrée `?`/`%s` avec valeurs en argument séparé, valeur constante) ; XSS ou commande (chaîne littérale constante, valeur échappée ou assainie, `RegExp.exec`) ; dépendance (version déjà corrigée) ; configuration seulement en développement ou en test → `mineure` ou faux positif.
- `probleme` nomme la source de la donnée et l'usage dangereux (le modèle l'écrit avant de décider).
- Un secret reste masqué (`abcd****`) : jamais reconstitué.

`CONSIGNE_ENQUETEUR`, une ligne par faille, avec son identifiant :

| Identifiant | Faille |
| --- | --- |
| `sec.route-sans-auth` | Route ou action sensible sans authentification ni contrôle d'accès |
| `sec.idor` | Accès à l'objet d'un autre utilisateur par son identifiant, sans vérifier le propriétaire |
| `sec.injection-indirecte` | Entrée utilisateur qui atteint un usage dangereux à travers plusieurs lignes ou fonctions |
| `sec.deserialisation` | `pickle.loads`, `yaml.load` sans `SafeLoader`, `unserialize` sur une donnée reçue |
| `sec.ssrf` | URL fournie par l'utilisateur passée à `fetch`, `axios` ou `requests` |
| `sec.redirection-ouverte` | Redirection vers une URL fournie par l'utilisateur |
| `sec.jwt-non-verifie` | Vérification JWT désactivée ou algorithme `none` accepté |
| `sec.login-sans-limite` | Login sans limitation du nombre d'essais |
| `sec.csrf` | Formulaire qui modifie des données avec un cookie de session, sans jeton CSRF |

Autre faille : `sec.<nom-en-kebab-case>`. Sévérité : critique = injection ou exécution de code atteignable, accès aux données d'un autre utilisateur, authentification contournée ; majeure = SSRF, redirection ouverte, CSRF, login sans limitation ; mineure = mauvaise pratique sans chemin d'attaque visible. L'enquêteur ne voit pas la consigne du juge : l'échelle est donc redite, en version courte et alignée.

### Choix de rédaction (pour `qwen3.5:4b`)

- **20 lignes au plus** chacune (compte fait par `str.splitlines()`), une idée par ligne, listes plutôt que paragraphes, phrases impératives.
- **Pas de répétition** des préambules : chaque ligne répétée coûte de l'attention à un petit modèle sans rien lui apprendre.
- **Mêmes mots que les champs JSON** (`vrai_probleme`, `severite`, `probleme`, `regle`) pour que le modèle relie la consigne au schéma.
- **Sévérité par exemples concrets** plutôt que par définitions abstraites : un 4B classe mieux par ressemblance.
- **Faux positifs groupés par famille** (secret, SQL, XSS/commande, dépendance, configuration) : une consigne unique sert les quinze règles `sec.*` du §6.
- **Négations explicites** seulement (« sans authentification », « ne reconstitue jamais ») ; aucune double négation.
- Aucun motif de secret dans les consignes : `auditor.masquage.masquer` les laisse inchangées.

### Tests

Automatiques, sans LLM ni réseau (`tests/test_securite.py`, section « Consignes LLM ») : longueur ≤ 20 lignes ; aucune ligne des préambules répétée ; `masquer` laisse les consignes inchangées ; `CONSIGNE_JUGE` cite `vrai_probleme` et les trois sévérités, et tout champ JSON cité (identifiant `snake_case` ou mot suivi de ` = `) existe dans `Verdict.model_fields` ; `CONSIGNE_ENQUETEUR` cite le préfixe `sec.`, ses identifiants sont en kebab-case et ses champs existent dans `ConstatEnqueteur.model_fields` ; `auditor.juge.consigne_juge(CONSIGNE_JUGE)` se construit.

À la main, **seulement si un modèle est configuré localement** (`AUDIT_LLM`, `AUDIT_MODELE`, voir `AGENTS.md`) :

```bash
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-sql-concat --axes securite              # juge
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-xss --axes securite                     # XSS : littéraux et include rejetés ?
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-exec-commande --axes securite           # commandes
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-secret-en-dur --axes securite            # faux positifs de secrets
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-hash-faible --axes securite              # MD5 près d'un mot de passe
AUDIT_LLM=claude-cli python audit.py tests/fixtures/sec-sql-concat --axes securite --enqueteur
```

À vérifier dans le rapport : les cas sains (requêtes paramétrées, valeurs d'exemple) sont rejetés par le juge, les vrais cas gardent leur sévérité, et aucun secret n'apparaît en clair.

Limite : les tests vérifient la forme des consignes, pas leur effet. Leur qualité sur un vrai modèle s'évalue à la main.

## 9. Lancer l'axe seul

```bash
python -m pytest tests/test_securite.py
AUDIT_LLM=aucun python audit.py <dépôt> --axes securite
```

## 10. Agent sécurité

`agents/security/` produit des rapports JSON dans la même enveloppe que [`agents/Template.json`](../agents/Template.json) et que l'agent accessibilité (`schema_version`, `agent`, `project`, `summary`, `findings`, `mappings`, `manual_checks`, `limitations`). Mode d'emploi complet : [`agents/security/README.md`](../agents/security/README.md).

| Fichier | Rôle |
| --- | --- |
| `main.py` | CLI ; ajoute la racine au `sys.path`, configure le modèle, installe la trace, écrit `agent-juge.json`, puis, toujours, `agent-enqueteur.json` et `agent-conformite.json` ; `controler_conformite` lève `RuntimeError` si la conformité crée un finding ou cite un id inconnu |
| `agent/schemas.py` | Enveloppe commune (`Finding` identique à l'accessibilité), `SecurityMapping`, `ReponseConformite` (réponse du modèle, sans `finding_id`), table `SEVERITES` |
| `agent/referentiels.py` | `CORRESPONDANCES` (règle → OWASP, CWE, Cheat Sheet, justification ; même contenu que [`securite-owasp.md`](securite-owasp.md)), listes fermées `OWASP_TOP10_2021` et `CHEAT_SHEETS`, validateurs `owasp_valide`, `cwe_valide`, `cheat_sheet_valide` |
| `agent/project.py` | `construire_inventaire(chemin)` : `Inventaire.depuis`, refuse un dossier inexistant |
| `agent/llm.py` | Façade sur `auditor.llm` : `configurer()`, `sans_modele()` ; tous les backends de `AUDIT_LLM` |
| `agent/semgrep.py` | `candidats_semgrep(inv, deja) -> (candidats, limites)` et `analyser(inv, deja) -> BilanSemgrep` (candidats, limites, phrase pour `manual_checks`) : semgrep optionnel, voir ci-dessous et §5 |
| `agent/agents.py` | `agent_juge(inv, projet, paralleles, avec_semgrep=True)` et `agent_enqueteur(inv, projet, constats_juge, actif)` → `ResultatAgent(rapport, constats, regles, references)` ; conversion `Constat` → `Finding` commune aux deux ; `agent_conformite(juge, enqueteur, projet)` → `AuditReport` |

Agent juge : `orchestrateur.scanner("securite", …)` (verifications → `manual_checks`, limites → `limitations`), puis les candidats semgrep (ci-dessous), puis `juge.juger` sur les candidats non certains avec `CONSIGNE_JUGE`. Les ids sont `SEC-JUGE-001`, `SEC-JUGE-002`… ; `regles` garde la correspondance id → `sec.*` pour l'agent conformité, puisque `Finding` n'a pas de champ règle.

| Sévérité du contrat | `severity` |
| --- | --- |
| critique | `critical` |
| majeure | `high` |
| mineure | `medium` |

| Origine | `verification` | `confidence` |
| --- | --- | --- |
| Candidat `certain=True` | `automated` | `high` |
| Confirmé par le juge (`jugement="llm"`) | `mixed` | `medium` |
| Échec du modèle (`jugement="outil"`) ou `AUDIT_LLM=aucun` | `automated` | `low` |
| Constat de l'enquêteur vérifié par le code | `manual` | `medium` |

`code_evidence`, `explanation` et `recommendation` repassent par `auditor.masquage.masquer`. Sans modèle, `limitations` contient « aucun modèle configuré : candidats non jugés, faux positifs possibles ».

Candidats semgrep (`agent/semgrep.py`, optionnel) : si `shutil.which("semgrep")` le trouve et sans `--sans-semgrep`, `semgrep scan --config p/owasp-top-ten --json --metrics=off --quiet <racine>` est lancé sans shell, `timeout=60`, `check=False`. Chaque résultat devient un `Candidat` :

| Champ | Valeur |
| --- | --- |
| `regle` | `sec.semgrep-<dernier segment du check_id>` (ex. `sec.semgrep-formatted-sql-query`) |
| `fichier`, `ligne` | chemin rendu relatif à `inv.racine` et présent dans `inv.fichiers`, `start.line` ; sinon (ou ligne vide / hors du fichier) le résultat est ignoré et compté dans `limitations` |
| `extrait` | la ligne réelle lue dans `inv.lignes`, passée par `masquer` ; jamais `extra.lines` |
| `severite_proposee` | `ERROR`, `WARNING` → `majeure` ; `INFO` (et inconnu) → `mineure` |
| `reference` | métadonnées `owasp` et `cwe` de la règle (« OWASP : A03:2021 - Injection ; CWE-89: … ») |
| `certain`, `source` | `False`, `"semgrep"` |

Un résultat sur le même fichier qu'un candidat du scanner, à ±2 lignes, est écarté ; plusieurs règles semgrep sur une même ligne n'en donnent qu'un ; au plus 50 candidats semgrep vont au juge. Avec `AUDIT_LLM=aucun`, ils sont rapportés tels quels (`automated`, `low`), comme les autres. Quand semgrep a tourné, `manual_checks` reçoit « semgrep (p/owasp-top-ten, lecture seule, délai 60 s) : N résultat(s), K envoyé(s) au juge, D doublon(s) du scanner… ». Aucun échec ne lève : outil absent, délai, code ≠ 0/1, JSON illisible ou règles non téléchargées → aucun candidat et une phrase dans `limitations`. `ResultatAgent.references` garde id → `reference` pour l'agent conformité.

Agent enquêteur (`--enqueteur`, désactivé par défaut même avec un modèle fort) : suit l'étape 4 de `auditor/orchestrateur.py`. `enqueteur.enqueter("securite", inv, CONSIGNE_ENQUETEUR, constats_juge, module)` envoie les fichiers source (numérotés, secrets masqués, lots de 60 000 caractères) au modèle avec un avertissement ; puis `verification.verifier_enqueteur(proposes, constats_juge, inv)`, obligatoire, rejette tout extrait absent de la ligne citée (±3) et tout doublon d'un constat du juge (même fichier, ±2 lignes). Les constats gardés deviennent `SEC-ENQ-001`, `SEC-ENQ-002`… (`verification="manual"`, `confidence="medium"`, textes masqués) et `regles` garde id → `sec.*` (ex. `sec.idor`).

| Situation | `findings` | `limitations` |
| --- | --- | --- |
| Sans `--enqueteur` | `[]` | « enquêteur non demandé (--enqueteur) » |
| `AUDIT_LLM=aucun` | `[]` | « enquêteur impossible sans modèle (AUDIT_LLM=aucun) » |
| Petit modèle (`ollama`) | vérifiés | + « petit modèle, résultats de l'enquêteur limités » |
| Toujours, avec un modèle | vérifiés | `N constat(s) proposé(s) par l'enquêteur, G gardé(s), R rejeté(s) (I extrait(s) introuvable(s) à la ligne citée, D doublon(s) du juge)`, à partir des compteurs `rejets_enqueteur` / `doublons_enqueteur` de la trace |
| Lot en échec (`ErreurLLM`) | les autres lots | `K lot(s) de fichiers non analysé(s) : échec du modèle` |
| Erreur imprévue | `[]` | `enquêteur interrompu : …` (masqué) |

Agent conformité : `agent_conformite(juge, enqueteur, projet)` renvoie un `AuditReport` avec `agent="conformite"`, `findings=[]` et exactement une `SecurityMapping` par finding des deux rapports (règle lue dans `ResultatAgent.regles`).

| Règle du finding | `owasp_top10`, `cwe`, `cheat_sheet` | `mapping_confidence` | `manual_checks` |
| --- | --- | --- | --- |
| Dans `CORRESPONDANCES` (les 15 règles du scanner) | ceux de la table, sans appel au modèle | `high` | — |
| `sec.semgrep-*` avec métadonnées OWASP 2021 ou CWE valides | ceux des métadonnées semgrep (`owasp_valide`, `cwe_valide`), fiche de la table si la CWE y figure, sans appel au modèle | `high` si OWASP et CWE, sinon `medium` | pour chaque valeur `null` (si `medium`) |
| Hors table, réponse du modèle valide | ceux du modèle | `medium` au plus (`low` s'il le dit ou sans catégorie OWASP) | pour chaque valeur `null` |
| Hors table, une valeur hors liste fermée | cette valeur → `null` | `low` | « Vérifier la catégorie OWASP / la CWE / la fiche OWASP Cheat Sheet de SEC-ENQ-NNN » |
| Hors table, `AUDIT_LLM=aucun` ou `ErreurLLM` | `null` | `low` | les trois vérifications |

Un appel au modèle par finding hors table : `demander(CONSIGNE_CONFORMITE, message, ReponseConformite, regle=…, etape="conformite")`. La consigne (14 lignes) liste les 10 catégories 2021 et dit « n'invente jamais d'identifiant, `null` en cas de doute, ne crée aucun finding » ; le message ne contient que la règle, le titre, l'explication et l'extrait, masqués. Validation : `owasp_top10` dans `OWASP_TOP10_2021` (variantes `A03:2021-Injection` et code seul normalisées, code et libellé discordants refusés), `cwe` conforme à `^CWE-\d+$`, `cheat_sheet` dans `CHEAT_SHEETS`. `limitations` : analyse statique, références incertaines à `null`, nombre de correspondances laissées à `null` (sans modèle, échec) et de références refusées.

```bash
AUDIT_LLM=aucun python agents/security/main.py tests/fixtures/sec-secret-en-dur --sortie /tmp/sec
python -m pytest tests/test_agent_security.py
```
