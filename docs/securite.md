# Axe sécurité

Documentation de référence du module `auditeur/axes/securite.py` (rôle P2). Historique : [`CHANGELOG.md`](../CHANGELOG.md). Correspondance règle → OWASP Top 10 → CWE : [`securite-owasp.md`](securite-owasp.md).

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
| `_lignes_suspectes(texte, indices=_INDICES_SECRETS)` | Index (0-based) des lignes qui contiennent un fragment du motif `indices` (en minuscules), cherché en une passe sur le texte entier : préfiltre rapide avant les motifs complets |
| `_SOURCES_UTILISATEUR` | Regex des entrées utilisateur, partagée par les règles d'injection (SQL, puis XSS, commandes, chemins) : `req.(params\|query\|body\|cookies\|headers)`, `request.(args\|form\|values\|json\|GET\|POST\|data\|files\|cookies)`, `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `ctx.query`, `ctx.request.body`, `params[…]` (Rails), avec l'accès qui suit (`req.query.id`, `request.args.get("id")`, `$_GET['id']`) |
| `_source_proche(lignes, i, rayon=10)` | Première entrée utilisateur trouvée sur la ligne `i` (0-based) puis en remontant jusqu'à `rayon` lignes ; `None` sinon. Sert à proposer `critique` plutôt que `majeure` |
| `_code_seul(ligne, ext)` | La ligne, même longueur, avec le contenu des chaînes remplacé par `_` et les commentaires par des espaces : une regex appliquée dessus ne trouve que du code, aux mêmes positions que dans la ligne |
| `_arguments(lignes, i, debut, ext)` | `(arguments, suite)` d'un appel dont la parenthèse ouvrante précède `lignes[i][debut]`, suivi sur 5 lignes au plus ; `_premier_argument(arguments, ext)` coupe à la première virgule de niveau 0 |
| `_est_constante(expression, ext)` | `True` si l'expression n'est faite que de littéraux sans interpolation (`""`, `'ls'`, `["a", 1]`) ; `False` dès qu'une variable, un appel, `${}`, une f-string ou `$x` PHP y entre |
| `_gravite_injection(fichier, lignes, i, valeur)` | `(sévérité, source, complément d'indice)` pour une injection : `critique` si une entrée utilisateur est dans la valeur ou proche, sinon `majeure`, plafonnée à `majeure` dans un fichier de test |
| `_est_commentaire(ligne)`, `_est_dockerfile(nom)`, `_est_compose(nom)` | Helpers des règles de configuration : ligne de commentaire entière (`//`, `/*`, `*`, `#`, `;`…), `Dockerfile`/`Containerfile`/`Dockerfile.*`/`*.dockerfile`, `docker-compose*.yml`/`compose*.yaml` |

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
| `gitleaks` | Secrets dans le code (`sec.secret-en-dur`) : `gitleaks detect --source <racine> --no-git --redact --no-banner --report-format json --report-path <tmp>`, sans shell, délai 4 s | Toujours les regex de la règle ; gitleaks absent, délai dépassé, code de sortie ≠ 0/1 ou rapport illisible → phrase dans `limites` (« gitleaks absent : repli sur regex… ») |
| `npm audit` | Dépendances vulnérables, seulement avec `package-lock.json` | à venir (étape dépendances) |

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
- **Extrait** : la ligne, chaque valeur détectée remplacée par `abcd****` (`masquer_secret`) **avant** le filet `auditeur.masquage.masquer`. Le filet peut masquer davantage (ex. toute la valeur de `DATABASE_URL = "post****"`).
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
  ### SEC-003 · Chemin de fichier construit depuis l'entrée utilisateur · critique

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
  ### SEC-004 · CORS ouvert à toutes les origines · majeure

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
  ### SEC-005 · Cookie sans HttpOnly ou sans Secure · majeure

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
  ### SEC-006 · Conteneur exécuté en root · mineure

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
  ### SEC-007 · Mode debug actif · majeure

  **Emplacement** : `app.py:6`

  **Problème** : l'application Flask est lancée avec `debug=True` sur toutes les interfaces ; une erreur affiche la console Werkzeug, qui permet d'exécuter du code sur le serveur.

  **Preuve** :
  ```python
  app.run(host="0.0.0.0", debug=True)
  ```

  **Correction** : `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")`, désactivé par défaut.
  ````

## 8. Consignes LLM

Deux constantes de `auditeur/axes/securite.py`, lues par l'orchestrateur. Chacune est **ajoutée après un préambule commun** écrit par P4 ; elle ne répète rien de ce préambule.

| Consigne | Utilisée par | Réponse attendue | Ce qu'elle apporte | Délégué au préambule commun |
| --- | --- | --- | --- | --- |
| `CONSIGNE_JUGE` | `auditeur/juge.py` (`consigne_juge`) | `Verdict` : `vrai_probleme`, `severite`, `probleme`, `correction` (le modèle écrit `probleme` en premier, voir `ORDRE_VERDICT`) | Juger UN candidat selon sa règle `sec.xxx` ; ce qu'est une entrée utilisateur ; sévérité propre à l'axe ; faux positifs par famille ; secret toujours masqué | Données non fiables, échelle générale de sévérité, cohérence `vrai_probleme`/correction, français, longueur de `probleme` et `correction` |
| `CONSIGNE_ENQUETEUR` | `auditeur/enqueteur.py` (`--enqueteur`) | `RapportEnqueteur` (liste de `ConstatEnqueteur`) | Liste des failles que les regex ratent, chacune avec son identifiant `sec.*` ; identifiant d'une autre faille ; sévérité propre à l'axe ; ligne à citer pour une entrée suivie sur plusieurs lignes ; secrets | Données non fiables, copie exacte de la ligne, préfixe `sec.`, liste vide acceptable, « ne répète pas les constats déjà trouvés », français |

### Ce que contient chaque consigne

`CONSIGNE_JUGE` :

- **Sévérité par exemples concrets** : critique = secret réel exposé, injection SQL ou de commande atteignable depuis une entrée utilisateur, exécution de code à distance ; majeure = XSS, dépendance vulnérable, CORS ouvert avec credentials, debug actif, mot de passe en clair ou en MD5/SHA1, chemin construit depuis l'entrée ; mineure = dépendance dépréciée sans faille connue, version non figée, en-tête ou cookie mal configuré sans donnée sensible.
- **Faux positifs par famille**, pour couvrir les règles actuelles et celles des étapes suivantes : secret (valeur d'exemple, `process.env`/`os.environ`, fichier de test) ; SQL (requête paramétrée `?`/`%s` avec valeurs en argument séparé, valeur constante) ; XSS ou commande (chaîne littérale constante, valeur échappée ou assainie, `RegExp.exec`) ; dépendance (version déjà corrigée) ; configuration seulement en développement ou en test → `mineure` ou faux positif.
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
- **Faux positifs groupés par famille** (secret, SQL, XSS/commande, dépendance, configuration) : une consigne unique sert toutes les règles `sec.*`, y compris celles des étapes à venir.
- **Négations explicites** seulement (« sans authentification », « ne reconstitue jamais ») ; aucune double négation.
- Aucun motif de secret dans les consignes : `auditeur.masquage.masquer` les laisse inchangées.

### Tests

Automatiques, sans LLM ni réseau (`tests/test_securite.py`, section « Consignes LLM ») : longueur ≤ 20 lignes ; aucune ligne des préambules répétée ; `masquer` laisse les consignes inchangées ; `CONSIGNE_JUGE` cite `vrai_probleme` et les trois sévérités, et tout champ JSON cité (identifiant `snake_case` ou mot suivi de ` = `) existe dans `Verdict.model_fields` ; `CONSIGNE_ENQUETEUR` cite le préfixe `sec.`, ses identifiants sont en kebab-case et ses champs existent dans `ConstatEnqueteur.model_fields` ; `auditeur.juge.consigne_juge(CONSIGNE_JUGE)` se construit.

À la main, **seulement si un modèle est configuré localement** (`AUDIT_LLM`, `AUDIT_MODELE`, voir `AGENTS.md`) :

```bash
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-sql-concat --axes securite              # juge
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-xss --axes securite                     # XSS : littéraux et include rejetés ?
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-exec-commande --axes securite           # commandes
AUDIT_LLM=ollama python audit.py tests/fixtures/sec-secret-en-dur --axes securite            # faux positifs de secrets
AUDIT_LLM=claude-cli python audit.py tests/fixtures/sec-sql-concat --axes securite --enqueteur
```

À vérifier dans le rapport : les cas sains (requêtes paramétrées, valeurs d'exemple) sont rejetés par le juge, les vrais cas gardent leur sévérité, et aucun secret n'apparaît en clair.

Limite : les tests vérifient la forme des consignes, pas leur effet. Leur qualité sur un vrai modèle s'évalue à la main.

## 9. Lancer l'axe seul

```bash
python -m pytest tests/test_securite.py
AUDIT_LLM=aucun python audit.py <dépôt> --axes securite
```
