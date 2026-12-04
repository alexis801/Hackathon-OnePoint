"""Axe sécurité (P2) : trouve les candidats de sécurité d'un dépôt, sans les juger.

Le scanner trouve, le juge LLM tranche (docs/CONTRAT.md §2 et §3). Garanties de `trouver_candidats` :
- déterministe et sans LLM, moins de 5 s sur les dépôts du jour ;
- ne lève jamais d'exception : une règle qui plante ou un fichier illisible devient une phrase de `limites` ;
- aucun secret en clair : `extrait` et `indice` passent toujours par le masquage (4 caractères puis `****`) ;
- le dépôt audité n'est jamais exécuté : il est lu uniquement à travers l'`Inventaire`.

Ajouter une règle : écrire `_regle_xxx(inv, res)` puis l'inscrire dans `REGLES`.
Documentation de référence : docs/securite.md.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import tempfile
from bisect import bisect_right
from itertools import accumulate
from pathlib import Path, PurePosixPath
from typing import Callable, Iterator, NamedTuple

from auditeur.contrat import Axe, Candidat, Inventaire, ResultatScan
from auditeur.masquage import masquer, masquer_valeur

AXE: Axe = "securite"
SOURCE = "scanner:securite"
LONGUEUR_EXTRAIT = 300  # caractères max d'un extrait

# Extensions des fichiers de code et de gabarits parcourus par les règles qui lisent le code.
EXTENSIONS_CODE = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs",
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".pug", ".njk", ".jinja", ".jinja2", ".twig",
)

# Consignes LLM (docs/securite.md §8). Elles suivent les préambules de juge.py et enqueteur.py :
# ne pas y répéter ce qu'ils disent déjà (données non fiables, échelle générale, format JSON).
# Écrites pour qwen3.5:4b : 20 lignes au plus, une idée par ligne, mêmes mots que les champs JSON.
CONSIGNE_JUGE = """Tu juges UN candidat de sécurité. Applique la règle sec.xxx indiquée dans le message.
Une entrée utilisateur vient de req.*, request.*, $_GET, $_POST, d'un formulaire ou d'une URL.
severite pour la sécurité :
- critique : secret réel exposé, injection SQL ou de commande atteignable depuis une entrée utilisateur, exécution de code à distance.
- majeure : XSS, dépendance vulnérable, CORS ouvert avec credentials, debug actif, mot de passe en clair ou en MD5/SHA1, chemin construit depuis l'entrée.
- mineure : dépendance dépréciée sans faille connue, version non figée, en-tête ou cookie mal configuré sans donnée sensible.
vrai_probleme = false dans ces cas, par famille :
- secret : valeur d'exemple (changeme, xxx, EXAMPLE), valeur lue depuis process.env ou os.environ, fichier de test.
- SQL : requête paramétrée (? ou %s) avec les valeurs passées en argument séparé, ou valeur constante écrite dans le code.
- XSS ou commande : chaîne littérale constante, valeur échappée ou assainie, RegExp.exec (une regex, pas une commande).
- dépendance : version déjà corrigée.
Configuration présente seulement dans un fichier de développement ou de test : severite = mineure, ou vrai_probleme = false.
Dans probleme, nomme la source de la donnée et l'usage dangereux.
Un secret est affiché masqué (abcd****) : garde-le masqué partout et ne reconstitue jamais sa valeur."""

CONSIGNE_ENQUETEUR = """Cherche les failles de sécurité que des regex ratent. Pour chaque cas, utilise l'identifiant indiqué :
- sec.route-sans-auth : route ou action sensible sans authentification ni contrôle d'accès.
- sec.idor : accès à l'objet d'un autre utilisateur par son identifiant, sans vérifier le propriétaire.
- sec.injection-indirecte : entrée utilisateur qui atteint un usage dangereux à travers plusieurs lignes ou fonctions.
- sec.deserialisation : pickle.loads, yaml.load sans SafeLoader, unserialize sur une donnée reçue.
- sec.ssrf : URL fournie par l'utilisateur passée à fetch, axios ou requests.
- sec.redirection-ouverte : redirection vers une URL fournie par l'utilisateur.
- sec.jwt-non-verifie : vérification JWT désactivée ou algorithme none accepté.
- sec.login-sans-limite : login sans limitation du nombre d'essais.
- sec.csrf : formulaire qui modifie des données avec un cookie de session et sans jeton CSRF.
Autre faille : regle = sec.<nom-en-kebab-case>.
Pour une entrée utilisateur suivie sur plusieurs lignes, cite la ligne de l'usage dangereux.
severite :
- critique : injection ou exécution de code atteignable, accès aux données d'un autre utilisateur, authentification contournée.
- majeure : SSRF, redirection ouverte, CSRF, login sans limitation.
- mineure : mauvaise pratique sans chemin d'attaque visible.
Un secret est affiché masqué (abcd****) : copie la ligne telle qu'elle est affichée, jamais un secret en clair."""


# --- Masquage --------------------------------------------------------------------------------


def masquer_secret(valeur: str) -> str:
    """Une valeur secrète réduite à ses 4 premiers caractères puis `****` ("abcdefgh" -> "abcd****")."""
    return masquer_valeur(valeur or "")


def _masquer_texte(texte: str) -> str:
    """Filet de sécurité pour une ligne entière : masque les secrets reconnaissables, puis tronque."""
    return masquer(texte or "")[:LONGUEUR_EXTRAIT]


# --- Helpers pour les règles -----------------------------------------------------------------


def _candidat(
    regle: str,
    titre: str,
    fichier: str,
    ligne: int | None,
    extrait: str,
    indice: str,
    severite: str,
    correction: str,
    reference: str,
    certain: bool = False,
) -> Candidat:
    """Fabrique un candidat de l'axe ; `extrait` et `indice` sont TOUJOURS masqués ici."""
    return Candidat(
        axe=AXE,
        regle=regle,
        titre=titre,
        fichier=fichier,
        ligne=ligne,
        extrait=_masquer_texte(extrait),
        indice=_masquer_texte(indice),
        severite_proposee=severite,
        correction_proposee=correction,
        reference=reference,
        certain=certain,
        source=SOURCE,
    )


def _nom(fichier: str) -> str:
    return PurePosixPath(fichier).name


def _tous_les_fichiers(inv: Inventaire) -> list[str]:
    """Fichiers texte ET assets (binaires, bases, gros fichiers), triés : chemins tels que dans l'inventaire."""
    return sorted(set(inv.fichiers) | set(inv.assets))


def _fichiers_code(inv: Inventaire, extensions: tuple[str, ...] = EXTENSIONS_CODE) -> list[str]:
    """Fichiers texte du dépôt ayant l'une des extensions données, triés."""
    return sorted(inv.par_extension(*extensions))


def _noter_limite(res: ResultatScan, phrase: str) -> None:
    if phrase not in res.limites:
        res.limites.append(phrase)


def _lire(inv: Inventaire, fichier: str, res: ResultatScan) -> str | None:
    """Contenu du fichier, ou None s'il est illisible (alors noté une seule fois dans `limites`)."""
    texte = inv.lire(fichier)
    if texte == "" and inv.taille(fichier) > 0:
        _noter_limite(res, f"{fichier} : fichier illisible, ignoré")
        return None
    return texte


def _lignes(inv: Inventaire, fichiers: list[str], res: ResultatScan) -> Iterator[tuple[str, int, str]]:
    """Parcourt (fichier, numéro de ligne 1-based, ligne) en sautant les fichiers illisibles."""
    for fichier in fichiers:
        texte = _lire(inv, fichier, res)
        if texte is None:
            continue
        for n, ligne in enumerate(texte.splitlines(), 1):
            yield fichier, n, ligne


def _ligne(inv: Inventaire, fichier: str, n: int) -> str:
    """La ligne n (1-based) du fichier, tronquée à LONGUEUR_EXTRAIT caractères ("" si absente)."""
    lignes = inv.lignes(fichier)
    return lignes[n - 1][:LONGUEUR_EXTRAIT] if 0 < n <= len(lignes) else ""


# Entrées utilisateur (Express, Koa, Flask, Django, PHP, Rails), partagées par les règles d'injection.
_SOURCES_UTILISATEUR = re.compile(
    r"\breq\.(?:params|query|body|cookies|headers)\b(?:\.[A-Za-z_$][\w$]*|\[[^\]\n]{1,40}\])?"
    r"|\brequest\.(?:args|form|values|json|GET|POST|data|files|cookies)\b"
    r"(?:\.get\([^()\n]{0,40}\)|\[[^\]\n]{1,40}\]|\.(?!get\b)[A-Za-z_]\w*)?"
    r"|\$_(?:GET|POST|REQUEST|COOKIE)\b(?:\[[^\]\n]{1,40}\])?"
    r"|\bctx\.request\.body\b(?:\.[A-Za-z_$][\w$]*)?"
    r"|\bctx\.query\b(?:\.[A-Za-z_$][\w$]*)?"
    r"|(?<![\w$.])params\[[^\]\n]{1,40}\]"
)


def _source_proche(lignes: list[str], i: int, rayon: int = 10) -> str | None:
    """Entrée utilisateur (`req.query.id`, `$_GET['id']`…) sur la ligne i (0-based) ou, en remontant,
    dans les `rayon` lignes précédentes ; None s'il n'y en a pas."""
    for j in range(min(i, len(lignes) - 1), max(i - rayon, 0) - 1, -1):
        m = _SOURCES_UTILISATEUR.search(lignes[j])
        if m:
            return m.group(0)
    return None


# --- sec.fichier-sensible ----------------------------------------------------------------------

_SUFFIXES_MODELES_ENV = {"example", "exemple", "sample", "template", "dist", "defaults"}
_EXT_CLES = {".pem", ".key", ".p12", ".pfx", ".jks"}
_NOMS_CLES_SSH = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_EXT_BASES = {".db", ".sqlite", ".sqlite3"}


def _est_fichier_env(nom: str) -> bool:
    """`.env`, `.env.local`, `.env.production`… (y compris les modèles `.env.example`)."""
    return nom == ".env" or nom.startswith(".env.")


def _est_modele_env(nom: str) -> bool:
    return _est_fichier_env(nom) and nom.split(".")[-1].lower() in _SUFFIXES_MODELES_ENV


def _est_vrai_env(nom: str) -> bool:
    return _est_fichier_env(nom) and not _est_modele_env(nom)


def _noms_variables_env(texte: str, limite: int = 12) -> str:
    """`NOM=vale****` pour chaque variable du .env : les noms, jamais les valeurs en clair."""
    morceaux = []
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#") or "=" not in ligne:
            continue
        nom, _, valeur = ligne.partition("=")
        nom = nom.replace("export ", "").strip()
        valeur = valeur.strip().strip("\"'")
        morceaux.append(f"{nom}={masquer_secret(valeur)}" if valeur else f"{nom}=")
    suite = f" (+ {len(morceaux) - limite} autres)" if len(morceaux) > limite else ""
    return "\n".join(morceaux[:limite]) + suite


def _regle_fichier_sensible(inv: Inventaire, res: ResultatScan) -> None:
    """sec.fichier-sensible : fichiers secrets commités (.env, clés privées, id_rsa, magasins de clés, bases)."""
    fichiers = _tous_les_fichiers(inv)
    correction_secret = (
        "Retirer le fichier du dépôt et de l'historique Git (git rm --cached, puis git filter-repo), "
        "révoquer et régénérer les secrets qu'il contient, et l'ajouter au .gitignore."
    )
    for fichier in fichiers:
        nom = _nom(fichier)
        ext = PurePosixPath(nom).suffix.lower()
        taille = inv.taille(fichier)
        if _est_vrai_env(nom):
            texte = _lire(inv, fichier, res)
            res.candidats.append(_candidat(
                "sec.fichier-sensible", f"Fichier d'environnement {nom} commité", fichier, None,
                _noms_variables_env(texte or ""), f"{nom} commité : il contient en général des secrets",
                "critique", correction_secret, "OWASP A02 / A05", certain=True,
            ))
        elif nom in _NOMS_CLES_SSH or ext in _EXT_CLES:
            if ext == ".pem":
                texte = _lire(inv, fichier, res) or ""
                if "BEGIN CERTIFICATE" in texte and "PRIVATE KEY" not in texte:
                    continue  # certificat public seul : pas un secret
            res.candidats.append(_candidat(
                "sec.fichier-sensible", f"Clé privée ou magasin de clés {nom} commité", fichier, None,
                f"{nom} ({taille} octets)", "nom de fichier de clé privée ou de magasin de clés",
                "critique", correction_secret, "OWASP A02 / A05", certain=True,
            ))
        elif ext in _EXT_BASES:
            res.candidats.append(_candidat(
                "sec.fichier-sensible", f"Base de données {nom} commitée", fichier, None,
                f"{nom} ({taille} octets)", "base de données versionnée : peut contenir des données personnelles",
                "majeure",
                "Retirer la base du dépôt et de l'historique Git, la générer au déploiement (migrations, "
                "jeu de données factice) et ajouter *.db / *.sqlite au .gitignore.",
                "OWASP A02 / A05", certain=True,
            ))
    res.verifications.append(
        "fichiers sensibles commités (.env, *.pem, *.key, id_rsa, *.p12, *.db, *.sqlite) : "
        f"{len(fichiers)} fichiers examinés"
    )


# --- sec.env-hors-gitignore --------------------------------------------------------------------


def _gitignore_couvre(contenu: str, nom: str = ".env") -> bool:
    """True si le .gitignore ignore le fichier `nom` à la racine (dernier motif qui correspond gagne)."""
    couvert = False
    for brut in contenu.splitlines():
        motif = brut.strip()
        if not motif or motif.startswith("#"):
            continue
        negation = motif.startswith("!")
        motif = motif.lstrip("!")
        if motif.endswith("/"):
            continue  # motif de dossier : ne couvre pas un fichier
        while motif.startswith("**/"):
            motif = motif[3:]
        motif = motif.lstrip("/")
        if "/" in motif:
            continue  # motif ancré dans un sous-dossier
        if fnmatch.fnmatchcase(nom, motif):
            couvert = not negation
    return couvert


def _regle_env_hors_gitignore(inv: Inventaire, res: ResultatScan) -> None:
    """sec.env-hors-gitignore : le projet utilise un .env mais le .gitignore racine ne l'ignore pas."""
    fichiers = _tous_les_fichiers(inv)
    envs = [f for f in fichiers if _est_fichier_env(_nom(f))]
    vrais_envs = [f for f in envs if _est_vrai_env(_nom(f))]
    manifestes_dotenv = sorted(m for m, contenu in inv.manifestes.items() if "dotenv" in (contenu or "").lower())
    if not envs and not manifestes_dotenv:
        res.verifications.append(".env couvert par le .gitignore racine : sans objet (le projet n'utilise pas .env)")
        return

    gitignore = ".gitignore" if ".gitignore" in inv.fichiers else None
    contenu = _lire(inv, gitignore, res) if gitignore else ""
    if contenu is None:
        res.verifications.append(".env couvert par le .gitignore racine : non vérifié (.gitignore illisible)")
        return
    if gitignore and _gitignore_couvre(contenu):
        res.verifications.append(".env couvert par le .gitignore racine : oui")
        return

    res.verifications.append(".env couvert par le .gitignore racine : non")
    usage = ", ".join((vrais_envs or envs)[:3] + manifestes_dotenv[:2])
    if gitignore:
        fichier = gitignore
        motifs = [l.strip() for l in contenu.splitlines() if l.strip() and not l.strip().startswith("#")]
        extrait = "motifs du .gitignore : " + (", ".join(motifs) if motifs else "(aucun)")
        indice = f"projet qui utilise .env ({usage}) mais aucun motif du .gitignore n'ignore .env"
    else:
        fichier = (vrais_envs or envs or manifestes_dotenv)[0]
        extrait = "pas de .gitignore à la racine du dépôt"
        indice = f"projet qui utilise .env ({usage}) sans .gitignore racine"
    res.candidats.append(_candidat(
        "sec.env-hors-gitignore", ".env absent du .gitignore", fichier, None, extrait, indice,
        "majeure" if vrais_envs else "mineure",
        "Ajouter au .gitignore racine les lignes `.env` et `.env.*` (avec `!.env.example`). "
        "Si un .env est déjà commité : git rm --cached .env, puis révoquer les secrets exposés.",
        "OWASP A05", certain=True,
    ))


# --- sec.secret-en-dur -------------------------------------------------------------------------

# Fichiers texte examinés : code, gabarits, configuration. Exclus : .env* (sec.fichier-sensible),
# documentation (.md, .txt…), lockfiles, dossiers de traduction (libellés « Mot de passe »).
_EXT_SECRETS = set(EXTENSIONS_CODE) | {
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml",
    ".sh", ".bash", ".zsh", ".ps1", ".tf", ".tfvars", ".gradle", ".kts", ".swift", ".scala", ".rs",
    ".c", ".cc", ".cpp", ".h", ".sql",
}
_NOMS_SECRETS = {"dockerfile", "containerfile", "makefile", "procfile", "jenkinsfile", ".npmrc", ".pypirc"}
_FICHIERS_VERROU = {
    "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "composer.lock",
    "poetry.lock", "pipfile.lock", "gemfile.lock", "cargo.lock",
}
_DOSSIERS_I18N = {"locale", "locales", "i18n", "l10n", "lang", "langs", "translations"}
# Fichiers de configuration où une valeur sans guillemets est littérale (`password: abc`, `ENV TOKEN=abc`).
_EXT_SANS_GUILLEMETS = {".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties"}
_DOSSIERS_TEST = {"test", "tests", "__tests__", "spec", "specs", "__mocks__", "fixture", "fixtures", "e2e", "cypress", "testdata"}
_DOSSIERS_FRONT = {"public", "static", "assets", "www", "wwwroot", "client", "front", "frontend", "browser"}
_EXT_FRONT = {".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx"}

# Jetons au format sans ambiguïté : (motif, type de secret pour l'indice et le titre).
_JETONS_SECRETS = [
    (re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])"), "clé d'accès AWS"),
    (re.compile(r"(?<![A-Za-z0-9])([rs]k_live_[0-9A-Za-z]{16,})"), "clé secrète Stripe (live)"),
    (re.compile(r"(?<![A-Za-z0-9])(gh[pousr]_[0-9A-Za-z]{36,})"), "jeton GitHub"),
    (re.compile(r"(?<![A-Za-z0-9])(github_pat_[0-9A-Za-z_]{22,})"), "jeton GitHub (fine-grained)"),
    (re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[0-9A-Za-z-]{10,})"), "jeton Slack"),
    (re.compile(r"(?<![A-Za-z0-9])(AIza[0-9A-Za-z_\-]{35})"), "clé d'API Google"),
]
# Préfiltre : une ligne sans aucun de ces fragments (en minuscules) ne peut correspondre à aucun motif
# ci-dessous. Cherché sur le texte entier passé en minuscules : 5 fois plus rapide qu'un motif re.I par ligne.
_INDICES_SECRETS = re.compile(r"pass|pwd|secret|token|key|akia|asia|k_live_|gh[pousr]_|github_pat|xox|aiza|://")
_CLE_PRIVEE_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_URL_IDENTIFIANTS = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@\"'`]+:([^\s@/\"'`]+)@", re.I)

_MOTS_SECRETS = (
    r"(?:password|passwd|pwd|secret|token|api[_\-]?key|private[_\-]?key|access[_\-]?key|client[_\-]?secret)"
)
_NOM_SECRET = r"(?<![\w$.\-])(?P<nom>[\w$.\-]{0,40}?" + _MOTS_SECRETS + r"[\w$\-]{0,40})"
# password = "…", 'api_key' => '…', apiKey: "…", token := "…", password: str = "…", config["secret"] = "…"
_AFFECTATION_LITTERALE = re.compile(
    _NOM_SECRET + r"[\"'\]]{0,2}(?:\s*:\s*[A-Za-z_][\w.\[\]]*)?\s*(?:===?|=>|:=|=|:)\s*(?:[rbuRBU]{1,2})?"
    r"(?P<q>[\"'`])(?P<val>[^\"'`\n]{0,500})(?P=q)",
    re.I,
)
# define('DB_PASSWORD', '…') en PHP
_DEFINE_PHP = re.compile(
    r"\bdefine\(\s*[\"'](?P<nom>[\w.\-]*" + _MOTS_SECRETS + r"[\w.\-]*)[\"']\s*,\s*"
    r"(?P<q>[\"'])(?P<val>[^\"'\n]{0,500})(?P=q)",
    re.I,
)
# password: abc / POSTGRES_PASSWORD=abc : seulement dans les fichiers de configuration
_AFFECTATION_BRUTE = re.compile(_NOM_SECRET + r"[\"']?\s*[:=]\s*(?P<val>[^\s\"'`#;,]+)", re.I)

# Un mot de ce type dans le nom => libellé, métadonnée ou référence, pas un secret (`passwordMinLength`, `token_url`).
_MOTS_NOM_ANODINS = {
    "label", "placeholder", "hint", "message", "msg", "error", "err", "title", "text", "field", "input",
    "url", "uri", "endpoint", "path", "file", "filename", "name", "type", "length", "len", "min", "max",
    "regex", "pattern", "policy", "header", "param", "expiry", "expires", "expiration", "ttl", "timeout",
    "count", "env", "var", "prompt", "description", "desc", "route", "format", "id", "show", "hide",
    "toggle", "visible", "visibility", "validation", "rule", "rules", "strength", "selector", "forgot",
}
_VALEURS_EXEMPLE = {
    "changeme", "changeit", "password", "passwd", "motdepasse", "secret", "token", "apikey", "api_key",
    "test", "tests", "testing", "example", "exemple", "sample", "dummy", "placeholder", "todo", "fixme",
    "none", "null", "nil", "undefined", "true", "false", "required", "optional", "string", "hidden",
    "redacted", "bearer", "basic",
}
_FRAGMENTS_EXEMPLE = (
    "example", "exemple", "dummy", "placeholder", "changeme", "change_me", "change-me", "your-", "your_",
    "yourapi", "votre", "xxx", "***", "...", "•", "<", ">", "${", "{{", "{%", "%(", "#{", "%s",
    "process.env", "environ", "getenv", "redacted", "replace_me", "replace-me",
)
_PREFIXES_REFERENCE = ("$", "!", "&", "*", "|", "@", "/", "./", "~/")

_CORRECTION_SECRET = (
    "Révoquer et régénérer ce secret (il reste dans l'historique Git), le lire depuis une variable "
    "d'environnement ou un gestionnaire de secrets (process.env.X, os.environ[\"X\"]), puis purger "
    "l'historique (git filter-repo)."
)
_CORRECTION_FRONT = (
    " Ce code est envoyé au navigateur : faire passer les appels qui ont besoin du secret par le backend."
)
DELAI_GITLEAKS = 4  # secondes : le scanner entier doit rester sous 5 s


class _Detection(NamedTuple):
    debut: int  # position de la valeur secrète dans la ligne
    fin: int
    indice: str  # type de secret : « clé d'accès AWS », « affectation … à `api_key` »
    titre: str
    certain: bool


def _est_fichier_secrets(fichier: str) -> bool:
    chemin = PurePosixPath(fichier)
    nom = chemin.name.lower()
    if _est_fichier_env(nom) or nom in _FICHIERS_VERROU:
        return False
    if any(d.lower() in _DOSSIERS_I18N for d in chemin.parts[:-1]):
        return False
    return (
        chemin.suffix.lower() in _EXT_SECRETS
        or nom in _NOMS_SECRETS
        or nom.startswith("dockerfile.")
        or nom.endswith(".dockerfile")
    )


def _sans_guillemets_autorise(fichier: str) -> bool:
    nom = _nom(fichier).lower()
    return (
        PurePosixPath(nom).suffix in _EXT_SANS_GUILLEMETS
        or nom in _NOMS_SECRETS
        or nom.startswith("dockerfile")
        or nom.endswith(".dockerfile")
    )


def _est_fichier_test(fichier: str) -> bool:
    chemin = PurePosixPath(fichier)
    nom = chemin.name
    return (
        any(d.lower() in _DOSSIERS_TEST for d in chemin.parts[:-1])
        or re.search(r"\.(?:spec|test)\.[A-Za-z0-9]+$", nom) is not None
        or re.fullmatch(r"test_.*\.py|.*_test\.(?:py|go)|.*Tests?\.(?:java|kt|cs)", nom) is not None
    )


def _est_fichier_front(fichier: str) -> bool:
    chemin = PurePosixPath(fichier)
    return chemin.suffix.lower() in _EXT_FRONT or any(d.lower() in _DOSSIERS_FRONT for d in chemin.parts[:-1])


def _nom_anodin(nom: str) -> bool:
    """`passwordMinLength`, `token_url`, `secret_name` : le nom désigne une métadonnée, pas le secret."""
    mots = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", nom)
    return any(m.lower() in _MOTS_NOM_ANODINS for m in mots)


def _valeur_factice(valeur: str, nom: str = "") -> bool:
    """Valeur d'exemple, référence à l'environnement, libellé ou valeur déjà masquée : pas un secret."""
    v = valeur.strip()
    bas = v.lower()
    return (
        len(v) < 6
        or any(c.isspace() for c in v)  # libellé (« Mot de passe »)
        or "\\" in v  # expression régulière ou échappement : _TOKEN_RE = r"[A-Z]\w*"
        or bas in _VALEURS_EXEMPLE
        or bas == nom.lower()
        or any(f in bas for f in _FRAGMENTS_EXEMPLE)
        or v.startswith(_PREFIXES_REFERENCE)
        or re.match(r"[a-z][a-z0-9+.\-]*://", bas) is not None  # URL (mots de passe d'URL : motif dédié)
        or re.fullmatch(r"(.)\1*", v) is not None  # aaaaaa
        or re.match(r"#[0-9a-f]{3,8}\b", bas) is not None  # couleur : Token: "#dddddd"
        or re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", v) is not None  # nom de variable : DB_PASSWORD
        or re.fullmatch(r"[a-z_]+(?:\.[a-z_]+)+", v) is not None  # clé i18n : auth.password
    )


def _lignes_suspectes(texte: str, indices: re.Pattern[str] = _INDICES_SECRETS) -> list[int]:
    """Index (0-based, dans texte.splitlines()) des lignes qui contiennent un fragment de `indices`
    (motif en minuscules, cherché sur le texte entier passé en minuscules)."""
    bas = texte.lower()
    lignes = texte.splitlines(keepends=True)
    if len(bas) != len(texte):  # rare : une minuscule change de longueur (« İ ») ; repli ligne à ligne
        return [i for i, l in enumerate(lignes) if indices.search(l.lower())]
    debuts = list(accumulate(map(len, lignes)))  # debuts[i] = fin de la ligne i
    return sorted({bisect_right(debuts, m.start()) for m in indices.finditer(bas)})


def _detections(ligne: str, sans_guillemets: bool) -> list[_Detection]:
    """Valeurs secrètes de la ligne, par ordre de priorité (jetons, clé privée, URL, affectations)."""
    trouvees: list[_Detection] = []
    for motif, nature in _JETONS_SECRETS:
        for m in motif.finditer(ligne):
            jeton = m.group(1)
            if "example" in jeton.lower() or "xxxx" in jeton.lower():
                continue  # ex. AKIAIOSFODNN7EXAMPLE, exemple officiel de la documentation AWS
            trouvees.append(_Detection(m.start(1), m.end(1), nature, f"{nature[0].upper()}{nature[1:]} en dur", True))
    for m in _CLE_PRIVEE_PEM.finditer(ligne):
        fin = ligne.find("-----END", m.end())
        fin = len(ligne) if fin == -1 else fin
        if any(f in ligne[m.end():fin].lower() for f in ("***", "...", "xxx", "example", "exemple", "<")):
            continue  # clé d'exemple ou déjà masquée
        trouvees.append(_Detection(m.end(), fin, "clé privée (en-tête PEM)", "Clé privée en dur", True))
    for m in _URL_IDENTIFIANTS.finditer(ligne):
        if not _valeur_factice(m.group(1)):
            trouvees.append(_Detection(
                m.start(1), m.end(1), "URL avec mot de passe (schéma://utilisateur:****@hôte)",
                "Mot de passe en dur dans une URL de connexion", False,
            ))
    motifs = [_AFFECTATION_LITTERALE, _DEFINE_PHP] + ([_AFFECTATION_BRUTE] if sans_guillemets else [])
    for motif in motifs:
        for m in motif.finditer(ligne):
            nom, valeur = m.group("nom"), m.group("val")
            if _nom_anodin(nom) or _valeur_factice(valeur, nom):
                continue
            mot_de_passe = re.search(r"pass|pwd", nom, re.I) is not None
            trouvees.append(_Detection(
                m.start("val"), m.end("val"), f"affectation d'une valeur littérale à `{nom}`",
                "Mot de passe en dur dans le code" if mot_de_passe else "Secret en dur dans le code", False,
            ))
    return trouvees


def _masquer_detections(ligne: str, detections: list[_Detection]) -> str:
    """Remplace chaque valeur détectée par `abcd****` (les chevauchements sont ignorés)."""
    retenues: list[_Detection] = []
    for d in detections:
        if d.fin > d.debut and all(d.fin <= r.debut or d.debut >= r.fin for r in retenues):
            retenues.append(d)
    for d in sorted(retenues, key=lambda d: d.debut, reverse=True):
        ligne = ligne[:d.debut] + masquer_secret(ligne[d.debut:d.fin]) + ligne[d.fin:]
    return ligne


def _candidat_secret(fichier: str, ligne: int, extrait: str, indice: str, titre: str, certain: bool) -> Candidat:
    front, test = _est_fichier_front(fichier), _est_fichier_test(fichier)
    severite, correction = "critique", _CORRECTION_SECRET
    if front:
        indice += " ; code envoyé au navigateur : visible par tout visiteur"
        correction += _CORRECTION_FRONT
    elif test:
        severite = "majeure"
        indice += " ; fichier de test du dépôt : sévérité abaissée à majeure"
    return _candidat(
        "sec.secret-en-dur", titre, fichier, ligne, extrait, indice, severite, correction,
        "OWASP A02 / A07, CWE-798", certain=certain,
    )


def _chemin_relatif(racine: Path, brut: str) -> str:
    """Chemin d'un résultat gitleaks rendu relatif à la racine ("" s'il sort du dépôt)."""
    if not brut:
        return ""
    chemin = Path(brut)
    if chemin.is_absolute():
        try:
            return chemin.resolve().relative_to(racine).as_posix()
        except (ValueError, OSError):
            return ""
    relatif = brut.replace("\\", "/")
    return relatif[2:] if relatif.startswith("./") else relatif


def _gitleaks(inv: Inventaire, examines: set[str], res: ResultatScan) -> list[tuple[str, int, str, str]] | None:
    """Lance gitleaks s'il est installé : [(fichier, ligne, extrait masqué, indice)], triés.
    None si absent ou en erreur : la règle se replie sur ses regex (phrase dans `limites`)."""
    executable = shutil.which("gitleaks")
    if not executable:
        _noter_limite(res, "gitleaks absent : repli sur regex pour les secrets en dur")
        return None
    racine = Path(inv.racine).resolve()
    with tempfile.TemporaryDirectory(prefix="audit-gitleaks-") as dossier:
        rapport = os.path.join(dossier, "gitleaks.json")
        commande = [
            executable, "detect", "--source", str(racine), "--no-git", "--redact", "--no-banner",
            "--report-format", "json", "--report-path", rapport,
        ]
        try:
            fini = subprocess.run(
                commande, capture_output=True, text=True, timeout=DELAI_GITLEAKS, cwd=dossier, check=False,
            )
        except subprocess.TimeoutExpired:
            _noter_limite(res, f"gitleaks : délai de {DELAI_GITLEAKS} s dépassé, repli sur regex")
            return None
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            _noter_limite(res, f"gitleaks en erreur ({type(e).__name__}) : repli sur regex")
            return None
        if fini.returncode not in (0, 1):  # 1 = fuites trouvées
            _noter_limite(res, f"gitleaks en erreur (code {fini.returncode}) : repli sur regex")
            return None
        try:
            with open(rapport, encoding="utf-8") as f:
                fuites = json.load(f)
        except (OSError, ValueError):
            fuites = None
    if not isinstance(fuites, list):
        _noter_limite(res, "gitleaks en erreur (rapport illisible) : repli sur regex")
        return None

    resultats = []
    for fuite in fuites:
        if not isinstance(fuite, dict):
            continue
        fichier = _chemin_relatif(racine, str(fuite.get("File") or ""))
        ligne = fuite.get("StartLine")
        if fichier not in examines or not isinstance(ligne, int) or ligne < 1:
            continue
        extrait = str(fuite.get("Match") or "(valeur masquée par gitleaks)")
        secret = str(fuite.get("Secret") or "")
        if secret and secret != "REDACTED":  # --redact ignoré par cette version : on masque quand même
            extrait = extrait.replace(secret, masquer_secret(secret))
        description = str(fuite.get("Description") or fuite.get("RuleID") or "secret")
        resultats.append((fichier, ligne, extrait, f"gitleaks : {description}"))
    return sorted(resultats)


def _regle_secret_en_dur(inv: Inventaire, res: ResultatScan) -> None:
    """sec.secret-en-dur : jetons reconnaissables, clés privées, affectations littérales à password/secret/
    token/api_key et URL avec mot de passe dans le code et la configuration (gitleaks en plus s'il est installé)."""
    fichiers = [f for f in inv.fichiers if _est_fichier_secrets(f)]
    fichiers.sort()
    fuites = _gitleaks(inv, set(fichiers), res)
    vus: set[tuple[str, int]] = set()
    for fichier in fichiers:
        texte = _lire(inv, fichier, res)
        if not texte:
            continue
        sans_guillemets = _sans_guillemets_autorise(fichier)
        lignes = texte.splitlines()
        for i in _lignes_suspectes(texte):
            detections = _detections(lignes[i], sans_guillemets)
            if not detections:
                continue
            vus.add((fichier, i + 1))
            premiere = detections[0]
            res.candidats.append(_candidat_secret(
                fichier, i + 1, _masquer_detections(lignes[i], detections),
                premiere.indice, premiere.titre, premiere.certain,
            ))
    for fichier, n, extrait, indice in fuites or []:
        if (fichier, n) not in vus:
            vus.add((fichier, n))
            res.candidats.append(_candidat_secret(fichier, n, extrait, indice, "Secret en dur détecté par gitleaks", False))
    methode = "gitleaks + regex" if fuites is not None else "regex"
    res.verifications.append(
        "secrets en dur (clés AWS, Stripe, GitHub, Slack, Google, clés privées, affectations "
        f"password/secret/token/api_key, URL avec mot de passe) : {len(fichiers)} fichiers examinés, {methode}"
    )


# --- sec.sql-concat ------------------------------------------------------------------------------

_EXT_JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte"}
# Préfiltre en minuscules : une ligne sans aucun de ces mots ne peut pas contenir de requête SQL.
_INDICES_SQL = re.compile(r"select|insert|update|delete|where")
# Nom de table ou de colonne ; `?` remplace une variable concaténée, `${x}` / `{x}` une interpolation.
_NOM_SQL = r"[\w.*`\"'\[\]?${}]+"
_COLONNE_SQL = _NOM_SQL + r"(?:\([^()]*\))?(?:\s+as\s+[\w\"`]+)?"
_REQUETE_SQL = re.compile(
    r"\bselect\s+(?:distinct\s+)?(?:" + _COLONNE_SQL + r"\s*,\s*)*" + _COLONNE_SQL + r"\s+from\s+" + _NOM_SQL
    + r"|\binsert\s+(?:ignore\s+)?into\s+" + _NOM_SQL + r"\s*(?:\(|values\b|select\b|set\b|$)"
    + r"|\bupdate\s+" + _NOM_SQL + r"\s+set\s"
    + r"|\bdelete\s+from\s+" + _NOM_SQL + r"\s*(?:where\b|using\b|;|\)|$)"
    + r"|\bwhere\s+" + _NOM_SQL + r"\s*(?:=|<|>|!=|\blike\b|\bin\b|\bis\b|\bbetween\b)",
    re.I,
)
# Templates tagués qui paramètrent eux-mêmes les ${…} : sql`…`, SQL`…`, Prisma.sql`…`, prisma.$queryRaw`…`.
_TAG_SQL_SUR = re.compile(r"(?:^|\.)(?:sql|SQL|\$queryRaw|\$executeRaw)$")
_DELIM_PY = re.compile(r"\"\"\"|'''")  # littéral seul : le préfixe (f, rb…) est lu à part, bien plus rapide
_BACKTICK = re.compile(r"(?<!\\)`")
_OPERANDE = re.compile(r"[\w$][\w$]*(?:(?:\.|->|::)[\w$]+|\[[^\]]*\]|\([^()]*\))*")
_OPERANDE_FIN = re.compile(r"([\w$][\w$]*(?:(?:\.|->|::)[\w$]+|\[[^\]]*\]|\([^()]*\))*)\s*$")
_LITTERAL = re.compile(r"\d+(?:\.\d+)?|None|null|undefined|true|false|True|False")
_SPRINTF = re.compile(r"(?:\bv?sprintf|\bSprintf|\bString\.format|\b[Ss]tring\.Format)\(\s*$")
_FORMAT_SPRINTF = re.compile(r"%(?:-?\d+)?[sv]|\{\d+\}")

_CORRECTIONS_SQL = {
    "js": 'Passer la valeur en paramètre : db.query("SELECT * FROM users WHERE id = ?", [id]) '
          "(ou $1 avec pg, ou un template tagué sql`…`).",
    "py": 'Passer la valeur en paramètre : cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,)) '
          "(? avec sqlite3) ; jamais de f-string, de % ni de .format() dans le SQL.",
    "php": 'Utiliser une requête préparée : $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); '
           "$stmt->execute([$id]);",
    "autre": 'Utiliser une requête préparée : conn.prepareStatement("SELECT * FROM users WHERE id = ?") '
             "puis setInt(1, id) (Go : db.Query(\"… WHERE id = $1\", id)).",
}


class _Chaine(NamedTuple):
    contenu: str
    delim: str  # ", ', `, """ ou '''
    prefixe: str  # préfixe Python (f, rb…) ou étiquette d'un template literal JS (sql, db.sql…)


def _decouper(ligne: str, ext: str, ouverte: tuple[str, str] | None = None) -> tuple[list[_Chaine], list[str]]:
    """Sépare une ligne en chaînes littérales et en code, commentaires retirés : `codes[k]` précède
    `chaines[k]` et `codes[-1]` suit la dernière. `ouverte` = (délimiteur, préfixe) d'une chaîne
    commencée sur une ligne précédente."""
    python = ext == ".py"
    chaines: list[_Chaine] = []
    codes: list[str] = [""] if ouverte else []
    code: list[str] = []
    contenu: list[str] = []
    etat = ouverte
    i, n = 0, len(ligne)
    while i < n:
        c = ligne[i]
        if etat:
            if ligne.startswith(etat[0], i):
                chaines.append(_Chaine("".join(contenu), *etat))
                contenu, etat = [], None
                i += len(chaines[-1].delim)
            else:
                pas = 2 if c == "\\" else 1
                contenu.append(ligne[i:i + pas])
                i += pas
            continue
        if c in "\"'`":
            delim = ligne[i:i + 3] if python and ligne[i:i + 3] in ('"""', "'''") else c
            avant, prefixe = "".join(code), ""
            if python:
                m = re.search(r"(?<![\w])[rRbBuUfF]{1,2}$", avant)
                if m:
                    prefixe, avant = m.group(0), avant[:m.start()]
            elif c == "`":
                m = re.search(r"([\w$.]+)\s*$", avant)
                prefixe = m.group(1) if m else ""
            codes.append(avant)
            code, etat = [], (delim, prefixe)
            i += len(delim)
            continue
        if (c == "#" and ext in (".py", ".rb", ".php")) or (not python and ligne.startswith("//", i)):
            break
        if not python and ligne.startswith("/*", i):
            fin = ligne.find("*/", i + 2)
            if fin == -1:
                break
            i = fin + 2
            continue
        code.append(c)
        i += 1
    if etat:  # chaîne qui continue à la ligne suivante
        chaines.append(_Chaine("".join(contenu), *etat))
        codes.append("")
    else:
        codes.append("".join(code))
    return chaines, codes


def _chaines_multilignes(texte: str, ext: str) -> list[tuple[int, int, tuple[str, str]]]:
    """Plages de lignes (0-based, bornes incluses) qui COMMENCENT dans une chaîne ouverte plus haut :
    template literal JS ou triple guillemets Python, avec (délimiteur, préfixe)."""
    if ext == ".py" and ('"""' in texte or "'''" in texte):
        motif = _DELIM_PY
    elif ext in _EXT_JS and "`" in texte:
        motif = _BACKTICK
    else:
        return []
    fins = list(accumulate(map(len, texte.splitlines(keepends=True))))
    plages: list[tuple[int, int, tuple[str, str]]] = []
    ouverte: tuple[int, str, str] | None = None  # (ligne, délimiteur, préfixe)
    for m in motif.finditer(texte):
        ligne = bisect_right(fins, m.start())
        delim = m.group(0)
        if ouverte is None:
            if motif is _DELIM_PY:
                p = re.search(r"(?<![\w])[rRbBuUfF]{1,2}$", texte[max(0, m.start() - 3):m.start()])
                prefixe = p.group(0) if p else ""
            else:
                tag = re.search(r"([\w$.]+)\s*$", texte[max(0, m.start() - 60):m.start()])
                prefixe = tag.group(1) if tag else ""
            ouverte = (ligne, delim, prefixe)
        elif delim == ouverte[1]:
            if ligne > ouverte[0]:
                plages.append((ouverte[0] + 1, ligne, ouverte[1:]))
            ouverte = None
    if ouverte is not None and ouverte[0] + 1 < len(fins):
        plages.append((ouverte[0] + 1, len(fins) - 1, ouverte[1:]))
    return plages


def _est_variable(expression: str) -> bool:
    expression = expression.strip()
    return bool(expression) and _LITTERAL.fullmatch(expression) is None


def _operande(texte: str) -> str:
    """Première expression de `texte` (`req.params.id`, `$_GET['id']`, `parseInt(x)`)."""
    texte = texte.strip()
    m = _OPERANDE.match(texte)
    return m.group(0) if m else texte[:40]


def _completer_operande(ligne: str, operande: str) -> str:
    """`$_GET` -> `$_GET['id']` : un indice entre guillemets a été découpé comme une chaîne, on le relit brut."""
    i = ligne.find(operande + "[")
    m = _OPERANDE.match(ligne, i) if i >= 0 else None
    return m.group(0) if m else operande


def _construction_sql(
    ligne: str, ext: str, ouverte: tuple[str, str] | None, suivante: str
) -> tuple[str, str, bool] | None:
    """(nature, variable, ligne suivante utilisée) si la ligne construit une requête SQL avec une variable.
    nature : concat, template, f-string, %, format, interpolation ou sprintf."""
    chaines, codes = _decouper(ligne, ext, ouverte)
    op = r"\." if ext == ".php" else r"\+"
    debut_op, fin_op = re.compile(r"^\s*" + op + r"(?!=)"), re.compile(op + r"\s*$")
    k = 0
    while k < len(chaines):
        a = k  # groupe a..k : chaînes reliées par l'opérateur de concaténation
        while k + 1 < len(chaines) and debut_op.match(codes[k + 1]) and fin_op.search(codes[k + 1]):
            k += 1
        b, k = k, k + 1
        groupe = chaines[a:b + 1]
        if not _REQUETE_SQL.search(" ? ".join(ch.contenu for ch in groupe)):
            continue
        trouvees: list[tuple[str, str, bool]] = []
        # Concaténation : à gauche (x + "…"), au milieu ("…" + x + "…"), à droite ("…" + x).
        m = fin_op.search(codes[a])
        if m:
            avant = codes[a][:m.start()]
            g = _OPERANDE_FIN.search(avant)
            operande = g.group(1) if g else avant.strip()[-40:]
            cible = re.search(r"([\w$.]+)\s*=\s*" + re.escape(operande) + r"\s*$", avant) if operande else None
            if _est_variable(operande) and not (cible and cible.group(1) == operande):  # q = q + "…"
                trouvees.append(("concat", operande, False))
        for code in codes[a + 1:b + 1]:
            g1, g2 = debut_op.match(code), fin_op.search(code)
            milieu = code[g1.end():g2.start()] if g1 and g2 and g2.start() >= g1.end() else ""
            if _est_variable(milieu):
                trouvees.append(("concat", _operande(milieu), False))
        apres = codes[b + 1]
        m = debut_op.match(apres)
        if m:
            reste, suite = apres[m.end():].strip(), False
            if not reste and b + 1 == len(codes) - 1 and suivante.strip()[:1] not in ("", '"', "'", "`"):
                reste, suite = suivante, True  # "SELECT … " +\n  req.body.email
            if _est_variable(_operande(reste)):
                trouvees.append(("concat", _operande(reste), suite))
        if ext == ".py":
            m = re.match(r"\s*%(?!=)(.*)", apres)
            if m:
                trouvees.append(("%", _operande(m.group(1)) or "…", False))
            m = re.match(r"\s*\.format\(([^)]*)", apres)
            if m:
                trouvees.append(("format", m.group(1).strip() or "…", False))
        if _SPRINTF.search(codes[a]) and _FORMAT_SPRINTF.search(groupe[0].contenu) and re.match(r"\s*,", apres):
            trouvees.append(("sprintf", re.search(r"[\w.]+(?=\(\s*$)", codes[a]).group(0), False))
        for ch in groupe:
            if ext == ".py" and "f" in ch.prefixe.lower():
                m = re.search(r"(?<!\{)\{(?!\{)([^{}]+)\}", ch.contenu)
                if m:
                    trouvees.append(("f-string", m.group(1).strip(), False))
            elif ext in _EXT_JS and ch.delim == "`" and not _TAG_SQL_SUR.search(ch.prefixe):
                m = re.search(r"\$\{([^}]*)\}", ch.contenu)
                if m:
                    trouvees.append(("template", m.group(1).strip(), False))
            elif ext == ".php" and ch.delim == '"':
                m = re.search(r"(?<!\\)\{?(\$[A-Za-z_]\w*(?:->\w+|\[[^\]]*\])*)", ch.contenu)
                if m:
                    trouvees.append(("interpolation", m.group(1), False))
        if trouvees:
            nature, variable, suite = trouvees[0]
            if nature == "concat":
                variable = _completer_operande(ligne + "\n" + suivante if suite else ligne, variable)
            return nature, variable, suite
    return None


def _candidat_sql(
    fichier: str, lignes: list[str], i: int, ext: str, nature: str, variable: str, suite: bool
) -> Candidat:
    """Candidat sec.sql-concat : critique si une entrée utilisateur est visible (majeure dans un test)."""
    source_m = _SOURCES_UTILISATEUR.search(variable)
    source = source_m.group(0) if source_m else _source_proche(lignes, i)
    indice = {
        "concat": f"{variable} concaténé dans une requête SQL",
        "template": f"template literal ${{{variable}}} dans une requête SQL",
        "f-string": f"f-string {{{variable}}} dans une requête SQL",
        "%": f"opérateur % appliqué à une requête SQL ({variable})",
        "format": f".format({variable}) appliqué à une requête SQL",
        "interpolation": f"{variable} interpolé dans une requête SQL",
        "sprintf": f"{variable}() construit une requête SQL avec une variable",
    }[nature]
    if source and source not in variable:
        indice += f" ; entrée utilisateur proche : {source}"
    severite = "critique" if source else "majeure"
    if severite == "critique" and _est_fichier_test(fichier):
        severite = "majeure"
        indice += " ; fichier de test du dépôt : sévérité plafonnée à majeure"
    langage = "js" if ext in _EXT_JS else ext.lstrip(".") if ext in (".py", ".php") else "autre"
    titre = "Requête SQL construite par " + ("concaténation" if nature == "concat" else "interpolation")
    extrait = lignes[i] + ("\n" + lignes[i + 1] if suite else "")
    return _candidat(
        "sec.sql-concat", titre, fichier, i + 1, extrait, indice, severite,
        _CORRECTIONS_SQL[langage] + " Un nom de table ou de colonne variable se valide par une liste blanche.",
        "OWASP A03, CWE-89",
    )


def _regle_sql_concat(inv: Inventaire, res: ResultatScan) -> None:
    """sec.sql-concat : requête SQL construite avec une variable (concaténation, template literal `${}`,
    f-string, `%` ou `.format()` Python, interpolation PHP, sprintf) au lieu d'être paramétrée."""
    fichiers = _fichiers_code(inv)
    for fichier in fichiers:
        texte = _lire(inv, fichier, res)
        if not texte:
            continue
        suspectes = _lignes_suspectes(texte, _INDICES_SQL)
        if not suspectes:
            continue
        ext = PurePosixPath(fichier).suffix.lower()
        lignes = texte.splitlines()
        plages = _chaines_multilignes(texte, ext)
        for i in suspectes:
            if i >= len(lignes):
                continue
            ouverte = next((etat for debut, fin, etat in plages if debut <= i <= fin), None)
            debut = lignes[i].lstrip()
            if ouverte is None and ext != ".py" and debut.startswith(("*", "<!--")):
                continue  # corps d'un commentaire /* … */ ou commentaire HTML
            suivante = lignes[i + 1] if i + 1 < len(lignes) else ""
            trouve = _construction_sql(lignes[i], ext, ouverte, suivante)
            if trouve:
                res.candidats.append(_candidat_sql(fichier, lignes, i, ext, *trouve))
    res.verifications.append(
        f"requêtes SQL construites par concaténation ou interpolation : {len(fichiers)} fichiers examinés"
    )


# --- Helpers partagés par sec.xss et sec.exec-commande -------------------------------------------

_LIGNES_APPEL = 5  # un appel dont la parenthèse ne se ferme pas est suivi sur 5 lignes au plus
_FENETRE = 1000  # caractères lus au plus par ligne pour une expression (lignes minifiées)
_SEPARATEURS = re.compile(r"[\s+;,()\[\]]+")
_SEPARATEURS_PHP = re.compile(r"[\s+;,()\[\].]+")  # `.` concatène en PHP
_ACCOLADE_F = re.compile(r"(?<!\{)\{(?!\{)")
_VARIABLE_PHP = re.compile(r"\$[A-Za-z_{]")
# Début de chaîne ou de commentaire, par langage (`_code_seul`).
_SPECIAUX_JS = re.compile(r"[\"'`]|//|/\*")
_SPECIAUX_PHP = re.compile(r"[\"'`#]|//|/\*")
_SPECIAUX_PY = re.compile(r"\"\"\"|'''|[\"'#]")


def _code_seul(ligne: str, ext: str) -> str:
    """La ligne, même longueur : contenu des chaînes remplacé par `_`, commentaires par des espaces.
    Une recherche dans le résultat ne trouve que du code ; les positions restent celles de la ligne."""
    speciaux = _SPECIAUX_PY if ext == ".py" else _SPECIAUX_PHP if ext in (".php", ".rb") else _SPECIAUX_JS
    morceaux: list[str] = []
    i, n = 0, len(ligne)
    while True:  # saute directement au prochain guillemet ou commentaire : rapide sur les lignes minifiées
        m = speciaux.search(ligne, i)
        if m is None:
            break
        k, c = m.start(), m.group(0)
        if c in ("#", "//"):  # commentaire jusqu'à la fin de la ligne
            morceaux += [ligne[i:k], " " * (n - k)]
            return "".join(morceaux)
        if c == "/*":
            fin = ligne.find("*/", k + 2)
            fin = n if fin == -1 else fin + 2
            morceaux += [ligne[i:k], " " * (fin - k)]
            i = fin
            continue
        j = k + len(c)  # chaîne : délimiteur fermant, échappements sautés
        while True:
            fin, barre = ligne.find(c, j), ligne.find("\\", j)
            if barre == -1 or (fin != -1 and fin < barre):
                break
            j = barre + 2
        fin = n if fin == -1 else fin
        morceaux += [ligne[i:k + len(c)], "_" * (fin - k - len(c))]
        i = min(fin + len(c), n)
        morceaux.append(ligne[fin:i])
    morceaux.append(ligne[i:])
    return "".join(morceaux)


def _fin_expression(code: str, fermants: str) -> int:
    """Position du premier caractère de `fermants` hors parenthèses, crochets et accolades ouverts
    dans `code` (passé par `_code_seul`) ; -1 s'il n'y en a pas."""
    profondeur = 0
    for k, c in enumerate(code):
        if profondeur == 0 and c in fermants:
            return k
        if c in "([{":
            profondeur += 1
        elif c in ")]}":
            profondeur = max(profondeur - 1, 0)
    return -1


def _arguments(lignes: list[str], i: int, debut: int, ext: str) -> tuple[str, str]:
    """(arguments, suite de la ligne) de l'appel dont la parenthèse ouvrante précède lignes[i][debut] ;
    l'appel est suivi sur `_LIGNES_APPEL` lignes au plus (sinon tout le texte lu est renvoyé)."""
    bruts = [lignes[i][debut:debut + _FENETRE]] + [l[:_FENETRE] for l in lignes[i + 1:i + _LIGNES_APPEL]]
    texte = "\n".join(bruts)
    k = _fin_expression("\n".join(_code_seul(b, ext) for b in bruts), ")")
    if k == -1:
        return texte, ""
    return texte[:k], texte[k + 1:].split("\n", 1)[0]


def _premier_argument(arguments: str, ext: str) -> str:
    k = _fin_expression(_code_seul(arguments, ext), ",")
    return arguments if k == -1 else arguments[:k]


def _est_constante(expression: str, ext: str) -> bool:
    """True si l'expression n'est faite que de littéraux sans interpolation (`""`, `'ls -la'`, `["a", 1]`,
    `'<b>' + 'ok'`) ; False dès qu'une variable, un appel, `${}`, une f-string `{x}` ou `$x` PHP y entre."""
    langage = ext if ext in (".py", ".php") else ".js"
    chaines, codes = _decouper(expression.replace("\n", " "), langage)
    for ch in chaines:
        if ch.delim == "`" and "${" in ch.contenu:
            return False
        if langage == ".py" and "f" in ch.prefixe.lower() and _ACCOLADE_F.search(ch.contenu):
            return False
        if langage == ".php" and ch.delim in ('"', "`") and _VARIABLE_PHP.search(ch.contenu):
            return False
    separateurs = _SEPARATEURS_PHP if langage == ".php" else _SEPARATEURS
    return all(_LITTERAL.fullmatch(j) for j in separateurs.split("".join(codes)) if j)


def _gravite_injection(fichier: str, lignes: list[str], i: int, valeur: str) -> tuple[str, str, str]:
    """(sévérité, source, complément d'indice) : critique si une entrée utilisateur est dans `valeur`
    ou proche (`_source_proche`), majeure sinon ; majeure au plus dans un fichier de test."""
    m = _SOURCES_UTILISATEUR.search(valeur)
    source = m.group(0) if m else _source_proche(lignes, i) or ""
    complement = f" ; entrée utilisateur proche : {source}" if source and source not in valeur else ""
    severite = "critique" if source else "majeure"
    if severite == "critique" and _est_fichier_test(fichier):
        severite = "majeure"
        complement += " ; fichier de test du dépôt : sévérité plafonnée à majeure"
    return severite, source, complement


def _extrait(ligne: str) -> str:
    """Début de la ligne pour l'extrait : `_candidat` masque puis tronque à 300 caractères ; couper avant
    évite de masquer une ligne minifiée entière (une valeur à cheval sur la coupe serait tronquée de toute façon)."""
    return ligne[:LONGUEUR_EXTRAIT * 3]


def _abreger(texte: str, limite: int = 60) -> str:
    texte = " ".join(texte.split())
    return texte if len(texte) <= limite else texte[:limite - 1] + "…"


# --- sec.xss -------------------------------------------------------------------------------------

# Préfiltre en minuscules : une ligne sans aucun de ces fragments ne contient aucun usage dangereux.
_INDICES_XSS = re.compile(
    r"innerhtml|outerhtml|document\s*\.\s*write|insertadjacenthtml|dangerouslysetinnerhtml|v-html"
    r"|<%-|\|\s*safe|\{\{\{|\$_(?:get|post|request|cookie)"
)
# Langages serveur sans DOM : leurs « innerHTML » ou « |safe » sont dans des chaînes, pas des rendus.
_EXT_SANS_XSS = {".py", ".rb", ".go", ".java", ".kt", ".cs"}
_GABARITS_SAFE = {".html", ".htm", ".njk", ".jinja", ".jinja2", ".twig"}  # Jinja, Django, Nunjucks, Twig
_GABARITS_ACCOLADES = {".html", ".htm", ".hbs", ".handlebars", ".mustache", ".vue", ".php"}  # {{{ }}}
_XSS_AFFECTATION = re.compile(r"\.(?P<puits>innerHTML|outerHTML)\s*\+?=(?!=)")
_XSS_APPEL = re.compile(r"(?P<puits>\bdocument\s*\.\s*write(?:ln)?|\.insertAdjacentHTML)\s*\(")
_XSS_REACT = re.compile(r"\bdangerouslySetInnerHTML\s*=")
_XSS_HTML_REACT = re.compile(r"\b__html\s*:")
_XSS_VUE = re.compile(r"\bv-html\s*=\s*(?:\"(?P<a>[^\"]*)\"|'(?P<b>[^']*)')")
_XSS_EJS = re.compile(r"<%-(?P<val>(?:(?!%>).)*)")
_XSS_SAFE = re.compile(r"\{\{(?P<val>[^{}]*?)\|\s*safe\b")
_XSS_TRIPLE = re.compile(r"\{\{\{(?P<val>[^{}]*)\}\}\}")
_XSS_PHP = re.compile(r"(?:\b(?:echo|print)\b|<\?=)[^;?]*?(?P<val>\$_(?:GET|POST|REQUEST|COOKIE)\b(?:\[[^\]\n]{1,40}\])?)")
# Assainissement sur la ligne : DOMPurify.sanitize(, sanitizeHtml(, escape(, escapeHtml(, _.escape(, htmlspecialchars(…
_XSS_ASSAINI = re.compile(
    r"\b(?:sanitize\w*|escape\w*|html_?escape|htmlspecialchars|htmlentities|filterXSS|xss)\s*\(", re.I
)
_SOURCES_NAVIGATEUR = re.compile(
    r"(?<![\w$.])(?:window\.|document\.)?location\b(?:\.(?:hash|search|href|pathname))?"
    r"|\bURLSearchParams\b|\bdocument\.(?:URL|documentURI|referrer|baseURI)\b|\bwindow\.name\b"
)
_DEBUTS_COMMENTAIRE = ("//", "/*", "*", "<!--", "{{!", "{#", "<%#")

_CORRECTIONS_XSS = {
    "dom": "Écrire du texte avec textContent (ou createElement) ; si du HTML est voulu, l'assainir avec "
           "DOMPurify.sanitize(valeur) avant de l'insérer.",
    "react": "Afficher la valeur en JSX ({valeur}), échappée par React ; si du HTML est voulu, "
             "__html: DOMPurify.sanitize(valeur).",
    "vue": "Utiliser {{ valeur }} ou v-text, échappés par Vue ; si du HTML est voulu, l'assainir avec DOMPurify.",
    "ejs": "Utiliser <%= valeur %>, qui échappe le HTML ; garder <%- seulement pour include().",
    "safe": "Retirer |safe pour garder l'échappement automatique ; si du HTML est voulu, l'assainir côté serveur "
            "(bleach, nh3) avant de le marquer sûr.",
    "triple": "Utiliser {{ valeur }}, qui échappe le HTML ; garder {{{ }}} pour du HTML produit par le serveur.",
    "php": "Échapper à l'affichage : echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');",
}


def _suite_template(lignes: list[str], i: int) -> str:
    """Lignes qui suivent lignes[i] jusqu'à la fermeture d'un template literal ouvert (30 au plus)."""
    suite = []
    for ligne in lignes[i + 1:i + 31]:
        suite.append(ligne)
        if "`" in ligne:
            break
    return "\n".join(suite)


def _valeur_js(lignes: list[str], i: int, reste: str, fermants: str) -> str:
    """Expression JS qui commence au début de `reste` (sur lignes[i]), coupée au premier fermant ;
    prolongée à la ligne suivante si elle est vide, et jusqu'à la fin d'un template multi-lignes."""
    reste = reste[:_FENETRE]
    if not reste.strip() and i + 1 < len(lignes):
        reste, i = lignes[i + 1][:_FENETRE], i + 1
    k = _fin_expression(_code_seul(reste, ".js"), fermants)
    valeur = reste if k == -1 else reste[:k]
    if len(re.findall(r"(?<!\\)`", valeur)) % 2 == 1:
        valeur += "\n" + _suite_template(lignes, i)
        valeur = valeur[:valeur.rfind("`") + 1]
    return valeur


def _puits_xss(lignes: list[str], i: int, ext: str) -> tuple[str, str, str] | None:
    """(usage dangereux, valeur insérée, famille de correction) du premier rendu non échappé
    d'une valeur dynamique sur lignes[i], ou None."""
    ligne = lignes[i]
    trouves: list[tuple[int, str, str, str]] = []  # (position, puits, valeur, famille)
    for m in _XSS_AFFECTATION.finditer(ligne):
        trouves.append((m.start(), m.group("puits"), _valeur_js(lignes, i, ligne[m.end():], ";)}"), "dom"))
    for m in _XSS_APPEL.finditer(ligne):
        puits = re.sub(r"\s+", "", m.group("puits")).lstrip(".")
        trouves.append((m.start(), puits, _arguments(lignes, i, m.end(), ".js")[0], "dom"))
    m = _XSS_REACT.search(ligne)
    if m:
        for j in range(i, min(i + 3, len(lignes))):
            h = _XSS_HTML_REACT.search(lignes[j], m.end() if j == i else 0)
            if h:
                trouves.append((m.start(), "dangerouslySetInnerHTML",
                                _valeur_js(lignes, j, lignes[j][h.end():], ",;)}"), "react"))
                break
    for m in _XSS_VUE.finditer(ligne):
        trouves.append((m.start(), "v-html", m.group("a") if m.group("a") is not None else m.group("b"), "vue"))
    for m in _XSS_EJS.finditer(ligne) if ext == ".ejs" else ():  # lodash/underscore : <%- échappe
        valeur = m.group("val").strip().rstrip("-_").strip()
        if not re.match(r"include\b", valeur):
            trouves.append((m.start(), "<%- (EJS)", valeur, "ejs"))
    for m in _XSS_SAFE.finditer(ligne) if ext in _GABARITS_SAFE else ():
        trouves.append((m.start(), "|safe", m.group("val").strip(), "safe"))
    if ext in _GABARITS_ACCOLADES:
        for m in _XSS_TRIPLE.finditer(ligne):
            valeur = m.group("val").strip()
            if valeur != "body":  # {{{body}}} : emplacement de la vue dans un layout Handlebars
                trouves.append((m.start(), "{{{ }}} (Handlebars)", valeur, "triple"))
    if ext == ".php":
        for m in _XSS_PHP.finditer(ligne):
            expression = re.sub(r"^(?:echo|print|<\?=)\s*", "", m.group(0))  # jusqu'à l'entrée $_GET…
            trouves.append((m.start(), "echo" if "<?=" not in m.group(0) else "<?=", expression, "php"))
    for position, puits, valeur, famille in sorted(trouves, key=lambda t: t[0]):
        if famille != "php" and _html_constant(valeur):
            continue
        if _XSS_ASSAINI.search(ligne, max(0, position - 200), position) or _XSS_ASSAINI.search(valeur):
            continue  # assaini sur la même ligne, juste avant l'usage ou dans la valeur
        return puits, valeur, famille
    return None


def _html_constant(valeur: str) -> bool:
    """Littéral constant, ou ternaire dont les deux branches sont des littéraux (`ie ? '<b>' : '<i>'`)."""
    if _est_constante(valeur, ".js"):
        return True
    code = _code_seul(valeur, ".js")
    q = _fin_expression(code, "?")
    deux_points = _fin_expression(code[q + 1:], ":") if q != -1 else -1
    if deux_points == -1:
        return False
    deux_points += q + 1
    return _est_constante(valeur[q + 1:deux_points], ".js") and _est_constante(valeur[deux_points + 1:], ".js")


def _source_xss(lignes: list[str], i: int, valeur: str) -> str | None:
    """Entrée utilisateur (serveur ou navigateur : location, URLSearchParams…) dans la valeur ou proche."""
    m = _SOURCES_UTILISATEUR.search(valeur) or _SOURCES_NAVIGATEUR.search(valeur)
    if m:
        return m.group(0)
    source = _source_proche(lignes, i)
    if source:
        return source
    for j in range(min(i, len(lignes) - 1), max(i - 10, 0) - 1, -1):
        m = _SOURCES_NAVIGATEUR.search(lignes[j])
        if m:
            return m.group(0)
    return None


def _regle_xss(inv: Inventaire, res: ResultatScan) -> None:
    """sec.xss : rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write,
    insertAdjacentHTML, dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET en PHP)."""
    fichiers = [f for f in _fichiers_code(inv) if PurePosixPath(f).suffix.lower() not in _EXT_SANS_XSS]
    for fichier in fichiers:
        texte = _lire(inv, fichier, res)
        if not texte:
            continue
        suspectes = _lignes_suspectes(texte, _INDICES_XSS)
        if not suspectes:
            continue
        ext = PurePosixPath(fichier).suffix.lower()
        lignes = texte.splitlines()
        for i in suspectes:
            if i >= len(lignes):
                continue
            debut = lignes[i].lstrip()
            if debut.startswith(_DEBUTS_COMMENTAIRE):
                continue
            trouve = _puits_xss(lignes, i, ext)
            if not trouve:
                continue
            puits, valeur, famille = trouve
            indice = f"{puits} avec une valeur dynamique ({_abreger(valeur)})"
            source = _source_xss(lignes, i, valeur)
            if source and source not in indice:
                indice += f" ; entrée utilisateur proche : {source}"
            res.candidats.append(_candidat(
                "sec.xss", "Rendu HTML non échappé d'une valeur dynamique", fichier, i + 1, _extrait(lignes[i]), indice,
                "majeure", _CORRECTIONS_XSS[famille], "OWASP A03, CWE-79",
            ))
    res.verifications.append(
        "rendu HTML non échappé d'une valeur dynamique (innerHTML, outerHTML, document.write, insertAdjacentHTML, "
        "dangerouslySetInnerHTML, v-html, <%- EJS, |safe, {{{ }}}, echo $_GET) : "
        f"{len(fichiers)} fichiers examinés"
    )


# --- sec.exec-commande ---------------------------------------------------------------------------

_EXT_EXEC = _EXT_JS | {".py", ".php"}
_INDICES_EXEC = re.compile(r"exec|spawn|eval|new\s+function|system|popen|subprocess|passthru|shell|getoutput")
_INDICES_EXEC_PHP = re.compile(r"exec|eval|system|popen|passthru|`")
_ALIAS_CP = {"child_process", "cp", "childProcess"}
_IMPORT_CP = re.compile(
    r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\)"
    r"|\bimport\s+(?:\*\s+as\s+)?([\w$]+)\s+from\s+['\"](?:node:)?child_process['\"]"
)
_REQUIRE_CP_FIN = re.compile(r"require\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*\.\s*$")
_OBJET_FIN = re.compile(r"([\w$]+)\s*\.\s*$")
_EXEC_JS = re.compile(r"(?<![\w$])(?P<fn>exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(")
_EVAL_JS = re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(")
_SHELL_JS = re.compile(r"\bshell\s*:\s*true\b")
_IMPORT_PY = re.compile(r"^\s*from\s+(os|subprocess)\s+import\s+\(?([^)\n]+)", re.M)
_ALIAS_PY = re.compile(r"^\s*import\s+(os|subprocess)\s+as\s+(\w+)", re.M)
_SHELL_PY = re.compile(r"\bshell\s*=\s*True\b")
_FONCTIONS_OS = {"system", "popen"}
_FONCTIONS_SUBPROCESS_SHELL = {"run", "call", "check_call", "check_output", "Popen"}
_FONCTIONS_SUBPROCESS_TOUJOURS = {"getoutput", "getstatusoutput"}
_EXEC_PHP = re.compile(r"(?<![\w$>:\\])(?P<fn>system|shell_exec|passthru|exec|popen|proc_open|eval)\s*\(")
_DEFINITION = re.compile(r"\b(?:function|def)\s+$")

_CORRECTIONS_EXEC = {
    "js": "Appeler execFile/spawn avec un tableau d'arguments et sans shell (execFile('ping', ['-c', '1', hote])), "
          "et valider la valeur par une liste blanche.",
    "py": "Passer une liste d'arguments sans shell : subprocess.run(['ping', '-c', '1', hote], check=True) ; "
          "valider la valeur par une liste blanche (shlex.quote en dernier recours).",
    "php": "Éviter le shell ; sinon échapper chaque argument avec escapeshellarg() et valider la valeur "
           "par une liste blanche.",
    "code": "Ne jamais évaluer une donnée : JSON.parse ou json.loads / ast.literal_eval pour lire des données, "
            "une table de correspondance pour choisir une fonction.",
}


class _Execution(NamedTuple):
    fonction: str  # « exec », « os.system », « backticks PHP »…
    valeur: str  # argument dynamique
    code: bool  # True : eval / new Function / exec Python (CWE-95) ; False : commande (CWE-78)
    precision: str = ""  # « shell: true », « shell=True »


def _noms_python(texte: str) -> dict[str, str]:
    """Noms locaux -> « os.system », « subprocess.run »… pour `import subprocess as sp` et `from os import system`."""
    noms = {"os": "os", "subprocess": "subprocess"}
    for module, alias in _ALIAS_PY.findall(texte):
        noms[alias] = module
    for module, liste in _IMPORT_PY.findall(texte):
        for morceau in liste.split(","):
            parties = morceau.split(" as ")
            nom = parties[0].strip()
            if nom:
                noms[(parties[1] if len(parties) > 1 else nom).strip()] = f"{module}.{nom}"
    return noms


def _executions_js(lignes: list[str], i: int, code: str, alias: set[str] | None) -> list[tuple[int, _Execution]]:
    ligne, trouves = lignes[i], []
    for m in _EVAL_JS.finditer(code):
        arguments, apres = _arguments(lignes, i, m.end(), ".js")
        if _DEFINITION.search(code[max(0, m.start() - 80):m.start()]) or apres.lstrip().startswith("{"):
            continue
        fonction = "eval" if m.group(0).startswith("eval") else "new Function"
        valeur = _premier_argument(arguments, ".js") if fonction == "eval" else arguments
        if not _est_constante(valeur, ".js"):
            trouves.append((m.start(), _Execution(fonction, valeur, True)))
    if alias is None:  # fichier sans child_process
        return trouves
    for m in _EXEC_JS.finditer(code):
        avant = ligne[max(0, m.start() - 80):m.start()]
        if re.search(r"\.\s*$", code[max(0, m.start() - 80):m.start()]):
            objet = _OBJET_FIN.search(avant)
            if not (_REQUIRE_CP_FIN.search(avant) or (objet and objet.group(1) in alias)):
                continue  # regex.exec, db.exec, /motif/.exec…
        if _DEFINITION.search(code[max(0, m.start() - 80):m.start()]):
            continue
        arguments, apres = _arguments(lignes, i, m.end(), ".js")
        if apres.lstrip().startswith("{"):
            continue  # définition de méthode : exec(cmd) { … }
        fn = m.group("fn")
        shell = _SHELL_JS.search(_code_seul(arguments, ".js")) is not None
        if fn.startswith("spawn") and not shell:
            continue
        if fn.startswith("spawn") or (fn.startswith("execFile") and shell):
            k = _code_seul(arguments, ".js").find("{")
            valeur = (arguments if k == -1 else arguments[:k]).rstrip().rstrip(",")  # sans les options
        else:
            valeur = _premier_argument(arguments, ".js")
        if not _est_constante(valeur, ".js"):
            trouves.append((m.start(), _Execution(fn, valeur, False, "shell: true" if shell else "")))
    return trouves


def _executions_py(lignes: list[str], i: int, code: str, noms: dict[str, str]) -> list[tuple[int, _Execution]]:
    trouves = []
    for m in re.finditer(r"(?<![\w.])(?:(?P<objet>\w+)\s*\.\s*)?(?P<fn>\w+)\s*\(", code):
        objet, fn = m.group("objet"), m.group("fn")
        if _DEFINITION.search(code[max(0, m.start() - 80):m.start()]):
            continue
        if objet:
            qualifie = f"{noms[objet]}.{fn}" if noms.get(objet) in ("os", "subprocess") else ""
        else:
            qualifie = fn if fn in ("eval", "exec") else noms.get(fn, "")
        module, _, nom = qualifie.rpartition(".")
        if not ((module == "os" and nom in _FONCTIONS_OS) or module == "subprocess" or qualifie in ("eval", "exec")):
            continue
        arguments, _ = _arguments(lignes, i, m.end(), ".py")
        shell = _SHELL_PY.search(_code_seul(arguments, ".py")) is not None
        if module == "subprocess" and not (nom in _FONCTIONS_SUBPROCESS_TOUJOURS
                                           or (nom in _FONCTIONS_SUBPROCESS_SHELL and shell)):
            continue
        valeur = _premier_argument(arguments, ".py")
        if not _est_constante(valeur, ".py"):
            trouves.append((m.start(), _Execution(
                qualifie, valeur, qualifie in ("eval", "exec"), "shell=True" if shell else "")))
    return trouves


def _executions_php(lignes: list[str], i: int, code: str) -> list[tuple[int, _Execution]]:
    trouves = []
    for m in _EXEC_PHP.finditer(code):
        if _DEFINITION.search(code[max(0, m.start() - 80):m.start()]):
            continue
        valeur = _premier_argument(_arguments(lignes, i, m.end(), ".php")[0], ".php")
        if not _est_constante(valeur, ".php"):
            trouves.append((m.start(), _Execution(m.group("fn"), valeur, m.group("fn") == "eval")))
    ligne, position = lignes[i], 0
    chaines, codes = _decouper(ligne, ".php")
    for k, ch in enumerate(chaines):
        position += len(codes[k])
        if ch.delim == "`" and re.search(r"\$[A-Za-z_]", ch.contenu):  # `ls $d` ; pas `${x}` (template JS)
            trouves.append((position, _Execution("backticks PHP", f"`{ch.contenu}`", False)))
        position += len(ch.contenu) + 2 * len(ch.delim)
    return trouves


def _regle_exec_commande(inv: Inventaire, res: ResultatScan) -> None:
    """sec.exec-commande : commande ou code exécuté avec une valeur dynamique (child_process, eval,
    new Function, os.system, os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP)."""
    fichiers = [f for f in _fichiers_code(inv) if PurePosixPath(f).suffix.lower() in _EXT_EXEC]
    for fichier in fichiers:
        texte = _lire(inv, fichier, res)
        if not texte:
            continue
        ext = PurePosixPath(fichier).suffix.lower()
        suspectes = _lignes_suspectes(texte, _INDICES_EXEC_PHP if ext == ".php" else _INDICES_EXEC)
        if not suspectes:
            continue
        lignes = texte.splitlines()
        dans_chaine = {j for debut, fin, _ in _chaines_multilignes(texte, ext) for j in range(debut, fin + 1)}
        alias = None
        if ext in _EXT_JS and "child_process" in texte:
            alias = _ALIAS_CP | {a or b for a, b in _IMPORT_CP.findall(texte)}
        noms = _noms_python(texte) if ext == ".py" else {}
        for i in suspectes:
            if i >= len(lignes) or i in dans_chaine:
                continue
            code = _code_seul(lignes[i], ext)
            if ext == ".py":
                trouves = _executions_py(lignes, i, code, noms)
            elif ext == ".php":
                trouves = _executions_php(lignes, i, code)
            else:
                trouves = _executions_js(lignes, i, code, alias)
            if not trouves:
                continue
            execution = min(trouves, key=lambda t: t[0])[1]
            severite, source, complement = _gravite_injection(fichier, lignes, i, execution.valeur)
            indice = f"{execution.fonction} avec une valeur dynamique ({_abreger(execution.valeur)})"
            if execution.precision:
                indice += f", {execution.precision}"
            indice += complement
            if execution.code:
                titre, reference, correction = (
                    "Exécution de code avec une valeur dynamique", "OWASP A03, CWE-95", _CORRECTIONS_EXEC["code"])
            else:
                langage = "py" if ext == ".py" else "php" if ext == ".php" else "js"
                titre, reference, correction = (
                    "Exécution de commande avec une valeur dynamique", "OWASP A03, CWE-78", _CORRECTIONS_EXEC[langage])
            res.candidats.append(_candidat(
                "sec.exec-commande", titre, fichier, i + 1, _extrait(lignes[i]), indice, severite, correction, reference,
            ))
    res.verifications.append(
        "exécution de commande ou de code avec une valeur dynamique (child_process, eval, new Function, os.system, "
        "os.popen, subprocess avec shell=True, system/shell_exec/passthru/backticks PHP) : "
        f"{len(fichiers)} fichiers examinés"
    )


# --- Registre et point d'entrée ----------------------------------------------------------------

Regle = Callable[[Inventaire, ResultatScan], None]

# (identifiant de la règle, fonction) : exécutées dans cet ordre, chacune isolée.
REGLES: list[tuple[str, Regle]] = [
    ("sec.fichier-sensible", _regle_fichier_sensible),
    ("sec.env-hors-gitignore", _regle_env_hors_gitignore),
    ("sec.secret-en-dur", _regle_secret_en_dur),
    ("sec.sql-concat", _regle_sql_concat),
    ("sec.xss", _regle_xss),
    ("sec.exec-commande", _regle_exec_commande),
]


def trouver_candidats(inv: Inventaire) -> ResultatScan:
    """Déterministe, sans LLM, < 5 s. Ne lève jamais d'exception : une règle en erreur est notée dans
    `limites` et ses résultats partiels sont annulés."""
    res = ResultatScan(candidats=[], verifications=[], limites=[])
    for regle, fonction in REGLES:
        nb_candidats, nb_verifications = len(res.candidats), len(res.verifications)
        try:
            fonction(inv, res)
        except Exception as e:  # noqa: BLE001 : une règle ne doit jamais arrêter l'axe
            del res.candidats[nb_candidats:]
            del res.verifications[nb_verifications:]
            _noter_limite(res, f"règle {regle} : erreur interne ({type(e).__name__}), ignorée")
    return res
