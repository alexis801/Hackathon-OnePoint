"""Axe green IT (P3) : trouve les candidats de sobriété numérique d'un dépôt, sans les juger.

Le scanner trouve, le juge LLM tranche (docs/CONTRAT.md §2 et §3). Garanties de `trouver_candidats` :
- déterministe et sans LLM, moins de 5 s sur les dépôts du jour ;
- ne lève jamais d'exception : une règle qui plante ou un fichier illisible devient une phrase de `limites` ;
- le dépôt audité n'est jamais exécuté : il est lu uniquement à travers l'`Inventaire`.

Références : RGESN 2024 (MiNumEco) et les 115 bonnes pratiques GreenIT.fr. Chaque règle renseigne
`reference` avec son critère RGESN (« RGESN 6.3 »), ou « GreenIT 115 BP » si aucun ne correspond.
Méthode détaillée et seuils : .claude/skills/audit-greenit/SKILL.md.

L'orchestrateur regroupe les candidats d'une même règle en un seul constat, avec le titre du premier :
le titre d'une règle reste donc générique, le détail propre à chaque fichier va dans `indice` et `extrait`.

Ajouter une règle : écrire `_regle_xxx(inv, res)` puis l'inscrire dans `REGLES`.
"""

from __future__ import annotations

import json
import re
import struct
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Callable, Iterator, NamedTuple

from auditor.contrat import Axe, Candidat, Inventaire, ResultatScan
from auditor.masquage import masquer

AXE: Axe = "greenit"
SOURCE = "scanner:greenit"
LONGUEUR_EXTRAIT = 300  # caractères max d'un extrait

Ko = 1024
Mo = 1024 * 1024

# Extensions des fichiers de code et de gabarits parcourus par les règles qui lisent le code.
EXTENSIONS_CODE = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs",
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".pug", ".njk", ".jinja", ".jinja2", ".twig",
    ".css", ".scss", ".sass", ".less",
)
# Gabarits à syntaxe HTML : lus avec html.parser.
EXTENSIONS_GABARITS = (
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".njk", ".jinja", ".jinja2", ".twig",
    ".vue", ".svelte", ".php", ".jsx", ".tsx",
)
# Fichiers qui peuvent contenir du JavaScript exécuté côté navigateur ou serveur (y compris inline).
EXTENSIONS_JS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".njk", ".twig", ".php",
)
EXTENSIONS_CSS = (".css", ".scss", ".sass", ".less")
EXTENSIONS_SQL_HOTES = (
    ".js", ".mjs", ".cjs", ".ts", ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs", ".sql",
)

IMAGES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".tif", ".tiff", ".heic", ".svg")
VIDEOS = (".mp4", ".webm", ".mov", ".avi", ".mkv")
AUDIOS = (".mp3", ".wav", ".ogg", ".flac", ".m4a")
POLICES = (".woff", ".woff2", ".ttf", ".otf", ".eot")

# Dossiers et fichiers qui ne sont pas servis en production : ignorés par les règles.
DOSSIERS_HORS_PROD = {
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "__fixtures__", "__mocks__", "e2e",
    "cypress", "playwright", "docs", "doc", "examples", "example", ".github", "stories", ".storybook",
    "screenshots", "captures",
}
MOTIF_FICHIER_TEST = re.compile(r"\.(test|spec|stories)\.[a-z]+$", re.IGNORECASE)

# Le préambule commun du juge (données non fiables, échelle de sévérité) est ajouté par juge.py.
CONSIGNE_JUGE = (
    "Tu juges UN candidat green IT (sobriété numérique, RGESN) trouvé par un scanner.\n"
    "Le scanner a déjà vérifié le fait signalé (requête dans le rappel, poids mesuré, option absente) : "
    "par défaut, vrai_probleme=true.\n"
    "Mets vrai_probleme=false UNIQUEMENT si le contexte montre l'un de ces cas :\n"
    "- fichier de test, d'exemple ou de développement, non servi en production ;\n"
    "- code mort ou commenté : la requête n'est jamais envoyée ;\n"
    "- saisie déjà temporisée (debounce, setTimeout annulé par clearTimeout) ;\n"
    "- capteur, notification ou service tiers déclenché seulement par un clic de l'utilisateur ;\n"
    "- boucle sur 1 à 3 éléments connus d'avance ;\n"
    "- compression ou cache déjà assurés ailleurs d'après le contexte (proxy, option déjà présente).\n"
    "Si ton explication décrit un gaspillage (réseau, calcul, stockage), alors vrai_probleme=true.\n"
    "Sévérité : critique = subi à chaque visite d'une page principale (plusieurs Mo, polling de 2 s ou moins) ; "
    "majeure = requêtes répétées ou en boucle, bibliothèque lourde pour 1 à 3 usages, ni cache ni compression ; "
    "mineure = gain faible ou ponctuel.\n"
    "Correction : une piste concrète, chiffrée si possible (debounce de 300 ms, WebP, "
    "`Intl.DateTimeFormat` au lieu de moment, `compression()` dans Express, requête groupée)."
)
CONSIGNE_ENQUETEUR = (
    "Cherche les gaspillages green IT que des regex ratent :\n"
    "- même donnée recalculée ou redemandée à chaque appel ou à chaque rendu, sans cache ;\n"
    "- requêtes en cascade ou dans une boucle (N+1), y compris via un ORM ;\n"
    "- données chargées en entier pour n'en afficher qu'une partie (pas de pagination, de filtre "
    "ou de sélection de colonnes) ;\n"
    "- écouteurs scroll/resize/input sans debounce, minuteries jamais arrêtées ;\n"
    "- boucles imbriquées sur de grosses collections là où une Map ou un Set suffirait ;\n"
    "- vidéo en lecture automatique, défilement infini, service tiers chargé sans action "
    "de l'utilisateur ;\n"
    "- données conservées sans durée limite (logs, sessions, fichiers téléversés jamais purgés).\n"
    "Ne signale que ce que tu vois dans le code fourni. Cite chaque ligne telle quelle."
)

# Sous-agents enquêteurs (ENQUETEURS, en fin de fichier) : chacun ne voit que ses fichiers, avec une consigne
# courte. La consigne générale ci-dessus reste le repli d'un orchestrateur qui ne connaît pas ENQUETEURS.
CONSIGNE_ENQUETEUR_FRONT = (
    "Tu es le sous-agent green IT « front » : tu ne lis que le code chargé dans le navigateur "
    "(pages, gabarits, CSS, JavaScript client).\n"
    "Cherche les gaspillages que des regex ratent :\n"
    "- ressource chargée sur toutes les pages alors qu'une seule s'en sert (script, carte, CSS, bibliothèque) ;\n"
    "- composant initialisé dans un élément masqué ou jamais affiché ;\n"
    "- données redemandées au serveur alors qu'elles sont déjà en mémoire ou n'ont pas changé ;\n"
    "- objet ou calcul coûteux recréé à chaque appel, rendu ou tour de boucle (formateur, expression "
    "régulière, recherche dans le DOM) ;\n"
    "- écouteurs scroll/resize/input sans limitation, minuteries jamais arrêtées ou actives onglet caché ;\n"
    "- vidéo, animation ou carrousel lancés sans action de l'utilisateur.\n"
    "Ne signale que ce que tu vois dans le code fourni. Cite chaque ligne telle quelle."
)
CONSIGNE_ENQUETEUR_BACK = (
    "Tu es le sous-agent green IT « back » : tu ne lis que le code serveur "
    "(routes, accès aux données, configuration, scripts).\n"
    "Cherche les gaspillages que des regex ratent :\n"
    "- requêtes en cascade ou dans une boucle (N+1), y compris via un ORM ou une fonction appelée ;\n"
    "- appel à une API externe ou calcul coûteux répété pour les mêmes entrées, sans cache ;\n"
    "- données lues en entier pour n'en renvoyer qu'une partie (pas de pagination, de filtre, de colonnes) ;\n"
    "- requête SQL recompilée à chaque appel, index manquant sur une colonne filtrée ou triée ;\n"
    "- données conservées sans durée limite (logs, sessions, fichiers téléversés, lignes jamais purgées) ;\n"
    "- réponses sans compression ni en-têtes de cache alors que le contenu change rarement.\n"
    "Ne signale que ce que tu vois dans le code fourni. Cite chaque ligne telle quelle."
)


# --- Helpers communs --------------------------------------------------------------------------


def _extrait(texte: str) -> str:
    """Ligne citée, masquée par précaution (un fichier de config peut contenir un secret), puis tronquée."""
    return masquer(texte or "").strip()[:LONGUEUR_EXTRAIT]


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
    """Fabrique un candidat de l'axe. `correction` est affichée telle quelle si `certain=True`."""
    return Candidat(
        axe=AXE,
        regle=regle,
        titre=titre,
        fichier=fichier,
        ligne=ligne,
        extrait=_extrait(extrait),
        indice=_extrait(indice),
        severite_proposee=severite,
        correction_proposee=correction,
        reference=reference,
        certain=certain,
        source=SOURCE,
    )


def _hors_production(fichier: str) -> bool:
    """Fichier de test, d'exemple ou de documentation : pas servi aux utilisateurs."""
    parties = PurePosixPath(fichier).parts
    return any(p.lower() in DOSSIERS_HORS_PROD for p in parties[:-1]) or bool(MOTIF_FICHIER_TEST.search(fichier))


def _fichiers_code(inv: Inventaire, extensions: tuple[str, ...] = EXTENSIONS_CODE) -> list[str]:
    """Fichiers texte du dépôt ayant l'une des extensions données, hors tests et documentation, triés."""
    return sorted(f for f in inv.par_extension(*extensions) if not _hors_production(f))


def _noter_limite(res: ResultatScan, phrase: str) -> None:
    if phrase not in res.limites:
        res.limites.append(phrase)


def _lire(inv: Inventaire, fichier: str, res: ResultatScan) -> str | None:
    """Contenu du fichier, ou None s'il est illisible (alors noté dans `limites`)."""
    texte = inv.lire(fichier)
    if not texte and inv.taille(fichier) > 0:
        _noter_limite(res, f"fichier illisible, ignoré : {fichier}")
        return None
    return texte


def _taille_lisible(octets: int) -> str:
    """1536 -> "1,5 Ko", 2_400_000 -> "2,3 Mo"."""
    if octets >= Mo:
        return f"{octets / Mo:.1f} Mo".replace(".", ",")
    if octets >= Ko:
        return f"{octets / Ko:.1f} Ko".replace(".", ",")
    return f"{octets} o"


def _ligne_de(texte: str, pos: int) -> int:
    return texte.count("\n", 0, pos) + 1


def _texte_ligne(texte: str, ligne: int) -> str:
    lignes = texte.splitlines()
    return lignes[ligne - 1] if 1 <= ligne <= len(lignes) else ""


def _ext(fichier: str) -> str:
    return PurePosixPath(fichier).suffix.lower()


def _lire_octets(inv: Inventaire, fichier: str, limite: int = 512 * Ko) -> bytes:
    """Début d'un fichier binaire du dépôt (en-têtes d'image), b"" si illisible ou hors du dépôt."""
    try:
        chemin = (inv.racine / fichier).resolve()
        if inv.racine not in chemin.parents:
            return b""
        with chemin.open("rb") as f:
            return f.read(limite)
    except OSError:
        return b""


# --- Analyse des gabarits HTML ----------------------------------------------------------------


class _Balise(NamedTuple):
    nom: str
    attrs: dict[str, str]
    ligne: int
    dans_head: bool


class _AnalyseurHTML(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.balises: list[_Balise] = []
        self._head = False

    def handle_starttag(self, tag, attrs):  # noqa: ANN001
        if tag == "head":
            self._head = True
        elif tag == "body":
            self._head = False
        valeurs = {k.lower(): (v if v is not None else "") for k, v in attrs}
        self.balises.append(_Balise(tag.lower(), valeurs, self.getpos()[0], self._head))

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):  # noqa: ANN001
        if tag == "head":
            self._head = False


_CACHE_BALISES: dict[tuple[int, str], list[_Balise]] = {}


def _balises(inv: Inventaire, fichier: str) -> list[_Balise]:
    cle = (id(inv), fichier)
    if cle not in _CACHE_BALISES:
        analyseur = _AnalyseurHTML()
        try:
            analyseur.feed(inv.lire(fichier))
            analyseur.close()
        except Exception:  # noqa: BLE001 : un gabarit mal formé ne doit rien casser
            pass
        _CACHE_BALISES[cle] = analyseur.balises
    return _CACHE_BALISES[cle]


def _gabarits(inv: Inventaire) -> list[str]:
    return _fichiers_code(inv, EXTENSIONS_GABARITS)


def _est_externe(url: str) -> bool:
    return url.startswith(("http://", "https://", "//"))


def _domaine(url: str) -> str:
    m = re.match(r"(?:https?:)?//([^/:?#]+)", url)
    return m.group(1).lower() if m else ""


def _resoudre(inv: Inventaire, depuis: str, url: str) -> str | None:
    """Chemin, dans l'inventaire, de la ressource locale `url` citée par le fichier `depuis`."""
    if not url or _est_externe(url) or url.startswith(("data:", "#", "mailto:", "javascript:")) or "{" in url:
        return None
    propre = re.split(r"[?#]", url)[0].strip()
    if not propre:
        return None
    for normal in _chemins_possibles(depuis, propre):
        if normal in inv.assets or normal in inv.fichiers:
            return normal
    return None


def _chemins_possibles(depuis: str, chemin: str) -> list[str]:
    """Chemins du dépôt auxquels peut correspondre une URL locale (relative à la page, ou servie depuis public/…)."""
    dossier = PurePosixPath(depuis).parent
    if chemin.startswith("/"):
        racine = chemin.lstrip("/")
        essais = [racine, f"public/{racine}", f"static/{racine}", f"src/{racine}", f"assets/{racine}"]
    else:
        essais = [str(dossier / chemin), chemin, f"public/{chemin}", f"static/{chemin}"]
    return [n for n in (_normaliser_chemin(e) for e in essais) if n]


def _normaliser_chemin(chemin: str) -> str | None:
    morceaux: list[str] = []
    for p in PurePosixPath(chemin).parts:
        if p in (".", ""):
            continue
        if p == "..":
            if not morceaux:
                return None
            morceaux.pop()
        else:
            morceaux.append(p)
    return "/".join(morceaux)


# --- Images : dimensions et format, lus dans l'en-tête ----------------------------------------


class _InfoImage(NamedTuple):
    format: str
    largeur: int | None
    hauteur: int | None
    detail: str  # "RGB sans transparence", "animé (12 images)"…


_TYPES_COULEUR_PNG = {0: "niveaux de gris", 2: "RGB sans transparence", 3: "palette", 4: "gris + alpha", 6: "RGBA"}


def _info_image(inv: Inventaire, fichier: str) -> _InfoImage | None:
    octets = _lire_octets(inv, fichier, 4 * Mo if _ext(fichier) == ".gif" else 512 * Ko)
    if octets.startswith(b"\x89PNG\r\n\x1a\n") and len(octets) >= 26:
        largeur, hauteur = struct.unpack(">II", octets[16:24])
        return _InfoImage("PNG", largeur, hauteur, _TYPES_COULEUR_PNG.get(octets[25], ""))
    if octets[:6] in (b"GIF87a", b"GIF89a") and len(octets) >= 10:
        largeur, hauteur = struct.unpack("<HH", octets[6:10])
        images = octets.count(b"\x21\xf9\x04")
        return _InfoImage("GIF", largeur, hauteur, f"animé ({images} images)" if images > 1 else "fixe")
    if octets.startswith(b"\xff\xd8"):
        largeur, hauteur = _dimensions_jpeg(octets)
        return _InfoImage("JPEG", largeur, hauteur, "")
    if octets.startswith(b"BM") and len(octets) >= 26:
        largeur, hauteur = struct.unpack("<ii", octets[18:26])
        return _InfoImage("BMP", largeur, abs(hauteur), "non compressé")
    if octets[:4] == b"RIFF" and octets[8:12] == b"WEBP":
        return _InfoImage("WebP", None, None, "")
    return None


def _dimensions_jpeg(octets: bytes) -> tuple[int | None, int | None]:
    i = 2
    while i + 9 < len(octets):
        if octets[i] != 0xFF:
            i += 1
            continue
        marqueur = octets[i + 1]
        if marqueur in (0xD8, 0x01) or 0xD0 <= marqueur <= 0xD7:
            i += 2
            continue
        longueur = struct.unpack(">H", octets[i + 2:i + 4])[0]
        if 0xC0 <= marqueur <= 0xCF and marqueur not in (0xC4, 0xC8, 0xCC):
            hauteur, largeur = struct.unpack(">HH", octets[i + 5:i + 9])
            return largeur, hauteur
        i += 2 + longueur
    return None, None


def _dimensions_texte(info: _InfoImage | None) -> str:
    if info is None or not info.largeur:
        return ""
    return f"{info.largeur}×{info.hauteur} px"


# --- Analyse légère du JavaScript -------------------------------------------------------------

# Un appel qui part sur le réseau (navigateur, Node, jQuery) ou interroge une base.
MOTIF_REQUETE = re.compile(
    r"\bfetch\s*\(|\baxios\b|XMLHttpRequest|\$\.(?:get|post|ajax|getJSON)\s*\(|\.load\s*\(\s*['\"`]"
    r"|\bhttps?\.(?:get|request)\s*\(|\bsuperagent\b|\bgot\s*\(|\buseSWR\b|\bky\.\w+\s*\("
)
MOTIF_REQUETE_BASE = re.compile(
    r"\.query\s*\(|\.execute\s*\(|\bdb\.(?:get|all|run|prepare|collection)\s*\(|\bprisma\.\w+\.\w+\s*\("
    r"|\b[A-Z]\w*\.(?:find|findOne|findById|findAll|findByPk|findMany|create|update|count)\s*\("
    r"|\bknex\s*\(|\bsequelize\.query\s*\(|\bpool\.query\s*\(|\bclient\.query\s*\("
)
MOTS_CLES_JS = {
    "if", "for", "while", "switch", "catch", "function", "return", "typeof", "new", "await", "async",
    "console", "setTimeout", "setInterval", "require", "import", "then", "map", "forEach", "filter",
}
MOTIF_TEMPORISATION = re.compile(r"debounce|throttle|clearTimeout|requestAnimationFrame|useDeferredValue", re.IGNORECASE)


def _apparier(texte: str, ouvrant: int, limite: int = 20000) -> int:
    """Position du caractère fermant qui correspond à `texte[ouvrant]` ( ( [ { ), en sautant les chaînes.
    -1 si introuvable dans la limite."""
    paires = {"(": ")", "[": "]", "{": "}"}
    pile: list[str] = []
    i, fin = ouvrant, min(len(texte), ouvrant + limite)
    while i < fin:
        c = texte[i]
        if c in "'\"`":
            i = _fin_chaine(texte, i, fin)
        elif c == "/" and texte[i + 1:i + 2] == "/":
            saut = texte.find("\n", i)
            i = fin if saut == -1 else saut
        elif c == "/" and texte[i + 1:i + 2] == "*":
            saut = texte.find("*/", i + 2)
            i = fin if saut == -1 else saut + 1
        elif c in paires:
            pile.append(paires[c])
        elif c in ")]}":
            if not pile or pile.pop() != c:
                return -1
            if not pile:
                return i
        i += 1
    return -1


def _fin_chaine(texte: str, debut: int, fin: int) -> int:
    quote = texte[debut]
    i = debut + 1
    while i < fin:
        if texte[i] == "\\":
            i += 2
            continue
        if texte[i] == quote:
            return i
        if texte[i] == "\n" and quote != "`":
            return i
        i += 1
    return fin


def _arguments(texte: str, paren: int) -> list[str]:
    """Arguments de premier niveau de l'appel dont la parenthèse ouvrante est en `paren`."""
    fin = _apparier(texte, paren)
    if fin == -1:
        return []
    interieur = texte[paren + 1:fin]
    args, profondeur, debut, i = [], 0, 0, 0
    while i < len(interieur):
        c = interieur[i]
        if c in "'\"`":
            i = _fin_chaine(interieur, i, len(interieur))
        elif c in "([{":
            profondeur += 1
        elif c in ")]}":
            profondeur -= 1
        elif c == "," and profondeur == 0:
            args.append(interieur[debut:i].strip())
            debut = i + 1
        i += 1
    args.append(interieur[debut:].strip())
    return [a for a in args if a]


def _corps_fonction(texte: str, nom: str) -> str:
    """Corps de la fonction `nom` définie dans `texte` (déclaration, expression ou méthode), "" sinon."""
    nom = re.escape(nom)
    motifs = (
        rf"\bfunction\s+{nom}\s*\([^)]*\)\s*\{{",
        rf"\b{nom}\s*[:=]\s*(?:async\s+)?function\b[^(]*\([^)]*\)\s*\{{",
        rf"\b{nom}\s*[:=]\s*(?:async\s+)?(?:\([^)]*\)|\w+)\s*=>\s*\{{",
        rf"^\s*(?:async\s+)?{nom}\s*\([^)]*\)\s*\{{",
        rf"\bdef\s+{nom}\s*\([^)]*\)\s*(?:->[^:]+)?:",
    )
    for motif in motifs:
        m = re.search(motif, texte, re.MULTILINE)
        if not m:
            continue
        if texte[m.end() - 1] == "{":
            fin = _apparier(texte, m.end() - 1)
            return texte[m.end():fin] if fin != -1 else texte[m.end():m.end() + 2000]
        return _bloc_python(texte, m.start())
    return ""


def _bloc_python(texte: str, pos: int) -> str:
    """Bloc indenté qui suit la ligne de `pos` (corps d'un def ou d'un for Python)."""
    lignes = texte[pos:].splitlines()
    if not lignes:
        return ""
    base = len(lignes[0]) - len(lignes[0].lstrip())
    corps = []
    for l in lignes[1:]:
        if l.strip() and len(l) - len(l.lstrip()) <= base:
            break
        corps.append(l)
    return "\n".join(corps)


def _corps_rappel(texte: str, arg: str) -> str:
    """Code exécuté par un rappel passé en argument : fonction inline, ou corps de la fonction nommée."""
    arg = arg.strip()
    if "=>" in arg or arg.startswith(("function", "async")):
        return arg
    m = re.match(r"^(?:this\.)?([A-Za-z_$][\w$]*)(?:\.bind\(.*\))?$", arg, re.DOTALL)
    return _corps_fonction(texte, m.group(1)) if m else ""


def _fait_une_requete(texte: str, corps: str, profondeur: int = 2, motif: re.Pattern = MOTIF_REQUETE) -> bool:
    """Le code `corps` envoie-t-il une requête, directement ou via une fonction appelée (2 niveaux) ?"""
    if motif.search(corps):
        return True
    if profondeur <= 0:
        return False
    for nom in dict.fromkeys(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", corps)):
        if nom in MOTS_CLES_JS:
            continue
        sous = _corps_fonction(texte, nom)
        if sous and _fait_une_requete(texte, sous, profondeur - 1, motif):
            return True
    return False


def _delai_ms(texte: str, expr: str) -> int | None:
    """Valeur d'un délai de setInterval : littéral (5000, 60 * 1000, 1e3) ou constante du fichier."""
    expr = expr.strip()
    if re.fullmatch(r"[A-Z_a-z$][\w$]*", expr):
        m = re.search(rf"\b(?:const|let|var)\s+{re.escape(expr)}\s*=\s*([\d_\s*.e]+)\s*[;\n]", texte)
        if not m:
            return None
        expr = m.group(1)
    if not re.fullmatch(r"[\d_\s*.e]+", expr):
        return None
    total = 1.0
    try:
        for facteur in expr.replace("_", "").split("*"):
            total *= float(facteur)
    except ValueError:
        return None
    return int(total)


# --- Règle 1 : images et assets lourds, assets inutilisés --------------------------------------


def _references_textuelles(inv: Inventaire) -> str:
    """Tous les fichiers texte concaténés (hors manifestes de verrouillage) : pour savoir si un asset est cité."""
    morceaux = []
    for f in inv.fichiers:
        if PurePosixPath(f).name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            continue
        morceaux.append(inv.lire(f))
    return "\n".join(morceaux)


_MOTIF_DYNAMIQUE = r"(?:<%|\{\{|\$\{|\{|['\"`]\s*\+)"


def _cite_dynamiquement(fichier: str, references: str) -> bool:
    """Le dossier de l'asset est-il cité suivi d'une expression (`avatars/<%= t.avatar %>`, `"img/" + nom`) ?"""
    dossier = PurePosixPath(fichier).parent
    if str(dossier) == ".":
        return False
    fin = "/".join(dossier.parts[-2:]) if len(dossier.parts) >= 2 else dossier.name
    return bool(re.search(rf"{re.escape(fin)}/{_MOTIF_DYNAMIQUE}", references))


def _seuils_asset(fichier: str) -> tuple[int, int, int] | None:
    ext = _ext(fichier)
    if ext in IMAGES:
        return 200 * Ko, 500 * Ko, 1 * Mo
    if ext in VIDEOS:
        return 2 * Mo, 10 * Mo, 50 * Mo
    if ext in AUDIOS:
        return 1 * Mo, 5 * Mo, 20 * Mo
    return None


def _regle_image_lourde(inv: Inventaire, res: ResultatScan) -> None:
    references = _references_textuelles(inv)
    medias = [f for f in sorted(set(inv.assets) | set(inv.fichiers)) if _seuils_asset(f)]
    ignores = [f for f in medias if _hors_production(f)]
    medias = [f for f in medias if not _hors_production(f)]
    for f in medias:
        taille = inv.taille(f)
        mineur, majeur, critique = _seuils_asset(f)  # type: ignore[misc]
        if taille <= mineur:
            continue
        nom = PurePosixPath(f).name
        info = _info_image(inv, f) if _ext(f) in IMAGES else None
        details = ", ".join(x for x in (_taille_lisible(taille), info.format if info else "", _dimensions_texte(info)) if x)
        if nom not in references and not _cite_dynamiquement(f, references):
            res.candidats.append(_candidat(
                "green.asset-inutilise", "Fichiers média lourds jamais référencés par le code", f, None,
                "", f"{details}, cité nulle part dans le code",
                "majeure" if taille > critique else "mineure",
                "Supprimer le fichier du dépôt s'il n'est plus utilisé, ou le déplacer hors des dossiers servis.",
                "RGESN 5.8", certain=True,
            ))
            continue
        severite = "critique" if taille > critique else "majeure" if taille > majeur else "mineure"
        if _ext(f) in IMAGES:
            correction = (
                "Redimensionner l'image à sa taille d'affichage (×2 au plus pour les écrans haute densité), "
                "la convertir en WebP ou AVIF et la compresser (qualité 75-80) : gain typique de 70 à 90 %."
            )
            reference = "RGESN 5.2"
        else:
            correction = (
                "Réencoder le média avec un codec efficace (H.265/AV1/VP9 pour la vidéo, Opus/AAC pour l'audio), "
                "réduire la définition et le débit au besoin réel, et ne pas le précharger (`preload=\"none\"`)."
            )
            reference = "RGESN 5.4"
        res.candidats.append(_candidat(
            "green.image-lourde", "Images et médias trop lourds", f, None, "", details,
            severite, correction, reference, certain=True,
        ))
    res.verifications.append(
        f"poids des images, vidéos et sons : {len(medias)} fichiers mesurés "
        "(images : 200 Ko / 500 Ko / 1 Mo ; vidéos : 2 / 10 / 50 Mo)"
    )
    if ignores:
        res.verifications.append(f"{len(ignores)} médias de test ou de documentation ignorés")


# --- Règle 1 bis : format d'image ou de police inadapté ---------------------------------------


def _regle_format_media(inv: Inventaire, res: ResultatScan) -> None:
    images = [f for f in sorted(inv.assets) if _ext(f) in IMAGES and not _hors_production(f)]
    for f in images:
        taille = inv.taille(f)
        info = _info_image(inv, f)
        if info is None:
            continue
        dims = _dimensions_texte(info)
        if info.format == "PNG" and info.detail == "RGB sans transparence" and taille > 100 * Ko:
            res.candidats.append(_candidat(
                "green.format-image", "Format d'image inadapté au contenu", f, None, "",
                f"PNG RGB sans transparence (photo probable), {dims}, {_taille_lisible(taille)}",
                "majeure" if taille > 500 * Ko else "mineure",
                "Pour une photo, utiliser WebP ou AVIF (ou JPEG à défaut) : le PNG est sans perte et "
                "pèse souvent 3 à 5 fois plus. Garder le PNG pour les logos et images avec transparence.",
                "RGESN 5.1", certain=True,
            ))
        elif info.format == "GIF" and info.detail.startswith("animé") and taille > 100 * Ko:
            res.candidats.append(_candidat(
                "green.format-image", "Format d'image inadapté au contenu", f, None, "",
                f"GIF {info.detail}, {dims}, {_taille_lisible(taille)}",
                "majeure" if taille > 1 * Mo else "mineure",
                "Remplacer le GIF animé par une vidéo MP4/WebM courte (`<video muted loop playsinline>`), "
                "souvent 5 à 10 fois plus légère, ou par une image fixe si l'animation n'apporte rien.",
                "RGESN 5.1", certain=True,
            ))
        elif info.format == "BMP" or _ext(f) in (".tif", ".tiff"):
            res.candidats.append(_candidat(
                "green.format-image", "Format d'image inadapté au contenu", f, None, "",
                f"{info.format if info.format == 'BMP' else 'TIFF'} non adapté au web, {dims}, {_taille_lisible(taille)}",
                "majeure", "Convertir l'image en WebP ou AVIF (ou JPEG/PNG à défaut).", "RGESN 5.1", certain=True,
            ))

    polices = [f for f in sorted(inv.assets) if _ext(f) in (".ttf", ".otf", ".eot") and not _hors_production(f)]
    for f in polices:
        if PurePosixPath(f).with_suffix(".woff2").as_posix() in inv.assets:
            continue  # la version WOFF2 existe : le TTF sert de repli
        res.candidats.append(_candidat(
            "green.format-police", "Polices servies dans un format non compressé", f, None, "",
            f"police {_ext(f)[1:].upper()} de {_taille_lisible(inv.taille(f))} sans équivalent WOFF2",
            "mineure",
            "Convertir la police en WOFF2 (30 à 50 % plus léger que TTF/OTF) et ne garder que les "
            "caractères utilisés (sous-ensemble latin).",
            "RGESN 4.8", certain=True,
        ))
    res.verifications.append(
        f"format des images ({len(images)} : PNG photo, GIF animé, BMP/TIFF) et des polices ({len(polices)} TTF/OTF/EOT)"
    )


# --- Règle 1 ter : images affichées bien plus petites que leur taille réelle ------------------


def _largeurs_css(inv: Inventaire) -> dict[str, int]:
    """Largeur en px déclarée pour les sélecteurs simples `.classe` et `#id` des feuilles de style."""
    largeurs: dict[str, int] = {}
    for f in _fichiers_code(inv, EXTENSIONS_CSS + (".html", ".htm", ".ejs")):
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", inv.lire(f)):
            px = re.search(r"(?<![-\w])(?:max-)?width\s*:\s*(\d+)px", m.group(2))
            if not px:
                continue
            for selecteur in m.group(1).split(","):
                dernier = selecteur.strip().split()[-1] if selecteur.strip() else ""
                for cle in re.findall(r"[.#][\w-]+$", dernier):
                    largeurs[cle] = int(px.group(1))
    return largeurs


def _images_du_dossier(inv: Inventaire, page: str, src: str) -> list[str]:
    """Images matricielles du dossier visé par un src dynamique (`/img/avatars/<%= a %>` -> img/avatars/*)."""
    m = re.match(rf"^([^<{{$'\"`+]*/){_MOTIF_DYNAMIQUE}", src)
    if not m:
        return []
    for essai in (m.group(1) + "x.png",):
        dossier = None
        for candidat in _chemins_possibles(page, essai):
            parent = str(PurePosixPath(candidat).parent)
            if any(a.startswith(parent + "/") for a in inv.assets):
                dossier = parent
                break
        if dossier:
            return sorted(a for a in inv.assets if str(PurePosixPath(a).parent) == dossier
                          and _ext(a) in IMAGES and _ext(a) != ".svg")
    return []


def _regle_image_surdimensionnee(inv: Inventaire, res: ResultatScan) -> None:
    largeurs_css = _largeurs_css(inv)
    examinees = 0
    for page in _gabarits(inv):
        for b in _balises(inv, page):
            if b.nom != "img":
                continue
            src = b.attrs.get("src", "")
            cible = _resoudre(inv, page, src)
            groupe = [] if cible else _images_du_dossier(inv, page, src)
            if groupe:  # src dynamique : on retient la plus large des images du dossier
                cible = max(groupe, key=lambda f: ((_info_image(inv, f) or _InfoImage("", 0, 0, "")).largeur or 0))
            if not cible or _ext(cible) == ".svg":
                continue
            info = _info_image(inv, cible)
            if info is None or not info.largeur:
                continue
            examinees += 1
            affichee = None
            if b.attrs.get("width", "").isdigit():
                affichee = int(b.attrs["width"])
            else:
                cles = [f".{c}" for c in b.attrs.get("class", "").split()] + (
                    [f"#{b.attrs['id']}"] if b.attrs.get("id") else []
                )
                connues = [largeurs_css[c] for c in cles if c in largeurs_css]
                affichee = min(connues) if connues else None
            if not affichee or info.largeur <= 2 * affichee or info.largeur - affichee < 200:
                continue
            taille = max(inv.taille(f) for f in (groupe or [cible]))
            quoi = (f"{len(groupe)} images de {PurePosixPath(cible).parent}/ (chemin dynamique), jusqu'à "
                    if groupe else f"{cible} : ")
            res.candidats.append(_candidat(
                "green.image-surdimensionnee", "Images bien plus grandes que leur taille d'affichage",
                page, b.ligne, _texte_ligne(inv.lire(page), b.ligne),
                f"{quoi}{info.largeur} px de large pour {affichee} px affichés (jusqu'à {_taille_lisible(taille)})",
                "majeure" if taille > 200 * Ko else "mineure",
                f"Redimensionner l'image à {affichee * 2} px de large au plus (×2 pour les écrans haute densité) "
                "et proposer plusieurs tailles avec `srcset`/`sizes`.",
                "RGESN 6.4", certain=True,
            ))
    res.verifications.append(
        f"dimensions réelles et affichées des images ({examinees} balises `<img>` comparées à `width` ou au CSS)"
    )


# --- Règle 7 (partielle) : images et iframes sans chargement différé ---------------------------


def _regle_lazy(inv: Inventaire, res: ResultatScan) -> None:
    total = 0
    for page in _gabarits(inv):
        texte = inv.lire(page)
        images = [b for b in _balises(inv, page) if b.nom in ("img", "iframe")]
        total += len(images)
        for rang, b in enumerate(images):
            if "loading" in b.attrs or b.attrs.get("src", "").startswith("data:"):
                continue
            if b.nom == "img" and rang == 0:
                continue  # la première image est souvent visible sans défiler : pas de lazy loading
            locale = _resoudre(inv, page, b.attrs.get("src", "")) if b.nom == "img" else None
            if locale and inv.taille(locale) < 10 * Ko:
                continue  # petite image (pictogramme, SVG) : le gain serait négligeable
            res.candidats.append(_candidat(
                "green.lazy-loading", "Images et iframes chargées même si elles ne sont pas affichées",
                page, b.ligne, _texte_ligne(texte, b.ligne),
                f"`<{b.nom}>` sans `loading=\"lazy\"`",
                "mineure",
                "Ajouter `loading=\"lazy\"` (et `width`/`height` pour éviter les décalages) aux images et "
                "iframes situées sous la ligne de flottaison : elles ne seront téléchargées que si l'utilisateur "
                "défile jusqu'à elles.",
                "RGESN 6.5", certain=True,
            ))
    res.verifications.append(f"chargement différé : {total} balises `<img>`/`<iframe>` dans les gabarits")


# --- Règle 2 : dépendances inutilisées ou lourdes ---------------------------------------------

# Bibliothèque lourde -> (poids indicatif, motif d'usage dans le JS, alternative).
DEPENDANCES_LOURDES: dict[str, tuple[str, str, str]] = {
    "moment": ("~290 Ko (~70 Ko gzip avec les locales)", r"\bmoment\s*[(.]",
               "`Intl.DateTimeFormat` / `Date` natifs, ou `dayjs` (2 Ko)"),
    "moment-timezone": ("~900 Ko avec les données de fuseaux", r"\bmoment\s*[(.]", "`Intl.DateTimeFormat` avec `timeZone`"),
    "lodash": ("~530 Ko (~70 Ko minifié)", r"(?<![\w$])_\.\w+\s*\(",
               "méthodes natives (`Array.prototype.*`, `Object.entries`, `structuredClone`) ou imports ciblés `lodash/xxx`"),
    "underscore": ("~60 Ko", r"(?<![\w$])_\.\w+\s*\(", "méthodes natives `Array.prototype.*`"),
    "jquery": ("~280 Ko (~90 Ko minifié)", r"(?<![\w$])(?:\$|jQuery)\s*[(.]",
               "`document.querySelector`, `classList`, `addEventListener` et `fetch`"),
    "axios": ("~60 Ko", r"\baxios(?:\.\w+)?\s*\(", "`fetch` natif"),
    "request": ("~200 Ko avec ses dépendances, abandonnée depuis 2020", r"\brequest(?:\.\w+)?\s*\(", "`fetch` natif (Node 18+)"),
    "bluebird": ("~80 Ko", r"\bPromise\.\w+\s*\(", "`Promise` native"),
    "core-js": ("~200 Ko selon les polyfills", r"core-js", "cibler les navigateurs récents (browserslist) et ne garder que les polyfills nécessaires"),
}
MOTIF_SCRIPT_LOURD = re.compile(
    r"(?:^|/)(jquery|moment|lodash|underscore|axios)(?:[-.@][\w.-]*)?(?:\.min)?\.js$", re.IGNORECASE
)
# Paquets npm qu'on n'importe pas dans le code : outils, types, pilotes chargés par un ORM, plugins de config.
NPM_IMPLICITES = re.compile(
    r"^(@types/|@babel/|babel-|eslint|@eslint/|prettier|typescript$|ts-node|nodemon|jest|mocha|chai|vitest|"
    r"webpack|vite$|@vitejs/|rollup|parcel|postcss|autoprefixer|tailwindcss|sass$|less$|husky|lint-staged|"
    r"concurrently|cross-env|dotenv-cli|npm-run-all|rimraf|pm2|"
    r"sqlite3$|pg$|pg-hstore$|mysql2$|mariadb$|tedious$|oracledb$)"
)
# Nom PyPI -> nom importé (None : outil lancé en ligne de commande, jamais importé).
PYPI_IMPORTS: dict[str, str | None] = {
    "python-dotenv": "dotenv", "beautifulsoup4": "bs4", "pyyaml": "yaml", "pillow": "PIL",
    "scikit-learn": "sklearn", "opencv-python": "cv2", "opencv-python-headless": "cv2",
    "psycopg2-binary": "psycopg2", "python-jose": "jose", "pyjwt": "jwt", "attrs": "attr",
    "protobuf": "google.protobuf", "flask-cors": "flask_cors", "flask-sqlalchemy": "flask_sqlalchemy",
    "flask-login": "flask_login", "flask-wtf": "flask_wtf", "python-dateutil": "dateutil",
    "pymongo": "pymongo", "mysqlclient": "MySQLdb", "google-generativeai": "google.generativeai",
    "google-api-python-client": "googleapiclient", "google-auth": "google.auth",
    "google-auth-oauthlib": "google_auth_oauthlib", "google-cloud-storage": "google.cloud",
    "pydantic-settings": "pydantic_settings", "sqlalchemy": "sqlalchemy", "msgpack-python": "msgpack",
    "google-auth-httplib2": None, "httplib2": None, "email-validator": None, "uvloop": None,
    "gunicorn": None, "uvicorn": None, "pip": None, "setuptools": None, "wheel": None, "pytest": None,
    "black": None, "flake8": None, "ruff": None, "mypy": None, "python-multipart": None, "psycopg2": "psycopg2",
}


def _ligne_dans_manifeste(texte: str, nom: str) -> int | None:
    m = re.search(rf"^\s*[\"']?{re.escape(nom)}[\"']?\s*[:=<>~!\[]", texte, re.MULTILINE | re.IGNORECASE)
    if m is None:
        m = re.search(rf"^\s*{re.escape(nom)}\s*$", texte, re.MULTILINE | re.IGNORECASE)
    return _ligne_de(texte, m.start()) if m else None


def _usages_js(inv: Inventaire, motif: str) -> list[tuple[str, int, str]]:
    """Occurrences du motif dans le code JS (fichiers texte, hors tests) : (fichier, ligne, texte)."""
    trouves = []
    expression = re.compile(motif)
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in expression.finditer(texte):
            ligne = _ligne_de(texte, m.start())
            trouves.append((f, ligne, _texte_ligne(texte, ligne)))
    return trouves


def _regle_dependances(inv: Inventaire, res: ResultatScan) -> None:
    code = {f: inv.lire(f) for f in inv.fichiers if not f.endswith(("package.json", "package-lock.json", "yarn.lock"))
            and not f.lower().endswith(".md") and not PurePosixPath(f).name.startswith("requirements")}
    nb = 0
    for manifeste, contenu in sorted(inv.manifestes.items()):
        nom_fichier = PurePosixPath(manifeste).name
        if _hors_production(manifeste):
            continue
        if nom_fichier == "package.json":
            nb += _dependances_npm(inv, res, manifeste, contenu, code)
        elif nom_fichier.startswith("requirements") and nom_fichier.endswith(".txt"):
            nb += _dependances_pypi(res, manifeste, contenu, code)
    res.verifications.append(f"dépendances déclarées : {nb} paquets comparés à leurs imports réels")
    if any(PurePosixPath(m).name in ("pyproject.toml", "Pipfile", "composer.json", "Gemfile", "go.mod")
           for m in inv.manifestes):
        _noter_limite(res, "dépendances : seuls package.json et requirements*.txt sont analysés")


def _dependances_npm(inv: Inventaire, res: ResultatScan, manifeste: str, contenu: str, code: dict[str, str]) -> int:
    try:
        donnees = json.loads(contenu)
    except ValueError:
        _noter_limite(res, f"{manifeste} : JSON invalide, dépendances non analysées")
        return 0
    deps = donnees.get("dependencies") or {}
    scripts = " ".join(str(v) for v in (donnees.get("scripts") or {}).values())
    for nom in sorted(deps):
        ligne = _ligne_dans_manifeste(contenu, nom)
        extrait = _texte_ligne(contenu, ligne) if ligne else f'"{nom}"'
        cite = re.compile(rf"['\"`/]{re.escape(nom)}(?:['\"`/@]|$)", re.MULTILINE)
        utilise = re.search(rf"(?<![\w-]){re.escape(nom)}(?![\w-])", scripts) or any(
            cite.search(t) for t in code.values()
        )
        lourde = DEPENDANCES_LOURDES.get(nom)
        if not utilise:
            if NPM_IMPLICITES.match(nom):
                continue
            res.candidats.append(_candidat(
                "green.dependance-inutilisee", "Dépendances déclarées mais jamais importées",
                manifeste, ligne, extrait, f"`{nom}` n'est importé dans aucun fichier du dépôt",
                "majeure" if lourde else "mineure",
                f"Retirer `{nom}` de `dependencies` (`npm uninstall {nom}`) : il alourdit l'installation, "
                "les images Docker et, côté navigateur, potentiellement le bundle.",
                "RGESN 6.5", certain=True,
            ))
            continue
        if lourde:
            _signaler_lourde(inv, res, nom, manifeste, ligne, extrait)
    return len(deps)


def _signaler_lourde(inv: Inventaire, res: ResultatScan, nom: str, fichier: str, ligne: int | None,
                     extrait: str, precision: str = "") -> None:
    poids, motif, alternative = DEPENDANCES_LOURDES[nom]
    usages = _usages_js(inv, motif)
    if len(usages) > 10:
        return  # bibliothèque réellement utilisée partout : la remplacer est un chantier, pas un constat
    exemples = ", ".join(f"{f}:{l}" for f, l, _ in usages[:3])
    indice = f"`{nom}` {poids}{precision}, {len(usages)} usage(s) trouvé(s)" + (f" : {exemples}" if exemples else "")
    res.candidats.append(_candidat(
        "green.dependance-lourde", "Bibliothèques lourdes pour quelques usages",
        fichier, ligne, extrait, indice,
        "majeure" if len(usages) <= 3 else "mineure",
        f"Remplacer `{nom}` par {alternative}.",
        "RGESN 3.1",
    ))


def _dependances_pypi(res: ResultatScan, manifeste: str, contenu: str, code: dict[str, str]) -> int:
    nb = 0
    python = "\n".join(t for f, t in code.items() if f.endswith(".py"))
    autres = "\n".join(t for f, t in code.items() if not f.endswith(".py"))
    for ligne_num, ligne in enumerate(contenu.splitlines(), 1):
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)", ligne)
        if not m or ligne.strip().startswith(("#", "-")):
            continue
        nb += 1
        nom = m.group(1)
        module = PYPI_IMPORTS.get(nom.lower(), nom.lower().replace("-", "_"))
        if module is None:
            continue
        racine_module = re.escape(module.split(".")[0])
        if re.search(rf"^\s*(?:from|import)\s+{racine_module}\b", python, re.MULTILINE | re.IGNORECASE):
            continue
        if re.search(rf"(?<![\w-]){re.escape(nom)}(?![\w-])", autres, re.IGNORECASE):
            continue  # cité dans un Dockerfile, un Procfile, une config…
        res.candidats.append(_candidat(
            "green.dependance-inutilisee", "Dépendances déclarées mais jamais importées",
            manifeste, ligne_num, ligne, f"aucun `import {module}` trouvé dans le code Python",
            "mineure",
            f"Retirer `{nom}` de {PurePosixPath(manifeste).name} s'il n'est pas chargé indirectement "
            "(plugin, pilote de base de données).",
            "RGESN 6.5",
        ))
    return nb


def _regle_scripts_lourds(inv: Inventaire, res: ResultatScan) -> None:
    """Bibliothèques lourdes chargées par une balise `<script>` (CDN ou copie locale)."""
    for page in _gabarits(inv):
        texte = inv.lire(page)
        for b in _balises(inv, page):
            src = b.attrs.get("src", "")
            m = MOTIF_SCRIPT_LOURD.search(re.split(r"[?#]", src)[0]) if b.nom == "script" and src else None
            if not m:
                continue
            nom = m.group(1).lower()
            precision = "" if ".min." in src.lower() else ", version non minifiée"
            if _est_externe(src):
                precision += f", chargée depuis {_domaine(src)}"
            _signaler_lourde(inv, res, nom, page, b.ligne, _texte_ligne(texte, b.ligne), precision)
    _font_awesome(inv, res)
    res.verifications.append(
        "bibliothèques lourdes chargées par `<script>` ou `<link>` (jQuery, moment, lodash, underscore, axios, Font Awesome)"
    )


def _font_awesome(inv: Inventaire, res: ResultatScan) -> None:
    """Feuille Font Awesome complète (CSS + polices de plusieurs centaines de Ko) pour quelques icônes."""
    icones: set[str] = set()
    for f in _fichiers_code(inv, EXTENSIONS_GABARITS + EXTENSIONS_JS):
        icones |= set(re.findall(r"\bfa-(?!solid|regular|brands|light|thin|duotone|lg|xs|sm|xl|\dx|fw|spin|pulse)[a-z0-9-]+", inv.lire(f)))
    for page in _gabarits(inv):
        texte = inv.lire(page)
        for b in _balises(inv, page):
            href = b.attrs.get("href", "") if b.nom == "link" else ""
            if not re.search(r"font-?awesome.*?/(?:all|fontawesome)(?:\.min)?\.css|font-awesome(?:\.min)?\.css", href, re.IGNORECASE):
                continue
            if len(icones) > 15:
                continue
            minifie = "" if ".min." in href else ", version non minifiée"
            res.candidats.append(_candidat(
                "green.dependance-lourde", "Bibliothèques lourdes pour quelques usages",
                page, b.ligne, _texte_ligne(texte, b.ligne),
                f"Font Awesome complet (~100 Ko de CSS + ~300 Ko de polices){minifie} pour {len(icones)} icône(s) : "
                + ", ".join(sorted(icones)[:6]),
                "majeure" if len(icones) <= 5 else "mineure",
                "Remplacer la feuille complète par les quelques icônes utilisées en SVG inline (ou un sprite SVG) : "
                "quelques centaines d'octets au lieu de plusieurs centaines de Ko.",
                "RGESN 6.5",
            ))


# --- Règle 3 : compression et cache côté serveur ----------------------------------------------


def _regle_compression_cache(inv: Inventaire, res: ResultatScan) -> None:
    fichiers_js = _fichiers_code(inv, (".js", ".mjs", ".cjs", ".ts"))
    textes = {f: inv.lire(f) for f in fichiers_js}
    tout_js = "\n".join(textes.values())
    confs = [f for f in inv.fichiers if (f.endswith(".conf") or "nginx" in f.lower()) and not _hors_production(f)]
    nginx_gzip = any(re.search(r"^\s*(gzip|brotli)\s+on\s*;", inv.lire(f), re.MULTILINE) for f in confs)
    serveurs = 0

    # Express / Fastify sans compression.
    a_compression = re.search(r"['\"](compression|shrink-ray-current|@fastify/compress|fastify-compress)['\"]", tout_js)
    for f, texte in textes.items():
        for m in re.finditer(r"\b(express|fastify)\s*\(\s*(?:\{[^)]*\})?\s*\)", texte):
            serveurs += 1
            if a_compression or nginx_gzip:
                continue
            ligne = _ligne_de(texte, m.start())
            cadre = "Express" if m.group(1) == "express" else "Fastify"
            res.candidats.append(_candidat(
                "green.compression-absente", "Réponses du serveur envoyées sans compression",
                f, ligne, _texte_ligne(texte, ligne),
                f"serveur {cadre} sans middleware de compression ni `gzip on` nginx dans le dépôt",
                "majeure",
                "Activer la compression gzip ou brotli des réponses texte (HTML, CSS, JS, JSON) : "
                + ("`app.use(compression())` avec le paquet `compression`" if cadre == "Express"
                   else "plugin `@fastify/compress`")
                + ", ou au niveau du proxy (nginx `gzip on;`). Gain typique : 60 à 80 % sur le texte.",
                "RGESN 6.3",
            ))

    # Flask sans Flask-Compress.
    for f in _fichiers_code(inv, (".py",)):
        texte = inv.lire(f)
        m = re.search(r"\bFlask\s*\(\s*__name__", texte)
        if not m:
            continue
        serveurs += 1
        if re.search(r"\bCompress\s*\(|flask_compress", texte) or nginx_gzip:
            continue
        ligne = _ligne_de(texte, m.start())
        res.candidats.append(_candidat(
            "green.compression-absente", "Réponses du serveur envoyées sans compression",
            f, ligne, _texte_ligne(texte, ligne), "application Flask sans Flask-Compress ni `gzip on` nginx",
            "mineure",
            "Activer la compression des réponses (`Compress(app)` avec Flask-Compress) ou la confier au proxy "
            "(nginx `gzip on;`).",
            "RGESN 6.3",
        ))

    # nginx sans gzip.
    for f in confs:
        texte = inv.lire(f)
        m = re.search(r"^\s*server\s*\{", texte, re.MULTILINE)
        if not m:
            continue
        serveurs += 1
        if re.search(r"^\s*(gzip|brotli)\s+on\s*;", texte, re.MULTILINE):
            continue
        ligne = _ligne_de(texte, m.start())
        res.candidats.append(_candidat(
            "green.compression-absente", "Réponses du serveur envoyées sans compression",
            f, ligne, _texte_ligne(texte, ligne), "bloc `server` nginx sans `gzip on;` ni `brotli on;`",
            "majeure",
            "Ajouter `gzip on; gzip_types text/css application/javascript application/json image/svg+xml;` "
            "(ou brotli) dans la configuration nginx.",
            "RGESN 6.3",
        ))

    # Fichiers statiques servis sans durée de cache.
    for f, texte in textes.items():
        for m in re.finditer(r"\bexpress\.static\s*\(", texte):
            args = _arguments(texte, m.end() - 1)
            if len(args) > 1 and re.search(r"maxAge|setHeaders|immutable|cacheControl", " ".join(args[1:])):
                continue
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.cache-absent", "Ressources statiques servies sans politique de cache",
                f, ligne, _texte_ligne(texte, ligne), "`express.static` sans option `maxAge`",
                "mineure",
                "Donner une durée de cache aux fichiers statiques : `express.static('public', { maxAge: '7d' })`, "
                "et `immutable` avec un an de cache pour les fichiers dont le nom contient une empreinte.",
                "RGESN 6.2",
            ))
        for m in re.finditer(r"no-store", texte):
            appels = list(re.finditer(r"\b(?:app|router)\.(\w+)\s*\(", texte[:m.start()]))
            if not appels or appels[-1].group(1) != "use":
                continue  # no-store ciblé sur une route (données sensibles) : légitime
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.cache-absent", "Ressources statiques servies sans politique de cache",
                f, ligne, _texte_ligne(texte, ligne), "`Cache-Control: no-store` appliqué à toutes les réponses",
                "majeure",
                "Réserver `no-store` aux réponses sensibles (données personnelles) et laisser les ressources "
                "statiques et les données publiques en cache (`max-age`, `ETag`).",
                "RGESN 6.2",
            ))

    if serveurs:
        res.verifications.append(f"compression et cache côté serveur : {serveurs} serveur(s) Express, Fastify, Flask ou nginx")
    else:
        res.verifications.append("compression et cache : aucun serveur trouvé dans le dépôt")
        _noter_limite(res, "aucun serveur dans le dépôt : compression et cache HTTP relèvent de l'hébergeur, non vérifiables")


# --- Règle 4 : polling et requêtes à chaque frappe --------------------------------------------


def _regle_polling(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in re.finditer(r"\bsetInterval\s*\(", texte):
            nb += 1
            args = _arguments(texte, m.end() - 1)
            if not args:
                continue
            corps = _corps_rappel(texte, args[0])
            if not corps or not _fait_une_requete(texte, corps):
                continue
            delai = _delai_ms(texte, args[1]) if len(args) > 1 else 0
            if delai is None:
                severite, texte_delai = "majeure", f"intervalle `{args[1][:40]}`"
            else:
                severite = "critique" if delai <= 2000 else "majeure" if delai < 10000 else "mineure"
                texte_delai = f"toutes les {delai / 1000:g} s"
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.polling", "Interrogation périodique du serveur (polling)",
                f, ligne, _texte_ligne(texte, ligne),
                f"requête réseau répétée {texte_delai}, même quand rien n'a changé",
                severite,
                "Rafraîchir à la demande, ou faire pousser les changements par le serveur (SSE, WebSocket). "
                "À défaut, espacer l'intervalle (60 s ou plus) et suspendre le polling quand l'onglet est caché "
                "(`document.visibilityState`).",
                "GreenIT 115 BP",
            ))
    res.verifications.append(f"polling : {nb} appel(s) à `setInterval` examiné(s) (requête réseau dans le rappel ?)")


_MOTIF_SAISIE = re.compile(
    r"addEventListener\s*\(\s*['\"](?:input|keyup|keydown|keypress)['\"]\s*,"
    r"|\.on\s*\(\s*['\"](?:input|keyup|keydown|keypress)['\"]\s*,"
    r"|\.(?:keyup|keydown|keypress)\s*\("
    r"|\bon(?:input|keyup|keydown|keypress)\s*=\s*"
    r"|\bon(?:Change|Input|KeyUp|KeyDown)\s*=\s*\{",
)


def _regle_requete_saisie(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in _MOTIF_SAISIE.finditer(texte):
            nb += 1
            corps = _rappel_evenement(texte, m)
            if not corps or MOTIF_TEMPORISATION.search(corps) or not _fait_une_requete(texte, corps):
                continue
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.requete-saisie", "Requête serveur envoyée à chaque frappe au clavier",
                f, ligne, _texte_ligne(texte, ligne),
                "le gestionnaire de saisie envoie une requête sans debounce ni longueur minimale",
                "majeure",
                "Temporiser la saisie (debounce de 300 ms : `clearTimeout(t); t = setTimeout(rechercher, 300)`), "
                "n'interroger le serveur qu'à partir de 3 caractères, et mettre en cache les réponses déjà obtenues.",
                "RGESN 4.9",
            ))
    res.verifications.append(f"requêtes pendant la saisie : {nb} écouteurs `input`/`keyup`/`onChange` examinés")


def _rappel_evenement(texte: str, m: re.Match) -> str:
    """Code du gestionnaire d'un écouteur d'événement trouvé par `_MOTIF_SAISIE` (ou équivalent)."""
    fin = m.end()
    if texte[fin - 1] == "{":  # JSX : onChange={...}
        ferme = _apparier(texte, fin - 1)
        valeur = texte[fin:ferme] if ferme != -1 else ""
        return _corps_rappel(texte, valeur) or valeur
    if texte[fin - 1] == "(":  # $(x).keyup(handler)
        args = _arguments(texte, fin - 1)
        return _corps_rappel(texte, args[0]) if args else ""
    if texte[fin - 1] == ",":  # addEventListener('input', handler)
        paren = texte.rfind("(", 0, fin)
        args = _arguments(texte, paren)
        return _corps_rappel(texte, args[1]) if len(args) > 1 else ""
    # Attribut HTML ou propriété : oninput="chercher()" / el.oninput = function () {...}
    reste = texte[fin:fin + 400]
    attribut = re.match(r"\s*[\"']([^\"']*)[\"']", reste)
    if attribut:
        appel = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\(", attribut.group(1))
        return _corps_fonction(texte, appel.group(1)) if appel else attribut.group(1)
    rappel = re.match(r"\s*([^;\n]+)", reste)
    valeur = rappel.group(1) if rappel else ""
    if valeur.rstrip().endswith("{"):
        ouvrant = fin + reste.index("{")
        ferme = _apparier(texte, ouvrant)
        return texte[ouvrant:ferme] if ferme != -1 else ""
    return _corps_rappel(texte, valeur)


# --- Règle 5 : requêtes dans une boucle, lectures sans limite ---------------------------------

_MOTIF_BOUCLE_JS = re.compile(r"\b(?:for|while)\s*\(|\.(?:forEach|map|flatMap)\s*\(")
_MOTIF_BOUCLE_PY = re.compile(r"^[ \t]*(?:async\s+)?for\s+.+\s+in\s+.+:\s*$", re.MULTILINE)
_MOTIF_REQUETE_PY = re.compile(
    r"\.execute\s*\(|\.query\s*\(|\.objects\.(?:get|filter|all|create)\s*\(|\brequests\.\w+\s*\(|\bhttpx\.\w+\s*\("
    r"|\bsession\.(?:get|post|query)\s*\(|\burlopen\s*\("
)


def _regle_requete_boucle(inv: Inventaire, res: ResultatScan) -> None:
    motif_js = re.compile(MOTIF_REQUETE.pattern + "|" + MOTIF_REQUETE_BASE.pattern)
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS + (".py",)):
        texte = inv.lire(f)
        trouves: dict[int, int] = {}  # position de la requête -> position de la boucle la plus interne
        if f.endswith(".py"):
            for m in _MOTIF_BOUCLE_PY.finditer(texte):
                nb += 1
                corps = _bloc_python(texte, m.start())
                r = _MOTIF_REQUETE_PY.search(corps)
                if r:
                    trouves[texte.find(corps) + r.start()] = m.start()
        else:
            for m in _MOTIF_BOUCLE_JS.finditer(texte):
                nb += 1
                corps, debut = _corps_boucle(texte, m)
                corps = _sans_gestionnaires(corps)
                r = motif_js.search(corps) if corps else None
                if r:
                    trouves[debut + r.start()] = max(trouves.get(debut + r.start(), -1), m.start())
                    continue
                appel = _appel_qui_requete(texte, corps, motif_js) if corps else None
                if appel:
                    pos = texte.find(appel[0] + "(", debut) if debut else -1
                    cle = pos if pos != -1 else m.start()
                    trouves[cle] = max(trouves.get(cle, -1), m.start())
        for pos_requete, pos_boucle in sorted(set((p, b) for p, b in trouves.items())):
            ligne = _ligne_de(texte, pos_boucle)
            ligne_req = _ligne_de(texte, pos_requete)
            res.candidats.append(_candidat(
                "green.requete-boucle", "Requêtes réseau ou base de données dans une boucle (N+1)",
                f, ligne, _texte_ligne(texte, ligne),
                f"requête (directe ou via une fonction appelée) ligne {ligne_req} : "
                f"`{_texte_ligne(texte, ligne_req).strip()[:120]}`",
                "majeure",
                "Grouper les appels : une seule requête avec `WHERE id IN (...)` ou une jointure, un point d'API "
                "qui renvoie la liste entière, ou `Promise.all` sur un lot borné si l'API ne permet pas mieux. "
                "Mettre en cache les résultats qui se répètent (géocodage d'une même adresse, par exemple).",
                "GreenIT 115 BP",
            ))
    res.verifications.append(f"requêtes dans une boucle : {nb} boucles examinées (JS, Python)")


def _sans_gestionnaires(corps: str) -> str:
    """Retire les gestionnaires d'événements (exécutés plus tard, au clic) du corps d'une boucle."""
    for m in reversed(list(re.finditer(r"addEventListener\s*\(|\.on\w+\s*\(\s*['\"]|\.on\w+\s*=", corps))):
        if corps[m.end() - 1] == "=":
            fin = corps.find(";", m.end())
            corps = corps[:m.start()] + (corps[fin + 1:] if fin != -1 else "")
            continue
        paren = corps.rfind("(", m.start(), m.end())
        fin = _apparier(corps, paren)
        corps = corps[:m.start()] + (corps[fin + 1:] if fin != -1 else "")
    return corps


def _appel_qui_requete(texte: str, corps: str, motif: re.Pattern) -> tuple[str, str] | None:
    """Première fonction appelée dans `corps` (2 niveaux) qui envoie une requête : (nom, corps de la fonction)."""
    for nom in dict.fromkeys(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", corps)):
        if nom in MOTS_CLES_JS:
            continue
        sous = _corps_fonction(texte, nom)
        if sous and _fait_une_requete(texte, sous, 1, motif):
            return nom, sous
    return None


def _corps_boucle(texte: str, m: re.Match) -> tuple[str, int]:
    """Corps d'une boucle JS et sa position : bloc `{...}` qui suit `for(...)`, ou arguments de `.map(...)`."""
    paren = m.end() - 1
    fin_paren = _apparier(texte, paren)
    if fin_paren == -1:
        return "", 0
    if m.group(0).startswith("."):  # .forEach(...) / .map(...) : le rappel est dans les parenthèses
        return texte[paren:fin_paren], paren
    suite = re.match(r"\s*\{", texte[fin_paren + 1:fin_paren + 50])
    if not suite:
        fin_ligne = texte.find("\n", fin_paren)
        return texte[fin_paren:fin_ligne if fin_ligne != -1 else len(texte)], fin_paren
    ouvrant = fin_paren + 1 + suite.end() - 1
    fermant = _apparier(texte, ouvrant)
    return (texte[ouvrant:fermant], ouvrant) if fermant != -1 else ("", 0)


def _regle_select_sans_limite(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_SQL_HOTES):
        texte = inv.lire(f)
        for m in re.finditer(r"SELECT\s+(?:\w+\.)?\*[^;]{0,200}?\bFROM\s+[\w.\"`\[\]]+", texte, re.IGNORECASE):
            nb += 1
            fin_instr = re.search(r";|\bfunction\b|=>|\n\s*\n|\)\s*\.(?:all|get|run)\b", texte[m.end():m.end() + 400])
            suite = texte[m.end():m.end() + (fin_instr.start() if fin_instr else 400)]
            if re.search(r"\b(LIMIT|TOP|FETCH\s+FIRST|OFFSET)\b", suite, re.IGNORECASE):
                continue
            if re.search(r"WHERE\s+[\w.]*\b(?:id|email|uuid|slug|token|login|username)\s*=", suite, re.IGNORECASE):
                continue  # une seule ligne lue par une clé unique : enjeu négligeable
            ligne = _ligne_de(texte, m.start())
            sans_where = not re.search(r"\bWHERE\b", suite, re.IGNORECASE)
            res.candidats.append(_candidat(
                "green.select-sans-limite", "Lectures en base sans sélection de colonnes ni limite",
                f, ligne, _texte_ligne(texte, ligne),
                "table lue en entier, toutes colonnes, sans LIMIT" if sans_where
                else "toutes les colonnes lues, sans LIMIT",
                "majeure" if sans_where else "mineure",
                "Ne sélectionner que les colonnes affichées (`SELECT id, nom ...`) et paginer les listes "
                "(`LIMIT 20 OFFSET ...` ou pagination par curseur).",
                "GreenIT 115 BP",
            ))
        for m in re.finditer(r"\.(findAll|findMany)\s*\(\s*\)|\.objects\.all\s*\(\s*\)|\.find\s*\(\s*\{\s*\}\s*\)", texte):
            nb += 1
            ligne = _ligne_de(texte, m.start())
            contexte = "\n".join(texte.splitlines()[ligne - 1:ligne + 2])
            if re.search(r"\blimit\b|\.slice\s*\(|\[:\d+\]|paginat", contexte, re.IGNORECASE):
                continue
            res.candidats.append(_candidat(
                "green.select-sans-limite", "Lectures en base sans sélection de colonnes ni limite",
                f, ligne, _texte_ligne(texte, ligne), "toute la collection chargée par l'ORM, sans limite",
                "mineure",
                "Paginer la requête (`limit`/`offset`, `take`/`skip`, `[:20]`) et ne charger que les champs utiles.",
                "GreenIT 115 BP",
            ))
    res.verifications.append(f"lectures en base sans limite : {nb} requêtes `SELECT *` ou ORM sans filtre examinées")


# --- Règle 6 : polices, scripts tiers, scripts bloquants --------------------------------------


def _regle_polices(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_GABARITS + EXTENSIONS_CSS):
        texte = inv.lire(f)
        for m in re.finditer(r"fonts\.googleapis\.com/css2?\?[^\"')\s>]+", texte):
            nb += 1
            url = m.group(0).replace("&amp;", "&")
            familles, graisses = _familles_google(url)
            if len(familles) <= 2 and graisses <= 4:
                continue
            ligne = _ligne_de(texte, m.start())
            swap = "" if "display=swap" in url else ", sans `display=swap`"
            detail_graisses = f"{graisses} graisses demandées"
            res.candidats.append(_candidat(
                "green.polices", "Trop de polices de caractères téléchargées",
                f, ligne, _texte_ligne(texte, ligne),
                f"{len(familles)} familles Google Fonts ({', '.join(familles)}), {detail_graisses}{swap}",
                "majeure" if len(familles) >= 4 else "mineure",
                "Se limiter à 1 ou 2 familles et aux graisses réellement utilisées (400 et 700 en général), "
                "préférer les polices système (`font-family: system-ui, sans-serif`) ou auto-héberger en WOFF2 "
                "avec `font-display: swap`.",
                "RGESN 4.8", certain=True,
            ))
    fichiers_police = [f for f in inv.assets if _ext(f) in POLICES and not _hors_production(f)]
    if len(fichiers_police) > 8:
        res.candidats.append(_candidat(
            "green.polices", "Trop de polices de caractères téléchargées",
            sorted(fichiers_police)[0], None, "", f"{len(fichiers_police)} fichiers de police dans le dépôt",
            "mineure", "Ne garder que les familles et graisses utilisées, en WOFF2.", "RGESN 4.8",
        ))
    res.verifications.append(f"polices : {nb} appels Google Fonts, {len(fichiers_police)} fichiers de police locaux")


def _familles_google(url: str) -> tuple[list[str], int]:
    """Familles et nombre de graisses demandées par une URL Google Fonts (API css et css2)."""
    familles, graisses = [], 0
    for valeur in re.findall(r"family=([^&]+)", url):
        for famille in valeur.split("|"):  # ancienne API : family=A:400,700|B
            nom, _, variantes = famille.partition(":")
            familles.append(nom.replace("+", " "))
            plage = re.search(r"(\d{3})\.\.(\d{3})", variantes)
            if plage:
                graisses += (int(plage.group(2)) - int(plage.group(1))) // 100 + 1
            else:
                graisses += max(1, len(re.findall(r"\d{3}", variantes)))
    return familles, graisses


# Domaine -> catégorie : traceur/publicité (impact fort, sans valeur pour l'utilisateur) ou widget.
SERVICES_TIERS: dict[str, str] = {
    "googletagmanager.com": "traceur", "google-analytics.com": "traceur", "doubleclick.net": "publicité",
    "googlesyndication.com": "publicité", "googleadservices.com": "publicité", "connect.facebook.net": "traceur",
    "facebook.com/tr": "traceur", "hotjar.com": "traceur", "clarity.ms": "traceur", "segment.com": "traceur",
    "segment.io": "traceur", "mixpanel.com": "traceur", "amplitude.com": "traceur", "fullstory.com": "traceur",
    "snap.licdn.com": "traceur", "analytics.tiktok.com": "traceur", "static.ads-twitter.com": "traceur",
    "matomo": "mesure d'audience", "plausible.io": "mesure d'audience",
    "intercom.io": "widget de discussion", "widget.intercom.io": "widget de discussion", "crisp.chat": "widget de discussion",
    "tawk.to": "widget de discussion", "zdassets.com": "widget de discussion", "hs-scripts.com": "widget marketing",
    "addthis.com": "widget social", "sharethis.com": "widget social", "platform.twitter.com": "widget social",
    "disqus.com": "widget de commentaires",
    "maps.googleapis.com": "carte", "maps.google.com": "carte", "google.com/maps": "carte",
    "api.mapbox.com": "carte", "tile.openstreetmap.org": "carte", "openstreetmap.org/export/embed": "carte",
    "unpkg.com/leaflet": "carte", "cdn.jsdelivr.net/npm/leaflet": "carte", "youtube.com/embed": "vidéo intégrée", "youtube-nocookie.com": "vidéo intégrée",
    "player.vimeo.com": "vidéo intégrée",
}


def _categorie_tiers(url: str) -> str | None:
    url = url.lower()
    for motif, categorie in SERVICES_TIERS.items():
        if motif in url:
            return categorie
    return None


def _signaler_tiers(res: ResultatScan, fichier: str, ligne: int, extrait: str, url: str, categorie: str) -> None:
    intrusif = categorie in ("traceur", "publicité")
    res.candidats.append(_candidat(
        "green.service-tiers", "Services tiers chargés sans action de l'utilisateur",
        fichier, ligne, extrait, f"service tiers ({categorie}) chargé dès l'ouverture de la page : {_domaine(url) or url[:80]}",
        "majeure" if intrusif else "mineure",
        "Supprimer les traceurs non indispensables. Pour une carte, une vidéo ou un widget : afficher une "
        "façade légère (image statique + bouton) et ne charger le service qu'au clic de l'utilisateur.",
        "RGESN 4.4",
    ))


def _regle_services_tiers(inv: Inventaire, res: ResultatScan) -> None:
    domaines: set[str] = set()
    for page in _gabarits(inv):
        texte = inv.lire(page)
        for b in _balises(inv, page):
            url = b.attrs.get("src", "") if b.nom in ("script", "iframe") else ""
            if not url or not _est_externe(url):
                continue
            domaines.add(_domaine(url))
            categorie = _categorie_tiers(url)
            if categorie:
                _signaler_tiers(res, page, b.ligne, _texte_ligne(texte, b.ligne), url, categorie)
    # Scripts injectés depuis le JavaScript : s.src = "https://…"
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in re.finditer(r"(?:\.src\s*=\s*|tileLayer\s*\(\s*)['\"`]((?:https?:)?//[^'\"`]+)", texte):
            categorie = _categorie_tiers(m.group(1))
            if not categorie:
                continue
            ligne = _ligne_de(texte, m.start())
            _signaler_tiers(res, f, ligne, _texte_ligne(texte, ligne), m.group(1), categorie)
    res.verifications.append(
        f"services tiers : scripts et iframes externes recensés ({len(domaines)} domaine(s) distinct(s))"
    )


def _regle_script_bloquant(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for page in _gabarits(inv):
        texte = inv.lire(page)
        for b in _balises(inv, page):
            if b.nom != "script" or not b.dans_head or not b.attrs.get("src"):
                continue
            nb += 1
            if "defer" in b.attrs or "async" in b.attrs or b.attrs.get("type") == "module":
                continue
            res.candidats.append(_candidat(
                "green.script-bloquant", "Scripts bloquants dans l'en-tête de la page",
                page, b.ligne, _texte_ligne(texte, b.ligne), "`<script src>` dans `<head>` sans `defer` ni `async`",
                "mineure",
                "Ajouter `defer` aux scripts de l'en-tête (ou les placer en fin de `<body>`) : la page s'affiche "
                "sans attendre leur téléchargement.",
                "GreenIT 115 BP", certain=True,
            ))
    res.verifications.append(f"scripts bloquants : {nb} `<script src>` dans `<head>` examinés")


# --- Règle 7 : lecture automatique, défilement infini, écouteurs coûteux ----------------------


def _regle_lecture_auto(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for page in _gabarits(inv):
        texte = inv.lire(page)
        for b in _balises(inv, page):
            if b.nom not in ("video", "audio"):
                continue
            nb += 1
            if "autoplay" not in b.attrs:
                continue
            fond = "muted" in b.attrs and "loop" in b.attrs
            res.candidats.append(_candidat(
                "green.lecture-auto", "Médias lus automatiquement",
                page, b.ligne, _texte_ligne(texte, b.ligne),
                f"`<{b.nom} autoplay>`" + (" (vidéo d'arrière-plan muette en boucle)" if fond else ""),
                "mineure" if fond else "majeure",
                "Retirer `autoplay` : afficher une image de prévisualisation (`poster`) et laisser l'utilisateur "
                "lancer la lecture, avec `preload=\"none\"`.",
                "RGESN 4.1", certain=True,
            ))
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in re.finditer(r"\bautoplay\s*[:=]\s*(?:true|\{)|\bautoPlay\b(?!\s*=\s*\{\s*false)", texte):
            ligne = _ligne_de(texte, m.start())
            if re.search(r"<(video|audio)\b", _texte_ligne(texte, ligne), re.IGNORECASE) and _ext(f) in EXTENSIONS_GABARITS:
                continue  # déjà traité par l'analyse des balises
            res.candidats.append(_candidat(
                "green.lecture-auto", "Médias lus automatiquement",
                f, ligne, _texte_ligne(texte, ligne), "lecture ou défilement automatique activé dans le code",
                "mineure",
                "Désactiver la lecture automatique (carrousel, vidéo) et laisser l'utilisateur la déclencher.",
                "RGESN 4.1",
            ))
    res.verifications.append(f"lecture automatique : {nb} balises `<video>`/`<audio>` et options `autoplay` du JS")


def _regle_defilement_infini(inv: Inventaire, res: ResultatScan) -> None:
    motif = re.compile(
        r"new\s+IntersectionObserver\s*\(|addEventListener\s*\(\s*['\"]scroll['\"]|\bonscroll\s*=|"
        r"useInfiniteQuery|InfiniteScroll|infinite-scroll"
    )
    suite_chargement = re.compile(
        r"page\s*(?:\+\+|\+=\s*1)|\+\+\s*page|loadMore|chargerPlus|chargerSuite|nextPage|fetchNextPage|offset\s*\+="
    )
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in motif.finditer(texte):
            nb += 1
            fenetre = texte[m.start():m.start() + 1500]
            if not (suite_chargement.search(fenetre) and (_fait_une_requete(texte, fenetre, 1) or "fetchNextPage" in fenetre)):
                continue
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.defilement-infini", "Défilement infini",
                f, ligne, _texte_ligne(texte, ligne), "chargement automatique de la page suivante au défilement",
                "majeure",
                "Remplacer le défilement infini par une pagination ou un bouton « Voir plus » : l'utilisateur "
                "ne charge que ce qu'il demande, et le service peut afficher une fin de liste.",
                "RGESN 4.2",
            ))
    res.verifications.append(f"défilement infini : {nb} observateurs ou écouteurs de défilement examinés")


def _regle_ecouteur_couteux(inv: Inventaire, res: ResultatScan) -> None:
    motif = re.compile(r"addEventListener\s*\(\s*['\"](scroll|resize|mousemove|touchmove)['\"]\s*,")
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in motif.finditer(texte):
            nb += 1
            appel = texte[m.start():m.start() + 600]
            corps = _rappel_evenement(texte, m)
            if MOTIF_TEMPORISATION.search(corps) or MOTIF_TEMPORISATION.search(appel[:200]) or len(corps.strip()) < 40:
                continue
            if "passive" in appel[:300] and len(corps) < 200:
                continue
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.ecouteur-couteux", "Écouteurs d'événements fréquents sans limitation",
                f, ligne, _texte_ligne(texte, ligne),
                f"écouteur `{m.group(1)}` exécuté des dizaines de fois par seconde, sans throttle ni requestAnimationFrame",
                "mineure",
                "Limiter la fréquence du traitement (`requestAnimationFrame`, throttle de 100 ms) ou utiliser "
                "`IntersectionObserver` / `ResizeObserver` à la place.",
                "GreenIT 115 BP",
            ))
    res.verifications.append(f"écouteurs scroll/resize/mousemove : {nb} examinés")


def _regle_capteurs(inv: Inventaire, res: ResultatScan) -> None:
    motif = re.compile(
        r"navigator\.geolocation\.(getCurrentPosition|watchPosition)|Notification\.requestPermission|"
        r"getUserMedia|['\"](devicemotion|deviceorientation)['\"]"
    )
    demarrage = re.compile(r"DOMContentLoaded|window\.onload|\bonload\s*=|useEffect|mounted\s*\(|ngOnInit|\$\(\s*document\s*\)\.ready")
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in motif.finditer(texte):
            nb += 1
            ligne = _ligne_de(texte, m.start())
            contenu = _texte_ligne(texte, ligne)
            au_chargement = (len(contenu) - len(contenu.lstrip()) == 0) or bool(
                demarrage.search("\n".join(texte.splitlines()[max(0, ligne - 7):ligne]))
            )
            continu = m.group(1) == "watchPosition"
            if not (au_chargement or continu):
                continue
            notification = "Notification" in m.group(0)
            res.candidats.append(_candidat(
                "green.capteurs", "Capteurs ou notifications sollicités sans action de l'utilisateur",
                f, ligne, contenu,
                ("suivi de position continu" if continu else "demande") + (" au chargement de la page" if au_chargement else ""),
                "majeure" if continu else "mineure",
                "Ne solliciter la géolocalisation, la caméra ou les notifications qu'après une action explicite "
                "de l'utilisateur, et préférer une position ponctuelle (`getCurrentPosition`) à un suivi continu.",
                "RGESN 4.13" if notification else "RGESN 6.6",
            ))
    res.verifications.append(f"capteurs et notifications : {nb} appels examinés")


def _regle_composant_masque(inv: Inventaire, res: ResultatScan) -> None:
    """Carte ou graphique initialisé dans un élément masqué par le CSS : tout est téléchargé pour rien."""
    motif = re.compile(
        r"(?:\bL\.map|new\s+google\.maps\.Map|new\s+mapboxgl\.Map|new\s+Chart|echarts\.init|new\s+ol\.Map)"
        r"\s*\(\s*(?:document\.getElementById\(\s*)?['\"]#?([\w-]+)['\"]"
    )
    masques = _selecteurs_masques(inv)
    if not masques:
        res.verifications.append("composants initialisés dans un élément masqué : aucun sélecteur `display: none` simple")
        return
    classes_par_id: dict[str, set[str]] = {}
    for page in _gabarits(inv):
        for b in _balises(inv, page):
            if b.attrs.get("id"):
                classes_par_id.setdefault(b.attrs["id"], set()).update(b.attrs.get("class", "").split())
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS):
        texte = inv.lire(f)
        for m in motif.finditer(texte):
            nb += 1
            ident = m.group(1)
            cles = {f"#{ident}"} | {f".{c}" for c in classes_par_id.get(ident, set())}
            cache = sorted(cles & masques)
            if not cache:
                continue
            ligne = _ligne_de(texte, m.start())
            res.candidats.append(_candidat(
                "green.composant-masque", "Carte ou graphique chargé dans un élément jamais affiché",
                f, ligne, _texte_ligne(texte, ligne),
                f"`#{ident}` est masqué par la règle CSS `{cache[0]} {{ display: none }}` : bibliothèque, tuiles "
                "et données sont téléchargées sans être vues",
                "majeure",
                "Ne charger la bibliothèque et n'initialiser le composant que sur les pages qui l'affichent, "
                "ou supprimer le composant s'il n'est plus utilisé.",
                "RGESN 6.5",
            ))
    res.verifications.append(f"composants initialisés dans un élément masqué : {nb} carte(s) ou graphique(s) examiné(s)")


def _selecteurs_masques(inv: Inventaire) -> set[str]:
    """Sélecteurs simples `.classe` / `#id` dont la règle CSS contient `display: none`."""
    masques: set[str] = set()
    for f in _fichiers_code(inv, EXTENSIONS_CSS):
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", inv.lire(f)):
            if not re.search(r"display\s*:\s*none", m.group(2)):
                continue
            for selecteur in m.group(1).split(","):
                selecteur = selecteur.strip()
                if re.fullmatch(r"[.#][\w-]+", selecteur):
                    masques.add(selecteur)
    return masques


def _regle_session_systematique(inv: Inventaire, res: ResultatScan) -> None:
    nb = 0
    for f in _fichiers_code(inv, (".js", ".mjs", ".cjs", ".ts")):
        texte = inv.lire(f)
        for m in re.finditer(r"saveUninitialized\s*:\s*true", texte):
            nb += 1
            ligne = _ligne_de(texte, m.start())
            resave = bool(re.search(r"resave\s*:\s*true", texte[max(0, m.start() - 300):m.start() + 300]))
            res.candidats.append(_candidat(
                "green.session-systematique", "Sessions créées et stockées pour chaque visiteur",
                f, ligne, _texte_ligne(texte, ligne),
                "`saveUninitialized: true` : une session est stockée pour chaque visite, même anonyme"
                + (" ; `resave: true` la réécrit à chaque requête" if resave else ""),
                "mineure",
                "Passer `saveUninitialized: false` (et `resave: false`) : une session n'est créée qu'à la "
                "connexion, ce qui évite de stocker et de réécrire des données inutiles à chaque requête.",
                "RGESN 7.2",
            ))
    res.verifications.append(f"sessions : {nb} configuration(s) `express-session` examinée(s)")


# --- Bonus : dossiers générés, poids des pages, appels aux modèles d'IA ------------------------


def _regle_dossiers_generes(inv: Inventaire, res: ResultatScan) -> None:
    for d in inv.dossiers_generes:
        nom = d.rstrip("/").split("/")[-1]
        if _hors_production(f"{d.rstrip('/')}/fichier") or _ignore_par_git(inv, d):
            continue  # fixture de test, ou ignoré par Git : présent en local seulement
        res.candidats.append(_candidat(
            "green.dossier-genere", "Dossiers générés versionnés dans le dépôt",
            d, None, "", f"`{d}` est présent et absent du .gitignore",
            "majeure" if nom == "node_modules" else "mineure",
            f"Retirer `{d}` du dépôt (`git rm -r --cached {d}`) et l'ajouter au `.gitignore` : il se régénère "
            "à l'installation ou à la compilation.",
            "GreenIT 115 BP", certain=True,
        ))
    res.verifications.append(f"dossiers générés : {len(inv.dossiers_generes)} trouvé(s)")


def _ignore_par_git(inv: Inventaire, dossier: str) -> bool:
    """Le dossier est-il couvert par un .gitignore situé dans l'un de ses dossiers parents ?"""
    chemin = PurePosixPath(dossier.rstrip("/"))
    for parent in [*reversed(chemin.parents)]:
        gitignore = ".gitignore" if str(parent) == "." else f"{parent}/.gitignore"
        if gitignore not in inv.fichiers:
            continue
        relatif = chemin.relative_to(parent).as_posix() if str(parent) != "." else chemin.as_posix()
        for motif in inv.lignes(gitignore):
            motif = motif.strip().rstrip("/")
            if not motif or motif.startswith(("#", "!")):
                continue
            ancre = motif.startswith("/")
            motif = motif.lstrip("/").removeprefix("**/")
            if motif == relatif or (not ancre and "/" not in motif and motif == chemin.name):
                return True
    return False


def _ressources_page(inv: Inventaire, page: str) -> tuple[set[str], set[str]]:
    """Ressources locales (chemins de l'inventaire) et URL externes chargées par une page."""
    locales: set[str] = set()
    externes: set[str] = set()
    for b in _balises(inv, page):
        urls = []
        if b.nom in ("img", "script", "iframe", "video", "audio", "source", "embed"):
            urls.append(b.attrs.get("src", ""))
            urls.append(b.attrs.get("poster", ""))
        elif b.nom == "link" and re.search(r"stylesheet|icon|preload", b.attrs.get("rel", "")):
            urls.append(b.attrs.get("href", ""))
        for url in filter(None, urls):
            if _est_externe(url):
                externes.add(url)
                continue
            cible = _resoudre(inv, page, url)
            if cible:
                locales.add(cible)
    for css in [c for c in locales if c.endswith(".css")]:
        for m in re.finditer(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", inv.lire(css)):
            if _est_externe(m.group(1)):
                externes.add(m.group(1))
            else:
                cible = _resoudre(inv, css, m.group(1))
                if cible:
                    locales.add(cible)
    return locales, externes


def _regle_poids_page(inv: Inventaire, res: ResultatScan) -> None:
    pages = _fichiers_code(inv, (".html", ".htm", ".ejs", ".hbs", ".njk", ".twig"))
    for page in pages:
        locales, externes = _ressources_page(inv, page)
        poids = inv.taille(page) + sum(inv.taille(f) for f in locales)
        requetes = 1 + len(locales) + len(externes)
        domaines = {_domaine(u) for u in externes}
        resume = (
            f"{page} : {_taille_lisible(poids)} de ressources locales, {requetes} requêtes "
            f"dont {len(externes)} externes ({len(domaines)} domaine(s), poids non mesuré)"
        )
        res.verifications.append(f"poids estimé de {resume}")
        if poids <= 1 * Mo and requetes <= 40:
            continue
        lourdes = sorted(locales, key=inv.taille, reverse=True)[:3]
        res.candidats.append(_candidat(
            "green.poids-page", "Pages au-delà du budget de poids ou de requêtes",
            page, None, "",
            f"{resume} ; plus lourdes : " + ", ".join(f"{f} ({_taille_lisible(inv.taille(f))})" for f in lourdes),
            "critique" if poids > 3 * Mo else "majeure" if poids > 1 * Mo else "mineure",
            "Fixer un budget par écran (par exemple 1 Mo et 40 requêtes, cf. EcoIndex) et le tenir : "
            "optimiser les images les plus lourdes, retirer les bibliothèques et services tiers non indispensables.",
            "RGESN 6.1", certain=True,
        ))


def _regle_appels_ia(inv: Inventaire, res: ResultatScan) -> None:
    motif = re.compile(
        r"\.chat\.completions\.create\s*\(|\.completions\.create\s*\(|\.messages\.create\s*\(|"
        r"\.generateContent\s*\(|\.generate_content\s*\(|\bollama\.(?:chat|generate)\s*\(|\bChatOpenAI\s*\("
    )
    limite_tokens = re.compile(r"max_tokens|maxTokens|max_output_tokens|maxOutputTokens|num_predict|max_completion_tokens")
    nb = 0
    for f in _fichiers_code(inv, EXTENSIONS_JS + (".py",)):
        texte = inv.lire(f)
        for m in motif.finditer(texte):
            nb += 1
            fin = _apparier(texte, m.end() - 1)
            appel = texte[m.start():fin if fin != -1 else m.end() + 800]
            sans_limite = not limite_tokens.search(appel)
            sans_cache = not re.search(r"cache", texte, re.IGNORECASE)
            if not (sans_limite or sans_cache):
                continue
            ligne = _ligne_de(texte, m.start())
            manques = [x for x, v in (("sans limite de tokens", sans_limite), ("sans cache des réponses", sans_cache)) if v]
            res.candidats.append(_candidat(
                "green.appel-ia", "Appels à un modèle d'IA sans maîtrise de leur coût",
                f, ligne, _texte_ligne(texte, ligne), "appel à un modèle de langage " + " et ".join(manques),
                "mineure",
                "Plafonner la réponse (`max_tokens`), mettre en cache les réponses aux questions identiques, "
                "choisir le plus petit modèle suffisant pour la tâche et informer l'utilisateur de l'impact "
                "de la fonctionnalité.",
                "RGESN 4.12",
            ))
    if nb:
        res.verifications.append(f"appels à des modèles d'IA : {nb} examinés (limite de tokens, cache)")


# --- Point d'entrée ----------------------------------------------------------------------------

Regle = Callable[[Inventaire, ResultatScan], None]

REGLES: list[tuple[str, Regle]] = [
    # 1. Images et médias
    ("green.image-lourde", _regle_image_lourde),
    ("green.format-image", _regle_format_media),
    ("green.image-surdimensionnee", _regle_image_surdimensionnee),
    # 2. Dépendances
    ("green.dependances", _regle_dependances),
    ("green.scripts-lourds", _regle_scripts_lourds),
    # 3. Compression et cache
    ("green.compression-cache", _regle_compression_cache),
    # 4. Requêtes répétées
    ("green.polling", _regle_polling),
    ("green.requete-saisie", _regle_requete_saisie),
    # 5. Requêtes en boucle, lectures sans limite
    ("green.requete-boucle", _regle_requete_boucle),
    ("green.select-sans-limite", _regle_select_sans_limite),
    # 6. Polices et scripts tiers
    ("green.polices", _regle_polices),
    ("green.service-tiers", _regle_services_tiers),
    ("green.script-bloquant", _regle_script_bloquant),
    # 7. Interface sobre
    ("green.lecture-auto", _regle_lecture_auto),
    ("green.defilement-infini", _regle_defilement_infini),
    ("green.lazy-loading", _regle_lazy),
    ("green.ecouteur-couteux", _regle_ecouteur_couteux),
    ("green.capteurs", _regle_capteurs),
    ("green.composant-masque", _regle_composant_masque),
    # Serveur
    ("green.session-systematique", _regle_session_systematique),
    # Bonus
    ("green.dossier-genere", _regle_dossiers_generes),
    ("green.poids-page", _regle_poids_page),
    ("green.appel-ia", _regle_appels_ia),
]


def trouver_candidats(inv: Inventaire) -> ResultatScan:
    """Déterministe, sans LLM, < 5 s. Ne lève jamais d'exception : une règle en erreur est notée dans
    `limites` et ses résultats partiels sont annulés."""
    res = ResultatScan(candidats=[], verifications=[], limites=[])
    _CACHE_BALISES.clear()
    for regle, fonction in REGLES:
        nb_candidats, nb_verifications = len(res.candidats), len(res.verifications)
        try:
            fonction(inv, res)
        except Exception as e:  # noqa: BLE001 : une règle ne doit jamais arrêter l'axe
            del res.candidats[nb_candidats:]
            del res.verifications[nb_verifications:]
            _noter_limite(res, f"règle {regle} : erreur interne ({type(e).__name__}), ignorée")
    _CACHE_BALISES.clear()
    _noter_limite(res, "analyse statique : poids réellement transférés (compression, cache) et EcoIndex non mesurés")
    return res


# --- Sous-agents enquêteurs : répartition des fichiers entre « front » et « back » -------------

DOSSIERS_FRONT = {
    "public", "static", "assets", "client", "frontend", "front", "www", "web", "views", "templates",
    "pages", "components", "layouts", "partials", "js", "css", "styles", "scss",
}
DOSSIERS_BACK = {
    "server", "serveur", "backend", "back", "api", "routes", "controllers", "models", "middleware",
    "middlewares", "db", "database", "services", "scripts", "migrations", "lib", "config",
}
EXTENSIONS_FRONT = EXTENSIONS_GABARITS + EXTENSIONS_CSS + (".htm", ".pug")
EXTENSIONS_BACK = (".py", ".rb", ".go", ".java", ".kt", ".cs", ".sql", ".conf", ".yml", ".yaml", ".toml")
NOMS_BACK = {"package.json", "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "Procfile"}
_MOTIF_SERVEUR = re.compile(r"\brequire\s*\(|\bmodule\.exports\b|\bprocess\.env\b|\.listen\s*\(|\bexpress\s*\(")
_MOTIF_NAVIGATEUR = re.compile(r"\bdocument\.|\bwindow\.|\blocalStorage\b|\bsessionStorage\b")


def _cote(inv: Inventaire, fichier: str, scripts_pages: set[str]) -> str | None:
    """"front", "back" ou None (fichier sans intérêt pour l'enquêteur green IT)."""
    chemin = PurePosixPath(fichier)
    ext = chemin.suffix.lower()
    dossiers = {p.lower() for p in chemin.parts[:-1]}
    if chemin.name in NOMS_BACK or chemin.name.startswith("requirements") or "nginx" in chemin.name:
        return "back"
    if ext == ".php":
        return "front" if re.search(r"<(?:html|body|div|img|script)\b", inv.lire(fichier), re.IGNORECASE) else "back"
    if ext in (".jsx", ".tsx", ".vue", ".svelte") or ext in EXTENSIONS_FRONT:
        return "front"
    if ext in EXTENSIONS_BACK:
        return "back"
    if ext not in (".js", ".mjs", ".cjs", ".ts"):
        return None
    if fichier in scripts_pages or (dossiers & DOSSIERS_FRONT and not dossiers & DOSSIERS_BACK):
        return "front"
    if dossiers & DOSSIERS_BACK:
        return "back"
    texte = inv.lire(fichier)
    if _MOTIF_SERVEUR.search(texte):
        return "back"
    return "front" if _MOTIF_NAVIGATEUR.search(texte) else "back"


def _repartition(inv: Inventaire) -> dict[str, list[str]]:
    """Fichiers texte du dépôt (hors tests et documentation) répartis entre « front » et « back »."""
    scripts_pages: set[str] = set()
    for page in _gabarits(inv):
        for b in _balises(inv, page):
            if b.nom == "script" and b.attrs.get("src"):
                cible = _resoudre(inv, page, b.attrs["src"])
                if cible:
                    scripts_pages.add(cible)
    cotes: dict[str, list[str]] = {"front": [], "back": []}
    for f in sorted(inv.fichiers):
        if _hors_production(f) or PurePosixPath(f).name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
            continue
        cote = _cote(inv, f, scripts_pages)
        if cote:
            cotes[cote].append(f)
    return cotes


def fichiers_front(inv: Inventaire) -> list[str]:
    return _repartition(inv)["front"]


def fichiers_back(inv: Inventaire) -> list[str]:
    return _repartition(inv)["back"]


def FICHIERS_ENQUETEUR(inv: Inventaire) -> list[str]:  # noqa: N802 : nom imposé par enqueteur.py
    """Repli pour un enquêteur unique : tous les fichiers des deux sous-agents."""
    cotes = _repartition(inv)
    return cotes["front"] + cotes["back"]


# Lu par l'orchestrateur (enqueteur.sous_enqueteurs) : un appel au modèle par sous-agent et par lot de fichiers.
ENQUETEURS = {
    "front": {"consigne": CONSIGNE_ENQUETEUR_FRONT, "fichiers": fichiers_front},
    "back": {"consigne": CONSIGNE_ENQUETEUR_BACK, "fichiers": fichiers_back},
}
