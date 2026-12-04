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
from pathlib import PurePosixPath
from typing import Callable, Iterator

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

# Provisoires : réécrites par l'étape « consignes » (≤ 20 lignes chacune).
CONSIGNE_JUGE = (
    "Tu juges UN candidat de sécurité trouvé par un scanner (secret, injection, configuration permissive).\n"
    "vrai_probleme=false si la valeur est un exemple (changeme, xxx), lue depuis l'environnement, "
    "ou si le code n'est pas atteignable par un utilisateur."
)
CONSIGNE_ENQUETEUR = (
    "Cherche les failles de sécurité que des regex ratent : route sans authentification, "
    "entrée utilisateur non validée jusqu'à un usage dangereux, contrôle d'accès absent.\n"
    "Cite chaque ligne telle quelle, ne recopie jamais un secret en clair."
)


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


# --- Registre et point d'entrée ----------------------------------------------------------------

Regle = Callable[[Inventaire, ResultatScan], None]

# (identifiant de la règle, fonction) : exécutées dans cet ordre, chacune isolée.
REGLES: list[tuple[str, Regle]] = [
    ("sec.fichier-sensible", _regle_fichier_sensible),
    ("sec.env-hors-gitignore", _regle_env_hors_gitignore),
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
