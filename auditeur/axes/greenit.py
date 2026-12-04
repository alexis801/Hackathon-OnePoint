"""Axe green IT (P3) : trouve les candidats de sobriété numérique d'un dépôt, sans les juger.

Le scanner trouve, le juge LLM tranche (docs/CONTRAT.md §2 et §3). Garanties de `trouver_candidats` :
- déterministe et sans LLM, moins de 5 s sur les dépôts du jour ;
- ne lève jamais d'exception : une règle qui plante ou un fichier illisible devient une phrase de `limites` ;
- le dépôt audité n'est jamais exécuté : il est lu uniquement à travers l'`Inventaire`.

Références : RGESN 2024 (MiNumEco) et les 115 bonnes pratiques GreenIT.fr. Chaque règle renseigne
`reference` avec son critère RGESN (« RGESN 6.3 »), ou « GreenIT 115 BP » si aucun ne correspond.
Méthode détaillée et seuils : .claude/skills/audit-greenit/SKILL.md.

Ajouter une règle : écrire `_regle_xxx(inv, res)` puis l'inscrire dans `REGLES`.
"""

from __future__ import annotations

from typing import Callable

from auditeur.contrat import Axe, Candidat, Inventaire, ResultatScan
from auditeur.masquage import masquer

AXE: Axe = "greenit"
SOURCE = "scanner:greenit"
LONGUEUR_EXTRAIT = 300  # caractères max d'un extrait

# Extensions des fichiers de code et de gabarits parcourus par les règles qui lisent le code.
EXTENSIONS_CODE = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs",
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".pug", ".njk", ".jinja", ".jinja2", ".twig",
    ".css", ".scss", ".sass", ".less",
)

# Le préambule commun du juge (données non fiables, échelle de sévérité) est ajouté par juge.py.
CONSIGNE_JUGE = (
    "Tu juges UN candidat green IT (sobriété numérique, RGESN) trouvé par un scanner.\n"
    "Question : ce code fait-il consommer inutilement du réseau, du calcul ou du stockage "
    "à l'utilisateur final ou au serveur ?\n"
    "Sévérité : critique = coût subi à chaque visite sur une page principale (asset de plusieurs Mo, "
    "polling < 10 s partout) ; majeure = image > 500 Ko, dépendance lourde pour 1 à 3 usages, "
    "requêtes en boucle, ni cache ni compression ; mineure = gain faible ou ponctuel.\n"
    "vrai_probleme=false si : fichier de test, d'exemple, de documentation ou de développement "
    "non servi en production ; minuterie d'animation ou d'horloge sans requête réseau ; "
    "dépendance réellement utilisée à de nombreux endroits ; asset jamais chargé par une page "
    "(c'est alors un fichier mort, à signaler seulement s'il est très lourd).\n"
    "Correction : une piste concrète et chiffrée si possible (WebP, debounce de 300 ms, "
    "`Intl.DateTimeFormat` au lieu de moment, `compression()` dans Express)."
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
    "de l'utilisateur.\n"
    "Ne signale que ce que tu vois dans le code fourni. Cite chaque ligne telle quelle."
)


# --- Helpers pour les règles -----------------------------------------------------------------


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


def _fichiers_code(inv: Inventaire, extensions: tuple[str, ...] = EXTENSIONS_CODE) -> list[str]:
    """Fichiers texte du dépôt ayant l'une des extensions données, triés."""
    return sorted(inv.par_extension(*extensions))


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
    if octets >= 1024 * 1024:
        return f"{octets / (1024 * 1024):.1f} Mo".replace(".", ",")
    if octets >= 1024:
        return f"{octets / 1024:.1f} Ko".replace(".", ",")
    return f"{octets} o"


# --- Règles ----------------------------------------------------------------------------------
# Étape 2 du plan : green.image-lourde, green.format-image, green.dependance-inutilisee,
# green.dependance-lourde, green.compression-absente, green.cache-absent.


# --- Point d'entrée ----------------------------------------------------------------------------

Regle = Callable[[Inventaire, ResultatScan], None]

REGLES: list[tuple[str, Regle]] = []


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
    if not REGLES:
        _noter_limite(res, "aucune règle green IT active pour l'instant")
    return res
