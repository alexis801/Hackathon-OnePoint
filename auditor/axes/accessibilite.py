"""Axe accessibilité (P1) : trouve les candidats WCAG 2.2 / RGAA 4.1 d'un dépôt, sans les juger.

Mise au format du contrat (docs/CONTRAT.md §2) du travail de P1 (ancien agents/accessibility/, dans l'historique Git) :
- les périmètres de ses agents « structure » et « interactions » deviennent des règles déterministes
  (html.parser + regex) et les consignes CONSIGNE_JUGE / CONSIGNE_ENQUETEUR ;
- les correspondances de son agent « conformité » deviennent le champ `reference` de chaque règle.

Garanties de `trouver_candidats` : déterministe, sans LLM, rapide, ne lève jamais d'exception
(une règle qui plante devient une phrase de `limites`), le dépôt n'est jamais exécuté.
Méthode et seuils : .claude/skills/audit-accessibilite/SKILL.md.

Ajouter une règle : écrire `_regle_xxx(inv, res)` puis l'inscrire dans `REGLES`.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import PurePosixPath
from typing import Callable

from auditor.contrat import Axe, Candidat, Inventaire, ResultatScan

AXE: Axe = "accessibilite"
SOURCE = "scanner:accessibilite"
LONGUEUR_EXTRAIT = 300

# Fichiers à syntaxe HTML (gabarits compris).
EXTENSIONS_GABARITS = (
    ".html", ".htm", ".ejs", ".hbs", ".handlebars", ".njk", ".jinja", ".jinja2", ".twig", ".php",
    ".vue", ".svelte", ".astro", ".jsx", ".tsx",
)
EXTENSIONS_JSX = (".jsx", ".tsx")
EXTENSIONS_CSS = (".css", ".scss", ".sass", ".less")

DOSSIERS_HORS_PROD = {
    "test", "tests", "__tests__", "spec", "specs", "fixtures", "__fixtures__", "__mocks__", "e2e",
    "cypress", "playwright", "docs", "doc", "examples", "example", ".github", "stories", ".storybook",
}
MOTIF_FICHIER_TEST = re.compile(r"\.(test|spec|stories)\.[a-z]+$", re.IGNORECASE)

# Le préambule commun du juge (données non fiables, échelle de sévérité, cohérence) est ajouté par juge.py.
CONSIGNE_JUGE = """Tu juges UN candidat d'accessibilité (WCAG 2.2 / RGAA) trouvé par un scanner.
Le scanner a déjà vérifié le fait signalé : par défaut, vrai_probleme=true.
Mets vrai_probleme=false UNIQUEMENT si le contexte montre l'un de ces cas :
- image décorative avec alt="" (c'est correct) ;
- champ étiqueté autrement : <label> englobant, aria-label, aria-labelledby, title ;
- élément cliquable qui a déjà role ET tabindex ET une gestion du clavier (onkeydown…) ;
- lien ou bouton dont le texte est fourni par une variable de gabarit ou un composant enfant ;
- outline supprimé mais remplacé par un style :focus / :focus-visible visible (box-shadow, border…) ;
- fichier de test ou d'exemple, non servi aux utilisateurs.
Un placeholder ne remplace PAS un label. Ne juge pas sur ce qui n'est pas montré.
Sévérité : critique si une action essentielle (connexion, envoi, paiement, navigation principale) devient
impossible au clavier ou sans vue ; majeure pour champ sans label, image porteuse de sens sans alt,
contraste insuffisant sur du texte courant, focus invisible ; mineure pour titres, lang, tabindex."""

CONSIGNE_ENQUETEUR = """Axe accessibilité (WCAG 2.2 AA / RGAA 4.1). Les règles automatiques ont déjà cherché :
img sans alt, champ sans label, lang, zoom bloqué, titres, onclick sans clavier, tabindex positif,
outline supprimé, liens et boutons vides, contrastes des couleurs littérales.
Cherche ce qu'elles ratent :
- composants personnalisés (menus, onglets, modales, accordéons) sans rôle, état ARIA (aria-expanded…)
  ni gestion du focus ;
- messages d'erreur ou de succès de formulaire non annoncés (pas de aria-live, pas de lien au champ) ;
- informations données par la seule couleur, texte d'image, liens « cliquez ici » sans contexte ;
- contenu qui bouge ou se met à jour seul sans moyen de l'arrêter ;
- landmarks absents (main, nav) sur une page complète, ordre de lecture incohérent.
Un onClick seul ne prouve pas une non-conformité. Ne prétends pas avoir testé dans un navigateur."""

TYPES_SANS_LABEL = {"hidden", "submit", "button", "reset", "image"}
CLIQUABLES_NON_NATIFS = {"div", "span", "li", "td", "tr", "p", "img", "section", "article", "i", "label", "h1",
                        "h2", "h3", "h4", "h5", "h6", "ul", "svg"}
ROLES_INTERACTIFS = {"button", "link", "checkbox", "menuitem", "tab", "switch", "option", "radio", "treeitem"}
ELEMENTS_VIDES = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


# --- utilitaires ---------------------------------------------------------------


def _extrait(texte: str) -> str:
    texte = texte.strip()
    return texte if len(texte) <= LONGUEUR_EXTRAIT else texte[: LONGUEUR_EXTRAIT - 1] + "…"


def _candidat(
    res: ResultatScan, regle: str, titre: str, fichier: str, ligne: int | None, extrait: str, indice: str,
    severite: str, correction: str, reference: str, certain: bool = False,
) -> None:
    res.candidats.append(Candidat(
        axe=AXE, regle=regle, titre=titre, fichier=fichier, ligne=ligne, extrait=_extrait(extrait),
        indice=indice, severite_proposee=severite, correction_proposee=correction, reference=reference,
        certain=certain, source=SOURCE,
    ))


def _hors_production(fichier: str) -> bool:
    parties = PurePosixPath(fichier).parts
    return any(p.lower() in DOSSIERS_HORS_PROD for p in parties[:-1]) or bool(MOTIF_FICHIER_TEST.search(fichier))


def _fichiers(inv: Inventaire, extensions: tuple[str, ...]) -> list[str]:
    return [f for f in inv.par_extension(*extensions) if not _hors_production(f)]


def _ligne(lignes: list[str], n: int | None) -> str:
    return lignes[n - 1] if n and 1 <= n <= len(lignes) else ""


JSX_EXPR = "§expr§"  # marque une valeur calculée par JSX


def _neutraliser_jsx(texte: str) -> str:
    """Remplace attr={expression} par attr="§expr§" : html.parser ne bute plus sur les `=>` des fonctions.

    Les retours à la ligne de l'expression sont conservés, donc les numéros de ligne restent justes.
    """
    morceaux: list[str] = []
    i = debut = 0
    while i < len(texte):
        if texte[i] == "{" and i > 0 and texte[i - 1] == "=":
            profondeur, j = 0, i
            while j < len(texte):
                profondeur += {"{": 1, "}": -1}.get(texte[j], 0)
                if profondeur == 0:
                    break
                j += 1
            if j >= len(texte):
                break
            morceaux += [texte[debut:i], f'"{JSX_EXPR}{chr(10) * texte.count(chr(10), i, j)}"']
            i = debut = j + 1
            continue
        i += 1
    morceaux.append(texte[debut:])
    return "".join(morceaux)


# --- analyse HTML --------------------------------------------------------------


class _Balise:
    __slots__ = ("nom", "attrs", "ligne", "nomme")

    def __init__(self, nom: str, attrs: dict[str, str | None], ligne: int):
        self.nom = nom
        self.attrs = attrs
        self.ligne = ligne
        self.nomme = False  # a reçu du texte, une image avec alt, un aria-label…


class _Analyseur(HTMLParser):
    """Parcourt un gabarit et relève les faits utiles aux règles, avec leur ligne."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.balises: list[_Balise] = []  # toutes les balises ouvrantes, dans l'ordre
        self.pile: list[_Balise] = []
        self.liens_boutons_vides: list[_Balise] = []
        self.dans_label = 0
        self.champs_dans_label: set[int] = set()  # id(balise) des champs englobés par un <label>

    @staticmethod
    def _normaliser(attrs: list[tuple[str, str | None]]) -> dict[str, str | None]:
        d: dict[str, str | None] = {}
        for k, v in attrs:
            k = k.lower()
            k = {"classname": "class", "htmlfor": "for", "tabindex": "tabindex"}.get(k, k)
            d[k] = v
        return d

    def handle_starttag(self, tag, attrs):
        b = _Balise(tag.lower(), self._normaliser(attrs), self.getpos()[0])
        self.balises.append(b)
        if b.nom == "label":
            self.dans_label += 1
        if b.nom in ("input", "select", "textarea") and self.dans_label:
            self.champs_dans_label.add(id(b))
        # Un enfant qui donne un nom accessible au lien ou bouton parent.
        if self._donne_un_nom(b):
            for parent in self.pile:
                if parent.nom in ("a", "button"):
                    parent.nomme = True
        if b.nom not in ELEMENTS_VIDES:
            self.pile.append(b)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in ELEMENTS_VIDES and self.pile and self.pile[-1].nom == tag.lower():
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "label" and self.dans_label:
            self.dans_label -= 1
        for i in range(len(self.pile) - 1, -1, -1):
            if self.pile[i].nom == tag:
                b = self.pile[i]
                del self.pile[i:]
                if b.nom in ("a", "button") and not b.nomme and not self._nom_par_attribut(b):
                    self.liens_boutons_vides.append(b)
                return

    def handle_data(self, data):
        if data.strip():
            for parent in self.pile:
                if parent.nom in ("a", "button"):
                    parent.nomme = True

    @staticmethod
    def _nom_par_attribut(b: _Balise) -> bool:
        return any((b.attrs.get(a) or "").strip() for a in ("aria-label", "aria-labelledby", "title"))

    def _donne_un_nom(self, b: _Balise) -> bool:
        if b.nom in ("img", "area") or (b.nom == "input" and (b.attrs.get("type") or "").lower() == "image"):
            return bool((b.attrs.get("alt") or "").strip())
        # <svg><title>…</title></svg> : le texte du title arrive par handle_data.
        return b.nom in ("svg", "i", "span", "use") and self._nom_par_attribut(b)


def _analyser(inv: Inventaire, fichier: str) -> _Analyseur | None:
    texte = inv.lire(fichier)
    if not texte:
        return None
    if fichier.lower().endswith(EXTENSIONS_JSX):
        texte = _neutraliser_jsx(texte)
    a = _Analyseur()
    try:
        a.feed(texte)
        a.close()
    except Exception:
        return None
    return a


def _expression(valeur: str | None) -> bool:
    """Valeur calculée par le gabarit ou par JSX : on ne peut pas la juger statiquement."""
    return any(m in (valeur or "") for m in ("<%", "{{", "{%", "${", JSX_EXPR))


# --- règles sur les gabarits ---------------------------------------------------


def _regle_images(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        for b in a.balises:
            est_image = b.nom in ("img", "area") or (b.nom == "input" and (b.attrs.get("type") or "").lower() == "image")
            if est_image and "alt" not in b.attrs and not b.attrs.get("aria-label") and not b.attrs.get("aria-labelledby") \
                    and (b.attrs.get("role") or "").lower() not in ("presentation", "none") \
                    and (b.attrs.get("aria-hidden") or "").lower() != "true":
                _candidat(
                    res, "a11y.img-sans-alt", "Image sans alternative textuelle", f, b.ligne, _ligne(lignes, b.ligne),
                    f"<{b.nom}> sans attribut alt", "majeure",
                    'Ajouter un attribut alt décrivant l\'information ou la fonction de l\'image, ou alt="" si elle est décorative.',
                    "WCAG 1.1.1 · RGAA 1.1",
                )


def _regle_champs(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        cibles = {(b.attrs.get("for") or "").strip() for b in a.balises if b.nom == "label"}
        cibles_dynamiques = any(_expression(b.attrs.get("for")) for b in a.balises if b.nom == "label")
        for b in a.balises:
            if b.nom not in ("input", "select", "textarea"):
                continue
            if b.nom == "input" and (b.attrs.get("type") or "text").lower() in TYPES_SANS_LABEL:
                continue
            if id(b) in a.champs_dans_label or any((b.attrs.get(x) or "").strip() for x in ("aria-label", "aria-labelledby", "title")):
                continue
            ident = (b.attrs.get("id") or "").strip()
            if ident and (ident in cibles or _expression(ident) or cibles_dynamiques):
                continue
            indice = f"<{b.nom}> sans <label> associé ni aria-label"
            if b.attrs.get("placeholder"):
                indice += " (seulement un placeholder, qui ne remplace pas un label)"
            _candidat(
                res, "a11y.champ-sans-label", "Champ de formulaire sans étiquette", f, b.ligne, _ligne(lignes, b.ligne),
                indice, "majeure",
                'Associer un <label for="id-du-champ"> visible au champ (ou aria-label si un libellé visible est impossible).',
                "WCAG 1.3.1, 4.1.2 · RGAA 11.1",
            )


def _regle_lang_zoom(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        for b in a.balises:
            if b.nom == "html" and not (b.attrs.get("lang") or b.attrs.get("xml:lang")):
                _candidat(
                    res, "a11y.lang-manquant", "Langue de la page non déclarée", f, b.ligne, _ligne(lignes, b.ligne),
                    "<html> sans attribut lang", "mineure",
                    'Déclarer la langue principale : <html lang="fr">.', "WCAG 3.1.1 · RGAA 8.3", certain=True,
                )
            if b.nom == "meta" and (b.attrs.get("name") or "").lower() == "viewport":
                contenu = (b.attrs.get("content") or "").lower().replace(" ", "")
                bloque = re.search(r"user-scalable=(no|0)\b", contenu)
                maxi = re.search(r"maximum-scale=([\d.]+)", contenu)
                if bloque or (maxi and float(maxi.group(1) or 0) < 2):
                    _candidat(
                        res, "a11y.zoom-bloque", "Zoom bloqué sur mobile", f, b.ligne, _ligne(lignes, b.ligne),
                        f"viewport : {contenu}", "majeure",
                        "Retirer user-scalable=no et maximum-scale : l'utilisateur doit pouvoir agrandir jusqu'à 200 %.",
                        "WCAG 1.4.4 · RGAA 10.4", certain=True,
                    )


def _regle_titres(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        titres = [(int(b.nom[1]), b) for b in a.balises if re.fullmatch(r"h[1-6]", b.nom)]
        precedent = None
        nb_h1 = 0
        for niveau, b in titres:
            if niveau == 1:
                nb_h1 += 1
                if nb_h1 == 2:
                    _candidat(
                        res, "a11y.titres", "Hiérarchie de titres incohérente", f, b.ligne, _ligne(lignes, b.ligne),
                        "plusieurs <h1> dans le même fichier", "mineure",
                        "Garder un seul <h1> (le sujet de la page) et passer les autres en <h2>.",
                        "WCAG 1.3.1, 2.4.6 · RGAA 9.1",
                    )
            if precedent is not None and niveau > precedent + 1:
                _candidat(
                    res, "a11y.titres", "Hiérarchie de titres incohérente", f, b.ligne, _ligne(lignes, b.ligne),
                    f"saut de niveau : h{precedent} puis h{niveau}", "mineure",
                    f"Utiliser <h{precedent + 1}> ici, ou corriger la hiérarchie pour ne sauter aucun niveau.",
                    "WCAG 1.3.1, 2.4.6 · RGAA 9.1",
                )
            precedent = niveau


def _regle_clavier(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        for b in a.balises:
            if b.nom in CLIQUABLES_NON_NATIFS and "onclick" in b.attrs:
                role = (b.attrs.get("role") or "").lower()
                tabindex = b.attrs.get("tabindex")
                clavier = any(k in b.attrs for k in ("onkeydown", "onkeyup", "onkeypress"))
                if not (role in ROLES_INTERACTIFS and tabindex is not None and clavier):
                    manque = [m for m, ok in (("role", role in ROLES_INTERACTIFS), ("tabindex", tabindex is not None),
                                              ("gestion du clavier", clavier)) if not ok]
                    _candidat(
                        res, "a11y.clic-sans-clavier", "Élément cliquable inutilisable au clavier", f, b.ligne,
                        _ligne(lignes, b.ligne), f"<{b.nom}> avec onclick, sans {', '.join(manque)}", "majeure",
                        "Utiliser un vrai <button> (ou <a href>) ; à défaut ajouter role, tabindex=\"0\" et la gestion "
                        "des touches Entrée et Espace.",
                        "WCAG 2.1.1 · RGAA 7.3",
                    )
            tabindex = (b.attrs.get("tabindex") or "").strip()
            if re.fullmatch(r"[1-9]\d*", tabindex):
                _candidat(
                    res, "a11y.tabindex-positif", "Ordre de tabulation forcé (tabindex positif)", f, b.ligne,
                    _ligne(lignes, b.ligne), f"tabindex=\"{tabindex}\"", "mineure",
                    'Remplacer par tabindex="0" (ou le retirer) et ordonner le code source dans l\'ordre de lecture.',
                    "WCAG 2.4.3 · RGAA 12.8",
                )


def _regle_liens_boutons_vides(inv: Inventaire, res: ResultatScan, analyses: dict) -> None:
    for f, a in analyses.items():
        lignes = inv.lignes(f)
        for b in a.liens_boutons_vides:
            if b.nom == "a" and "href" not in b.attrs and "onclick" not in b.attrs:
                continue  # ancre nommée sans rôle de lien
            quoi = "Lien" if b.nom == "a" else "Bouton"
            _candidat(
                res, f"a11y.{'lien' if b.nom == 'a' else 'bouton'}-vide", f"{quoi} sans intitulé accessible", f,
                b.ligne, _ligne(lignes, b.ligne), f"<{b.nom}> sans texte, sans image avec alt, sans aria-label",
                "majeure",
                f"Donner un intitulé au {quoi.lower()} : texte visible, ou aria-label décrivant l'action "
                "(et aria-hidden=\"true\" sur l'icône).",
                "WCAG 2.4.4, 4.1.2 · RGAA 6.2" if b.nom == "a" else "WCAG 4.1.2 · RGAA 11.9",
            )


# --- règles sur les CSS --------------------------------------------------------

_BLOC_CSS = re.compile(r"([^{}]+)\{([^{}]*)\}")
_DECLARATION = re.compile(r"([\w-]+)\s*:\s*([^;]+)")

COULEURS_NOMMEES = {
    "white": "#ffffff", "black": "#000000", "red": "#ff0000", "green": "#008000", "blue": "#0000ff",
    "gray": "#808080", "grey": "#808080", "silver": "#c0c0c0", "yellow": "#ffff00", "orange": "#ffa500",
    "lightgray": "#d3d3d3", "lightgrey": "#d3d3d3", "darkgray": "#a9a9a9", "darkgrey": "#a9a9a9",
    "navy": "#000080", "purple": "#800080", "pink": "#ffc0cb", "gainsboro": "#dcdcdc", "whitesmoke": "#f5f5f5",
}


def _couleur(valeur: str, variables: dict[str, str]) -> tuple[float, float, float] | None:
    """RVB (0–255) d'une couleur CSS littérale, ou None si elle n'est pas calculable."""
    v = valeur.strip().lower().replace("!important", "").strip()
    m = re.fullmatch(r"var\(\s*(--[\w-]+)\s*(?:,\s*([^)]+))?\)", v)
    if m:
        cible = variables.get(m.group(1)) or m.group(2)
        return _couleur(cible, {}) if cible else None
    v = COULEURS_NOMMEES.get(v, v)
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            if len(h) == 4 and h[3] != "f":
                return None  # transparence : fond réel inconnu
            h = "".join(c * 2 for c in h[:3])
        elif len(h) == 8:
            if h[6:] != "ff":
                return None
            h = h[:6]
        elif len(h) != 6:
            return None
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]
    m = re.fullmatch(r"rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)", v)
    if m:
        alpha = m.group(4)
        if alpha and alpha not in ("1", "1.0", "100%"):
            return None
        return (float(m.group(1)), float(m.group(2)), float(m.group(3)))
    return None


def _luminance(rvb: tuple[float, float, float]) -> float:
    def canal(c: float) -> float:
        c /= 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (canal(c) for c in rvb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio_contraste(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)))
    return (lb + 0.05) / (la + 0.05)


def _hex(rvb: tuple[float, float, float]) -> str:
    return "#" + "".join(f"{int(c):02x}" for c in rvb)


def _fond(declarations: dict[str, str], variables: dict[str, str]) -> tuple[str, tuple | None]:
    """("explicite"|"absent"|"incalculable", couleur) du fond déclaré par la règle."""
    for prop in ("background-color", "background"):
        if prop in declarations:
            valeur = declarations[prop]
            if any(m in valeur for m in ("url(", "gradient", "transparent", "inherit", "currentcolor")):
                return "incalculable", None
            jetons = re.findall(r"#[0-9a-fA-F]{3,8}|rgba?\([^)]*\)|var\([^)]*\)|[a-zA-Z]+", valeur)
            for j in jetons:
                c = _couleur(j, variables)
                if c:
                    return "explicite", c
            return "incalculable", None
    return "absent", None


def _grand_texte(declarations: dict[str, str]) -> bool:
    taille = declarations.get("font-size", "")
    m = re.match(r"([\d.]+)\s*(px|rem|em)", taille)
    if not m:
        return False
    px = float(m.group(1)) * (16 if m.group(2) in ("rem", "em") else 1)
    gras = declarations.get("font-weight", "") in ("bold", "bolder", "600", "700", "800", "900")
    return px >= 24 or (gras and px >= 18.66)


def _blocs_css(texte: str):
    """(sélecteur, {propriété: valeur}, {propriété: ligne}) pour chaque bloc sans accolade imbriquée."""
    for m in _BLOC_CSS.finditer(texte):
        selecteur = re.sub(r"\s+", " ", m.group(1).strip().split(";")[-1].strip())
        declarations: dict[str, str] = {}
        lignes: dict[str, int] = {}
        debut_corps = m.start(2)
        for d in _DECLARATION.finditer(m.group(2)):
            prop = d.group(1).lower()
            declarations[prop] = d.group(2).strip()
            lignes[prop] = texte.count("\n", 0, debut_corps + d.start()) + 1
        yield selecteur, declarations, lignes


def _regle_contraste(inv: Inventaire, res: ResultatScan, feuilles: list[str]) -> None:
    variables: dict[str, str] = {}
    fond_page: tuple | None = None
    blocs = []
    for f in feuilles:
        texte = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), inv.lire(f), flags=re.S)
        for sel, decl, lig in _blocs_css(texte):
            blocs.append((f, sel, decl, lig))
            for p, v in decl.items():
                if p.startswith("--"):
                    variables[p] = v
    for f, sel, decl, _ in blocs:
        if re.fullmatch(r"(html|body|:root)(\s*,\s*(html|body|:root))*", sel):
            etat, c = _fond(decl, variables)
            if etat == "explicite":
                fond_page = c

    for f, sel, decl, lig in blocs:
        if "color" not in decl or sel.startswith("@"):
            continue
        texte_c = _couleur(decl["color"], variables)
        if texte_c is None:
            continue
        etat, fond = _fond(decl, variables)
        if etat == "incalculable":
            continue
        suppose = etat == "absent"
        if suppose:
            if _luminance(texte_c) > 0.85:
                continue  # texte clair sans fond déclaré : il est presque toujours posé sur un parent coloré
            fond = fond_page or (255.0, 255.0, 255.0)
        ratio = ratio_contraste(texte_c, fond)
        seuil = 3.0 if _grand_texte(decl) else 4.5
        if ratio >= seuil:
            continue
        ligne = lig["color"]
        origine = "fond supposé : celui de la page" if fond_page else "fond supposé blanc (aucun fond déclaré)"
        indice = (f"ratio {ratio:.2f}:1 < {seuil}:1 entre {_hex(texte_c)} et {_hex(fond)}"
                  + (f" ({origine})" if suppose else ""))
        _candidat(
            res, "a11y.contraste", "Contraste de texte insuffisant", f, ligne, _ligne(inv.lignes(f), ligne),
            f"{sel} → {indice}", "majeure" if ratio < 3 else "mineure",
            f"Assombrir le texte ou éclaircir le fond pour atteindre au moins {seuil}:1 (vérifier avec un outil de contraste).",
            "WCAG 1.4.3 · RGAA 3.2",
        )


def _regle_focus(inv: Inventaire, res: ResultatScan, feuilles: list[str]) -> None:
    for f in feuilles:
        texte = inv.lire(f)
        a_focus_visible = bool(re.search(
            r":focus(-visible)?[^{}]*\{[^}]*(outline\s*:(?!\s*(none|0)\b)|box-shadow|border)", texte))
        for sel, decl, lig in _blocs_css(texte):
            valeur = decl.get("outline", decl.get("outline-style", "")).replace("!important", "").strip()
            if valeur not in ("none", "0", "0px", "0 none"):
                continue
            if "box-shadow" in decl or "border" in decl or "border-color" in decl:
                continue  # remplacement visible dans la même règle
            ligne = lig.get("outline", lig.get("outline-style"))
            indice = f"{sel} {{ outline: {valeur} }}"
            indice += " ; un style :focus de remplacement existe ailleurs dans le fichier" if a_focus_visible \
                else " ; aucun style :focus de remplacement dans le fichier"
            _candidat(
                res, "a11y.focus-masque", "Indicateur de focus supprimé", f, ligne, _ligne(inv.lignes(f), ligne),
                indice, "majeure",
                "Ne pas supprimer l'outline, ou le remplacer par un style :focus-visible bien visible "
                "(outline: 3px solid #005fcc; outline-offset: 2px).",
                "WCAG 2.4.7 · RGAA 10.7",
            )


# --- registre ------------------------------------------------------------------

RegleGabarit = Callable[[Inventaire, ResultatScan, dict], None]

REGLES_GABARITS: list[tuple[str, RegleGabarit]] = [
    ("images sans alternative textuelle (img, area, input image)", _regle_images),
    ("champs de formulaire sans label (for/id, label englobant, aria-label, title)", _regle_champs),
    ("langue de la page (<html lang>) et zoom bloqué (meta viewport)", _regle_lang_zoom),
    ("hiérarchie des titres h1 à h6 (sauts de niveau, h1 multiples) par fichier", _regle_titres),
    ("éléments non natifs cliquables sans role/tabindex/clavier, tabindex positifs", _regle_clavier),
    ("liens et boutons sans intitulé accessible", _regle_liens_boutons_vides),
]
REGLES_CSS: list[tuple[str, Callable[[Inventaire, ResultatScan, list[str]], None]]] = [
    ("contrastes texte/fond des couleurs littérales et variables CSS (seuils 4.5:1 et 3:1)", _regle_contraste),
    ("outline supprimé sans style de focus de remplacement", _regle_focus),
]


def trouver_candidats(inv: Inventaire) -> ResultatScan:
    res = ResultatScan(candidats=[], verifications=[], limites=[])
    try:
        gabarits = _fichiers(inv, EXTENSIONS_GABARITS)
        feuilles = _fichiers(inv, EXTENSIONS_CSS)
        analyses: dict[str, _Analyseur] = {}
        for f in gabarits:
            a = _analyser(inv, f)
            if a is None:
                if inv.lire(f):
                    res.limites.append(f"{f} : analyse HTML impossible, fichier ignoré")
                continue
            analyses[f] = a
        for description, regle in REGLES_GABARITS:
            try:
                regle(inv, res, analyses)
                res.verifications.append(f"{description} ({len(analyses)} gabarits)")
            except Exception as e:  # une règle qui plante ne doit pas coûter les autres
                res.limites.append(f"règle « {description} » interrompue ({type(e).__name__})")
        for description, regle in REGLES_CSS:
            try:
                regle(inv, res, feuilles)
                res.verifications.append(f"{description} ({len(feuilles)} feuilles de style)")
            except Exception as e:
                res.limites.append(f"règle « {description} » interrompue ({type(e).__name__})")
        if any(f.lower().endswith(EXTENSIONS_JSX) for f in gabarits):
            res.limites.append("JSX/TSX : expressions {…} non évaluées ; un intitulé fourni par une variable est supposé présent")
        res.limites.append("contrastes : seulement les couleurs écrites en dur ou en variables CSS, fond supposé si absent")
        res.limites.append("analyse statique : ordre de focus, lecteurs d'écran et comportements dynamiques non testés")
    except Exception as e:
        res.limites.append(f"scanner accessibilité interrompu ({type(e).__name__})")
    return res
