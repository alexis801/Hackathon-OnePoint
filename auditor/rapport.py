"""Étape 6 : numérotation des ID et écriture de RAPPORT.md et constats.json.

Structure imposée par la skill format-rapport : titre, synthèse, priorités, une section par axe,
méthode, échelle de sévérité.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from auditor.contrat import AXES, SEVERITES, Constat
from auditor.masquage import masquer

PREFIXES_ID = {"accessibilite": "A11Y", "securite": "SEC", "greenit": "GREEN"}
NOMS_AXES = {"accessibilite": "Accessibilité", "securite": "Sécurité", "greenit": "Green IT"}
REFERENTIELS = {
    "accessibilite": "WCAG 2.2 / RGAA",
    "securite": "OWASP Top 10",
    "greenit": "RGESN / 115 bonnes pratiques",
}
MAX_EMPLACEMENTS = 5

LANGAGES = {
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "jsx", ".ts": "ts", ".tsx": "tsx", ".py": "python",
    ".html": "html", ".htm": "html", ".ejs": "html", ".vue": "vue", ".css": "css", ".scss": "scss",
    ".json": "json", ".yml": "yaml", ".yaml": "yaml", ".php": "php", ".rb": "ruby", ".go": "go",
    ".java": "java", ".sql": "sql", ".sh": "bash", ".md": "markdown", ".svg": "xml", ".xml": "xml",
}

ECHELLE = """| Sévérité | Définition | Exemples |
| --- | --- | --- |
| **critique** | Exploitable ou bloquant tout de suite : fuite de données, compromission, utilisateur empêché de faire une action essentielle, gaspillage massif sur chaque visite. | Secret de production commité, injection SQL sur une route publique, bouton « Payer » inaccessible au clavier, image de 5 Mo sur la page d'accueil |
| **majeure** | Problème réel avec un impact significatif, mais limité ou conditionnel. | Dépendance avec CVE connue, champ de formulaire sans label, contraste insuffisant sur du texte courant, requête répétée toutes les secondes |
| **mineure** | Mauvaise pratique à faible impact ou cosmétique. | Saut de niveau de titre, police chargée en trop de graisses, CORS large sur une API publique en lecture seule |"""


@dataclass
class BilanAxe:
    verifications: list[str] = field(default_factory=list)
    limites: list[str] = field(default_factory=list)
    candidats: int = 0
    certains: int = 0
    disponible: bool = True


@dataclass
class Bilan:
    depot: str
    modele: str  # "ollama:qwen3.5:4b", "aucun"…
    axes: dict[str, BilanAxe]
    compteurs: dict[str, int]
    inventaire: str  # résumé de l'inventaire
    enqueteur: bool = False
    duree: float = 0.0
    date: datetime = field(default_factory=datetime.now)
    limites_generales: list[str] = field(default_factory=list)
    redaction: object | None = None  # redacteur.Redaction : synthèse et priorités écrites par l'agent


# --- numérotation --------------------------------------------------------------


def _cle_tri(c: Constat) -> tuple:
    e = c.emplacements[0]
    return (SEVERITES.index(c.severite), -len(c.emplacements), e.fichier, e.ligne or 0, c.regle)


def numeroter(constats: list[Constat]) -> list[Constat]:
    """ID par axe et par sévérité décroissante : A11Y-001, SEC-001, GREEN-001…"""
    sortie: list[Constat] = []
    for axe in AXES:
        du_axe = sorted((c for c in constats if c.axe == axe), key=_cle_tri)
        for i, c in enumerate(du_axe, 1):
            sortie.append(c.model_copy(update={"id": f"{PREFIXES_ID[axe]}-{i:03d}"}))
    return sortie


# --- rendu Markdown ------------------------------------------------------------


def _ancre(c: Constat) -> str:
    """Ancre GitHub du titre "### SEC-001 · Titre · critique"."""
    texte = f"{c.id} · {c.titre} · {c.severite}".lower()
    garde = "".join(ch for ch in texte if ch.isalnum() or ch in " -_")
    return garde.replace(" ", "-")


def _emplacement(fichier: str, ligne: int | None) -> str:
    return f"`{fichier}:{ligne}`" if ligne else f"`{fichier}`"


def _bloc_code(preuve: str, fichier: str) -> str:
    preuve = masquer(preuve).rstrip()
    if not preuve:
        return "_(pas d'extrait)_"
    langage = LANGAGES.get(Path(fichier).suffix.lower(), "")
    barriere = "````" if "```" in preuve else "```"
    return f"{barriere}{langage}\n{preuve}\n{barriere}"


def rendre_constat(c: Constat) -> str:
    emps = c.emplacements
    liste = ", ".join(_emplacement(e.fichier, e.ligne) for e in emps[:MAX_EMPLACEMENTS])
    if len(emps) > MAX_EMPLACEMENTS:
        liste += f" + {len(emps) - MAX_EMPLACEMENTS} autres"
    etiquette = "Emplacements" if len(emps) > 1 else "Emplacement"
    lignes = [
        f"### {c.id} · {c.titre} · {c.severite}",
        "",
        f"**{etiquette}** : {liste}",
        "",
        f"**Problème** : {masquer(c.probleme).strip()}",
        "",
        "**Preuve** :",
        "",
        _bloc_code(c.preuve, emps[0].fichier),
        "",
        f"**Correction** : {masquer(c.correction).strip()}",
        "",
    ]
    infos = []
    if c.reference:
        infos.append(f"Référence : {c.reference}")
    infos.append(f"Règle : `{c.regle}`")
    infos.append("Confirmé par " + (f"agent LLM ({c.modele})" if c.jugement == "llm" else "mesure outil"))
    infos.append(f"Source : {c.source}")
    lignes += [f"<sub>{' · '.join(infos)}</sub>", ""]
    return "\n".join(lignes)


def _tableau_synthese(constats: list[Constat]) -> str:
    lignes = ["| Axe | Critique | Majeure | Mineure | Total |", "| --- | ---: | ---: | ---: | ---: |"]
    totaux = [0, 0, 0]
    for axe in AXES:
        n = [sum(1 for c in constats if c.axe == axe and c.severite == s) for s in SEVERITES]
        totaux = [a + b for a, b in zip(totaux, n)]
        lignes.append(f"| {NOMS_AXES[axe]} | {n[0]} | {n[1]} | {n[2]} | {sum(n)} |")
    lignes.append(f"| **Total** | **{totaux[0]}** | **{totaux[1]}** | **{totaux[2]}** | **{sum(totaux)}** |")
    return "\n".join(lignes)


def _phrases_synthese(constats: list[Constat], bilan: Bilan) -> str:
    total = len(constats)
    nb_emp = sum(len(c.emplacements) for c in constats)
    critiques = [c for c in constats if c.severite == "critique"]
    phrases = [
        f"L'audit de `{bilan.depot}` relève **{total} constats** ({nb_emp} emplacements) "
        f"sur les trois axes, dont **{len(critiques)} critiques**."
    ]
    par_axe = {axe: [c for c in constats if c.axe == axe] for axe in AXES}
    if total:
        pire = max(AXES, key=lambda a: (sum(1 for c in par_axe[a] if c.severite == "critique"), len(par_axe[a])))
        phrases.append(f"L'axe le plus exposé est **{NOMS_AXES[pire]}** ({len(par_axe[pire])} constats).")
    if critiques:
        titres = ", ".join(f"{c.titre.rstrip('.').lower()} ({c.id})" for c in critiques[:3])
        phrases.append(f"À traiter en premier : {titres}.")
    vides = [NOMS_AXES[a] for a in AXES if not par_axe[a] and bilan.axes.get(a, BilanAxe()).disponible]
    if vides:
        phrases.append(f"Aucun problème détecté en {', '.join(vides)} (voir les vérifications effectuées).")
    llm = sum(1 for c in constats if c.jugement == "llm")
    phrases.append(
        f"Chaque constat cite un fichier et une ligne vérifiés ; {llm} ont été confirmés par un agent LLM, "
        f"{total - llm} sont des mesures d'outil."
    )
    return " ".join(phrases)


def _chiffres(constats: list[Constat]) -> str:
    """Les faits chiffrés de la synthèse : toujours calculés par le code, jamais par un agent."""
    nb_emp = sum(len(c.emplacements) for c in constats)
    critiques = sum(1 for c in constats if c.severite == "critique")
    llm = sum(1 for c in constats if c.jugement == "llm")
    return (
        f"**{len(constats)} constats** ({nb_emp} emplacements), dont **{critiques} critiques**. "
        f"Chaque constat cite un fichier et une ligne vérifiés par le code ; {llm} ont été confirmés par un agent "
        f"LLM, {len(constats) - llm} sont des mesures d'outil."
    )


def _priorites(constats: list[Constat], bilan: Bilan) -> list[str]:
    par_id = {c.id: c for c in constats}
    red = bilan.redaction
    if red is not None and getattr(red, "priorites", None):
        lignes = []
        for p in red.priorites:
            c = par_id.get(p.id)
            if c is None:
                continue
            e = c.emplacements[0]
            lignes.append(f"1. [{c.id}](#{_ancre(c)}) · {c.titre} · {_emplacement(e.fichier, e.ligne)} · "
                          f"**{c.severite}** — {p.raison}")
        if lignes:
            return lignes + ["", "<sub>Ordre et raisons rédigés par l'agent rédacteur ; tous les constats "
                                 "critiques y figurent (garanti par le code).</sub>"]
    critiques = [c for c in constats if c.severite == "critique"]
    if not critiques:
        return ["Aucun constat critique. Commencer par les constats **majeurs** de chaque axe."]
    return [f"- [{c.id}](#{_ancre(c)}) · {c.titre} · {_emplacement(c.emplacements[0].fichier, c.emplacements[0].ligne)}"
            for c in critiques]


def rendre(constats: list[Constat], bilan: Bilan) -> str:
    md: list[str] = []
    md += [
        f"# Rapport d'audit · {bilan.depot}",
        "",
        f"- **Date** : {bilan.date:%d/%m/%Y %H:%M}",
        "- **Outil** : auditeur agentique de l'équipe : scanners déterministes, agents juges"
        + (", agents enquêteurs" if bilan.enqueteur else "")
        + (", agent rédacteur" if bilan.redaction is not None else ""),
        f"- **Modèle** : `{bilan.modele}`",
        f"- **Axes** : accessibilité ({REFERENTIELS['accessibilite']}), sécurité ({REFERENTIELS['securite']}), "
        f"green IT ({REFERENTIELS['greenit']})",
        "",
        "## Synthèse",
        "",
    ]
    if bilan.redaction is not None:
        md += [_chiffres(constats), "", f"> {bilan.redaction.synthese}", ">",
               "> <sub>Rédigé par l'agent rédacteur à partir des constats vérifiés ; chiffres calculés par le code.</sub>"]
    else:
        md.append(_phrases_synthese(constats, bilan))
    md += [
        "",
        _tableau_synthese(constats),
        "",
        "## À corriger en priorité",
        "",
        *_priorites(constats, bilan),
        "",
    ]

    for axe in AXES:
        du_axe = [c for c in constats if c.axe == axe]
        ba = bilan.axes.get(axe, BilanAxe(disponible=False))
        md += [f"## {NOMS_AXES[axe]}", ""]
        if not ba.disponible:
            md += ["_Module d'analyse de cet axe indisponible lors de cet audit._", ""]
        elif not du_axe:
            md += ["Aucun problème détecté. Ce qui a été vérifié :", ""]
            md += [f"- {v}" for v in ba.verifications] or ["- (aucune vérification déclarée)"]
            md.append("")
        for c in du_axe:
            md.append(rendre_constat(c))

    md += _methode(bilan)
    md += ["## Échelle de sévérité", "", ECHELLE, ""]
    return "\n".join(md)


def _methode(bilan: Bilan) -> list[str]:
    k = bilan.compteurs
    md = [
        "## Méthode",
        "",
        "Analyse **statique** en lecture seule : le dépôt n'a jamais été exécuté ni installé. "
        "Des scanners déterministes (parseur HTML, expressions régulières, tailles de fichiers, outils externes "
        "s'ils sont installés) produisent des candidats ; un agent LLM sans outil juge chacun d'eux à partir de "
        "l'extrait et de ±7 lignes de contexte. Le fichier, la ligne et la preuve viennent toujours du code, "
        "jamais du modèle. Les secrets sont masqués avant tout envoi à un modèle.",
        "",
        f"- **Inventaire** : {bilan.inventaire}",
        f"- **Modèle** : `{bilan.modele}`",
        f"- **Candidats** : {sum(a.candidats for a in bilan.axes.values())} "
        f"(dont {sum(a.certains for a in bilan.axes.values())} mesures certaines, non soumises au juge)",
        f"- **Appels au modèle** : {k.get('llm_appels', 0)} "
        f"(+ {k.get('llm_cache', 0)} réponses en cache, {k.get('llm_erreurs', 0)} échecs)",
        f"- **Faux positifs écartés par le juge** : {k.get('rejets_juge', 0)}",
        f"- **Candidats non jugés** (modèle indisponible : gardés tels que l'outil les a signalés) : {k.get('non_juges', 0)}",
    ]
    if bilan.enqueteur:
        md.append(
            f"- **Enquêteur** : constats proposés rejetés car l'extrait cité est introuvable : "
            f"{k.get('rejets_enqueteur', 0)}, doublons supprimés : {k.get('doublons_enqueteur', 0)}"
        )
    md.append(f"- **Durée** : {bilan.duree:.0f} s")
    md.append("")
    for axe in AXES:
        ba = bilan.axes.get(axe)
        if ba is None:
            continue
        md += [f"### Vérifications · {NOMS_AXES[axe]}", ""]
        md += [f"- {v}" for v in ba.verifications] or ["- (aucune vérification déclarée)"]
        if ba.limites:
            md += ["", "Limites :", ""] + [f"- {l}" for l in ba.limites]
        md.append("")
    md += ["### Limites générales", ""]
    md += [f"- {l}" for l in bilan.limites_generales]
    md += [
        "- Analyse statique uniquement : pas de mesure dans un navigateur (contrastes calculés seulement sur "
        "les couleurs écrites en dur, pas d'EcoIndex), pas d'exécution de l'application.",
        "- Un constat absent n'est pas une preuve d'absence de problème.",
        "",
    ]
    return md


# --- écriture ------------------------------------------------------------------


def ecrire(constats: list[Constat], bilan: Bilan, dossier: Path) -> Path:
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / "RAPPORT.md").write_text(rendre(constats, bilan), encoding="utf-8")
    (dossier / "constats.json").write_text(
        json.dumps([c.model_copy(update={k: masquer(getattr(c, k)) for k in ("probleme", "preuve", "correction", "titre")}
                                 ).model_dump() for c in constats], ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return dossier / "RAPPORT.md"
