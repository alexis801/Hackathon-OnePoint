"""semgrep (optionnel) : candidats supplémentaires envoyés à l'agent juge.

Si `semgrep` est installé, il est lancé en lecture seule sur le dépôt audité avec le jeu de règles
`p/owasp-top-ten` (téléchargé depuis le registre semgrep : réseau nécessaire). Rien n'est installé ni exécuté
dans le dépôt. Chaque résultat devient un `Candidat` incertain (`certain=False`) que le juge tranche comme
les autres. L'extrait est la ligne réelle lue dans l'Inventaire, masquée : jamais la copie de semgrep.

Aucune fonction ne lève d'exception : un échec (outil absent, délai, code d'erreur, JSON illisible, règles
impossibles à télécharger) est écrit dans les limites et ne donne aucun candidat.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from auditor.contrat import Candidat
from auditor.inventaire import Inventaire
from auditor.masquage import masquer

CONFIG = "p/owasp-top-ten"
DELAI = 60  # secondes
ECART_DOUBLON = 2  # un résultat à ±2 lignes d'un candidat du scanner est un doublon
MAX_CANDIDATS = 50  # au-delà, le juge serait noyé : le reste est compté dans les limites

LIMITE_ABSENT = "semgrep absent, non utilisé"
LIMITE_DESACTIVE = "semgrep désactivé (--sans-semgrep)"

SEVERITES = {"ERROR": "majeure", "WARNING": "majeure", "INFO": "mineure"}

_INDICES_RESEAU = re.compile(
    r"download|network|connection|resolve host|name resolution|registry|ssl|certificate|"
    r"failed to (?:get|fetch)|unreachable|offline",
    re.IGNORECASE,
)


@dataclass
class BilanSemgrep:
    candidats: list[Candidat] = field(default_factory=list)
    limites: list[str] = field(default_factory=list)
    verification: str = ""  # phrase pour manual_checks, vide si semgrep n'a pas tourné


def commande(inv: Inventaire) -> list[str]:
    """La commande lancée, sans shell : semgrep ne fait que lire le dépôt."""
    return ["semgrep", "scan", "--config", CONFIG, "--json", "--metrics=off", "--quiet", str(inv.racine)]


def _resume_erreur(texte: str) -> str:
    """Première ligne non vide, masquée et tronquée (jamais la sortie brute entière)."""
    for ligne in (texte or "").splitlines():
        if ligne.strip():
            return masquer(ligne.strip())[:200]
    return ""


def _limite_echec(code: int, stderr: str, stdout: str) -> str:
    texte = f"{stderr}\n{stdout}"
    if _INDICES_RESEAU.search(texte):
        return (f"semgrep : règles {CONFIG} impossibles à télécharger (réseau nécessaire, code {code}), "
                "non utilisé")
    detail = _resume_erreur(stderr)
    return f"semgrep en erreur (code {code}){' : ' + detail if detail else ''}, non utilisé"


def _relatif(chemin: str, inv: Inventaire) -> str:
    """Chemin d'un résultat rendu relatif à la racine, "" s'il sort du dépôt ou n'est pas dans l'inventaire."""
    if not chemin:
        return ""
    brut = Path(chemin)
    essais = [brut] if brut.is_absolute() else [inv.racine / brut, Path.cwd() / brut]
    for p in essais:
        for candidat in (p, p.resolve()):
            try:
                rel = candidat.relative_to(inv.racine).as_posix()
            except ValueError:
                continue
            if rel in inv.fichiers:
                return rel
    return chemin if chemin in inv.fichiers else ""


def _liste(valeur) -> list[str]:
    if isinstance(valeur, str):
        return [valeur]
    if isinstance(valeur, list):
        return [str(v) for v in valeur if isinstance(v, (str, int))]
    return []


def reference(metadata: dict) -> str:
    """« OWASP : A03:2021 - Injection ; CWE-89: … » à partir des métadonnées semgrep, "" sinon."""
    if not isinstance(metadata, dict):
        return ""
    parties = []
    owasp = _liste(metadata.get("owasp"))
    cwe = _liste(metadata.get("cwe"))
    if owasp:
        parties.append("OWASP : " + " | ".join(owasp))
    if cwe:
        parties.append(" | ".join(cwe))
    return masquer(" ; ".join(parties))[:500]


def _doublon(fichier: str, ligne: int, deja: list[Candidat]) -> bool:
    return any(
        c.fichier == fichier and c.ligne is not None and abs(c.ligne - ligne) <= ECART_DOUBLON for c in deja
    )


def convertir(resultats: list, inv: Inventaire, deja: list[Candidat]) -> tuple[list[Candidat], dict[str, int]]:
    """Résultats JSON de semgrep -> candidats, avec le compte des résultats écartés par motif."""
    ecartes = {"hors inventaire": 0, "ligne introuvable": 0, "doublon du scanner": 0, "même ligne": 0}
    candidats: list[Candidat] = []
    vus: set[tuple[str, int]] = set()
    for r in resultats:
        if not isinstance(r, dict):
            continue
        fichier = _relatif(str(r.get("path") or ""), inv)
        if not fichier:
            ecartes["hors inventaire"] += 1
            continue
        start = r.get("start") if isinstance(r.get("start"), dict) else {}
        ligne = start.get("line")
        lignes = inv.lignes(fichier)
        if not isinstance(ligne, int) or not 1 <= ligne <= len(lignes) or not lignes[ligne - 1].strip():
            ecartes["ligne introuvable"] += 1
            continue
        if _doublon(fichier, ligne, deja):
            ecartes["doublon du scanner"] += 1
            continue
        if (fichier, ligne) in vus:  # plusieurs règles semgrep sur la même ligne : une seule pour le juge
            ecartes["même ligne"] += 1
            continue
        vus.add((fichier, ligne))

        check_id = str(r.get("check_id") or "inconnue")
        segment = re.sub(r"[^A-Za-z0-9_\-]", "-", check_id.rsplit(".", 1)[-1]).strip("-") or "inconnue"
        extra = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        message = " ".join(str(extra.get("message") or "").split())
        candidats.append(Candidat(
            axe="securite",
            regle=f"sec.semgrep-{segment}",
            titre=f"Signalé par semgrep ({segment})",
            fichier=fichier,
            ligne=ligne,
            extrait=masquer(lignes[ligne - 1].strip()),
            indice=masquer(f"semgrep {check_id} : {message}" if message else f"semgrep {check_id}")[:400],
            severite_proposee=SEVERITES.get(str(extra.get("severity") or "").upper(), "mineure"),
            reference=reference(extra.get("metadata") or {}),
            certain=False,
            source="semgrep",
        ))
    candidats.sort(key=lambda c: (c.fichier, c.ligne or 0, c.regle))
    return candidats, ecartes


def analyser(inv: Inventaire, deja: list[Candidat]) -> BilanSemgrep:
    """Lance semgrep s'il est installé et renvoie candidats, limites et phrase de vérification. Ne lève jamais."""
    bilan = BilanSemgrep()
    try:
        if shutil.which("semgrep") is None:
            bilan.limites.append(LIMITE_ABSENT)
            return bilan
        try:
            fini = subprocess.run(commande(inv), capture_output=True, text=True, timeout=DELAI, check=False)
        except subprocess.TimeoutExpired:
            bilan.limites.append(f"semgrep : délai de {DELAI} s dépassé, non utilisé")
            return bilan
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            bilan.limites.append(f"semgrep en erreur ({type(e).__name__}), non utilisé")
            return bilan

        stdout, stderr = fini.stdout or "", fini.stderr or ""
        if fini.returncode not in (0, 1):  # 1 : résultats trouvés avec --error ; le reste est une erreur
            bilan.limites.append(_limite_echec(fini.returncode, stderr, stdout))
            return bilan
        try:
            sortie = json.loads(stdout)
        except (json.JSONDecodeError, ValueError):
            bilan.limites.append("semgrep : sortie JSON illisible, non utilisé")
            return bilan
        if not isinstance(sortie, dict) or not isinstance(sortie.get("results"), list):
            bilan.limites.append("semgrep : sortie JSON illisible (pas de liste results), non utilisé")
            return bilan

        erreurs = sortie.get("errors") if isinstance(sortie.get("errors"), list) else []
        resultats = sortie["results"]
        if erreurs and not resultats and _INDICES_RESEAU.search(json.dumps(erreurs)):
            bilan.limites.append(f"semgrep : règles {CONFIG} impossibles à télécharger (réseau nécessaire), "
                                 "non utilisé")
            return bilan
        if erreurs:
            bilan.limites.append(f"semgrep : {len(erreurs)} erreur(s) d'analyse (fichiers non analysés possibles)")

        candidats, ecartes = convertir(resultats, inv, deja)
        if len(candidats) > MAX_CANDIDATS:
            bilan.limites.append(
                f"semgrep : {len(candidats) - MAX_CANDIDATS} résultat(s) au-delà de {MAX_CANDIDATS} non envoyé(s) au juge"
            )
            candidats = candidats[:MAX_CANDIDATS]
        if ecartes["hors inventaire"] or ecartes["ligne introuvable"]:
            bilan.limites.append(
                f"semgrep : {ecartes['hors inventaire'] + ecartes['ligne introuvable']} résultat(s) ignoré(s) "
                "(fichier hors inventaire ou ligne introuvable)"
            )
        bilan.candidats = candidats
        bilan.verification = (
            f"semgrep ({CONFIG}, lecture seule, délai {DELAI} s) : {len(resultats)} résultat(s), "
            f"{len(candidats)} envoyé(s) au juge, {ecartes['doublon du scanner']} doublon(s) du scanner "
            f"et {ecartes['même ligne']} autre(s) règle(s) sur une même ligne écarté(s)."
        )
    except Exception as e:  # filet : semgrep ne doit jamais arrêter l'agent
        bilan.candidats, bilan.verification = [], ""
        bilan.limites.append(f"semgrep interrompu ({type(e).__name__}), non utilisé")
    return bilan


def candidats_semgrep(inv: Inventaire, deja: list[Candidat]) -> tuple[list[Candidat], list[str]]:
    """Les candidats semgrep (sans doublon des candidats `deja` du scanner) et les limites. Ne lève jamais."""
    bilan = analyser(inv, deja)
    return bilan.candidats, bilan.limites
