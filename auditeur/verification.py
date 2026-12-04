"""Étape 5 : anti-hallucination, doublons et regroupement (CONTRAT §1 et §5)."""

from __future__ import annotations

import re

from auditeur.contrat import SEVERITES, Constat, Emplacement
from auditeur.inventaire import Inventaire
from auditeur.masquage import masquer
from auditeur.trace import trace

TOLERANCE_LIGNE = 3  # l'extrait peut être à ±3 lignes de la ligne citée
TOLERANCE_DOUBLON = 2  # même fichier, ligne à ±2, même axe = doublon


def normaliser(texte: str) -> str:
    return re.sub(r"\s+", " ", texte).strip()


def _sans_numero(extrait: str) -> str:
    """Retire un éventuel préfixe "  42 | " recopié par le modèle."""
    return re.sub(r"^\s*>?\s*\d+\s*\|\s?", "", extrait)


def localiser(inv: Inventaire, fichier: str, ligne: int, extrait: str) -> int | None:
    """Ligne réelle (la plus proche de `ligne`) où se trouve l'extrait, ou None s'il est introuvable."""
    if fichier not in inv.fichiers:
        return None
    lignes = inv.lignes(fichier)
    premiere = normaliser(_sans_numero(extrait.splitlines()[0] if extrait.strip() else ""))
    if len(premiere) < 4:
        return None  # un extrait vide ou trivial correspondrait à n'importe quoi
    for ecart in sorted(range(-TOLERANCE_LIGNE, TOLERANCE_LIGNE + 1), key=abs):
        n = ligne + ecart
        if 1 <= n <= len(lignes):
            reelle = normaliser(lignes[n - 1])
            if premiere in reelle or (len(reelle) >= 8 and reelle in premiere):
                return n
    return None


def verifier_enqueteur(proposes: list[Constat], existants: list[Constat], inv: Inventaire) -> list[Constat]:
    """Garde les constats de l'enquêteur dont l'extrait existe vraiment, sans doublon avec l'existant."""
    gardes: list[Constat] = []
    for c in proposes:
        e = c.emplacements[0]
        ligne = localiser(inv, e.fichier, e.ligne or 0, c.preuve)
        if ligne is None:
            raison = "fichier absent" if e.fichier not in inv.fichiers else "extrait introuvable à la ligne citée"
            trace().compter("rejets_enqueteur")
            trace().evenement("rejet_enqueteur", regle=c.regle, fichier=e.fichier, ligne=e.ligne, raison=raison)
            continue
        if _est_doublon(c.axe, e.fichier, ligne, existants + gardes):
            trace().compter("doublons_enqueteur")
            trace().evenement("doublon_enqueteur", regle=c.regle, fichier=e.fichier, ligne=ligne)
            continue
        vraie_ligne = inv.lignes(e.fichier)[ligne - 1].strip()
        gardes.append(
            c.model_copy(update={
                "emplacements": [Emplacement(fichier=e.fichier, ligne=ligne)],
                "preuve": masquer(vraie_ligne[:300]),  # la preuve est la ligne réelle, pas la copie du modèle
            })
        )
    trace().evenement("verification_enqueteur", proposes=len(proposes), gardes=len(gardes))
    return gardes


def _est_doublon(axe: str, fichier: str, ligne: int, constats: list[Constat]) -> bool:
    for c in constats:
        if c.axe != axe:
            continue
        for e in c.emplacements:
            if e.fichier == fichier and (e.ligne is None or abs(e.ligne - ligne) <= TOLERANCE_DOUBLON):
                return True
    return False


def regrouper(constats: list[Constat]) -> list[Constat]:
    """Même axe + même règle = un seul constat, avec tous les emplacements et la sévérité la plus haute."""
    groupes: dict[tuple[str, str], list[Constat]] = {}
    for c in constats:
        groupes.setdefault((c.axe, c.regle), []).append(c)

    resultat: list[Constat] = []
    for membres in groupes.values():
        membres.sort(key=lambda c: (SEVERITES.index(c.severite), c.jugement != "llm"))
        tete = membres[0]
        vus: set[tuple[str, int | None]] = set()
        emplacements: list[Emplacement] = []
        for c in sorted(membres, key=lambda c: SEVERITES.index(c.severite)):
            for e in c.emplacements:
                cle = (e.fichier, e.ligne)
                if cle not in vus:
                    vus.add(cle)
                    emplacements.append(e)
        resultat.append(tete.model_copy(update={"emplacements": emplacements, "preuve": _preuve_groupe(membres)}))
    return resultat


def _preuve_groupe(membres: list[Constat]) -> str:
    """Une preuve par emplacement quand elles diffèrent (5 au plus), sinon la preuve commune."""
    preuves: list[tuple[str, str]] = []
    for c in membres:
        for e in c.emplacements:
            lieu = f"{e.fichier}:{e.ligne}" if e.ligne else e.fichier
            if c.preuve.strip() and all(lieu != l for l, _ in preuves):
                preuves.append((lieu, c.preuve.strip()))
    distinctes = {p for _, p in preuves}
    if len(distinctes) <= 1:
        return masquer(membres[0].preuve)
    lignes = [f"{lieu} : {p.splitlines()[0][:200]}" for lieu, p in preuves[:5]]
    if len(preuves) > 5:
        lignes.append(f"… + {len(preuves) - 5} autres")
    return masquer("\n".join(lignes))
