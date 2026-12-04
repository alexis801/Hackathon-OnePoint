"""Tests de l'axe green IT (P3), sans LLM ni réseau."""

from __future__ import annotations

from pathlib import Path

import pytest

from auditeur.axes import greenit
from auditeur.contrat import Candidat, Inventaire, ResultatScan

FIXTURES = Path(__file__).parent / "fixtures"


def scanner(chemin: Path) -> ResultatScan:
    return greenit.trouver_candidats(Inventaire(chemin))


# --- Interface du module (docs/CONTRAT.md §2) ------------------------------------------------


def test_interface_du_contrat():
    assert greenit.AXE == "greenit"
    assert callable(greenit.trouver_candidats)
    assert isinstance(greenit.CONSIGNE_JUGE, str) and greenit.CONSIGNE_JUGE.strip()
    assert isinstance(greenit.CONSIGNE_ENQUETEUR, str) and greenit.CONSIGNE_ENQUETEUR.strip()


@pytest.mark.parametrize("consigne", ["CONSIGNE_JUGE", "CONSIGNE_ENQUETEUR"])
def test_consignes_courtes(consigne):
    """Règle d'or n°7 : une consigne tient en 20 lignes, pour le plus petit modèle."""
    assert len(getattr(greenit, consigne).splitlines()) <= 20


def test_noms_de_regles_prefixes():
    for nom, fonction in greenit.REGLES:
        assert nom.startswith("green."), nom
        assert callable(fonction)


# --- Robustesse ------------------------------------------------------------------------------


def test_depot_vide(tmp_path):
    res = scanner(tmp_path)
    assert isinstance(res, ResultatScan)
    assert res.candidats == []


def test_une_regle_qui_plante_n_arrete_pas_l_axe(tmp_path, monkeypatch):
    def regle_ok(inv, res):
        res.verifications.append("règle saine exécutée")

    def regle_en_panne(inv, res):
        res.verifications.append("partiel, à annuler")
        raise RuntimeError("boum")

    monkeypatch.setattr(greenit, "REGLES", [("green.panne", regle_en_panne), ("green.ok", regle_ok)])
    res = scanner(tmp_path)
    assert res.verifications == ["règle saine exécutée"]
    assert any("green.panne" in l and "RuntimeError" in l for l in res.limites)


# --- Helpers ---------------------------------------------------------------------------------


def test_candidat_remplit_axe_et_source():
    c = greenit._candidat(
        regle="green.exemple",
        titre="Exemple",
        fichier="index.html",
        ligne=3,
        extrait="  <img src='a.png'>  ",
        indice="1,2 Mo",
        severite="majeure",
        correction="Convertir en WebP.",
        reference="RGESN 5.1",
        certain=True,
    )
    assert isinstance(c, Candidat)
    assert (c.axe, c.source, c.certain) == ("greenit", "scanner:greenit", True)
    assert c.extrait == "<img src='a.png'>"
    assert c.correction_proposee == "Convertir en WebP."


def test_extrait_tronque():
    assert len(greenit._extrait("x" * 1000)) == greenit.LONGUEUR_EXTRAIT


@pytest.mark.parametrize(
    "octets, attendu",
    [(512, "512 o"), (1536, "1,5 Ko"), (2 * 1024 * 1024, "2,0 Mo")],
)
def test_taille_lisible(octets, attendu):
    assert greenit._taille_lisible(octets) == attendu
