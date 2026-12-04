"""Axe accessibilité : chaque règle sur un mini-dépôt piégé, et zéro candidat sur un dépôt sain."""

from pathlib import Path

import pytest

from auditor.axes import accessibilite as A
from auditor.contrat import ResultatScan
from auditor.inventaire import Inventaire

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def piege() -> ResultatScan:
    return A.trouver_candidats(Inventaire.depuis(FIXTURES / "a11y-piege"))


def trouves(res: ResultatScan, regle: str) -> list[tuple[str, int | None]]:
    return [(c.fichier, c.ligne) for c in res.candidats if c.regle == regle]


def test_interface_du_contrat():
    assert A.AXE == "accessibilite"
    assert len(A.CONSIGNE_JUGE.splitlines()) <= 20 and len(A.CONSIGNE_ENQUETEUR.splitlines()) <= 20


@pytest.mark.parametrize("regle, attendus", [
    ("a11y.img-sans-alt", [("index.html", 9)]),            # alt="" décoratif ligne 10 non signalé
    ("a11y.lang-manquant", [("index.html", 2)]),
    ("a11y.zoom-bloque", [("index.html", 4)]),
    ("a11y.lien-vide", [("index.html", 8)]),
    ("a11y.bouton-vide", [("index.html", 19)]),
    ("a11y.titres", [("index.html", 12), ("index.html", 13)]),
    ("a11y.tabindex-positif", [("index.html", 15)]),
    ("a11y.focus-masque", [("style.css", 6)]),
])
def test_regles_html_et_css(piege, regle, attendus):
    assert trouves(piege, regle) == attendus


def test_clic_sans_clavier_html_et_jsx(piege):
    assert trouves(piege, "a11y.clic-sans-clavier") == [("index.html", 14), ("src/Carte.jsx", 3)]


def test_champs_sans_label_html_et_jsx(piege):
    # hidden ignoré ; en JSX, l'input multi-ligne avec une fonction fléchée est bien lu, à la bonne ligne
    assert trouves(piege, "a11y.champ-sans-label") == [("index.html", 17), ("src/Carte.jsx", 4)]
    indice = next(c.indice for c in piege.candidats if c.fichier == "index.html" and c.regle == "a11y.champ-sans-label")
    assert "placeholder" in indice


def test_contrastes_calcules(piege):
    par_ligne = {c.ligne: c for c in piege.candidats if c.regle == "a11y.contraste"}
    assert set(par_ligne) == {3, 4}  # variable CSS résolue ; grand texte #949494 (3.03:1) toléré à 3:1
    assert "2.0" in par_ligne[4].indice and "#f5a623" in par_ligne[4].indice


def test_fichiers_de_test_ignores(piege):
    assert not any(c.fichier.startswith("tests/") for c in piege.candidats)


def test_depot_sain_sans_candidat():
    res = A.trouver_candidats(Inventaire.depuis(FIXTURES / "a11y-sain"))
    assert res.candidats == [], [(c.regle, c.fichier, c.ligne, c.indice) for c in res.candidats]
    assert len(res.verifications) == len(A.REGLES_GABARITS) + len(A.REGLES_CSS)


def test_ratio_de_reference():
    assert round(A.ratio_contraste((255, 255, 255), (0, 0, 0)), 1) == 21.0
    assert round(A.ratio_contraste((0xbb, 0xbb, 0xbb), (255, 255, 255)), 2) == 1.92


def test_ne_leve_jamais(tmp_path):
    (tmp_path / "casse.html").write_bytes(b"<html><body><img src='x'<<<<>>>\xff\xfe<div onclick=")
    (tmp_path / "casse.css").write_text("a { color: #zzz; background: ; } } {{ color: red")
    res = A.trouver_candidats(Inventaire.depuis(tmp_path))
    assert isinstance(res, ResultatScan)
