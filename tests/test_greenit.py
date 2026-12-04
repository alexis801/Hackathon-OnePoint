"""Tests de l'axe green IT (P3), sans LLM ni réseau.

Les fixtures texte sont dans tests/fixtures/green-*/. Les images et vidéos lourdes ne sont pas versionnées
(ce serait un comble pour l'axe green IT) : les tests les fabriquent dans un dossier temporaire, avec un
en-tête valide (format, dimensions) complété par des octets de remplissage pour atteindre le poids voulu.
"""

from __future__ import annotations

import shutil
import struct
import time
from pathlib import Path

import pytest

from auditor.axes import greenit
from auditor.contrat import Candidat, Inventaire, ResultatScan

FIXTURES = Path(__file__).parent / "fixtures"
Ko = 1024
Mo = 1024 * 1024


def scanner(chemin: Path) -> ResultatScan:
    return greenit.trouver_candidats(Inventaire(chemin))


def par_regle(res: ResultatScan, regle: str) -> list[Candidat]:
    return [c for c in res.candidats if c.regle == regle]


def emplacements(res: ResultatScan, regle: str) -> set[tuple[str, int | None]]:
    return {(c.fichier, c.ligne) for c in par_regle(res, regle)}


def copier(fixture: str, tmp_path: Path) -> Path:
    cible = tmp_path / fixture
    shutil.copytree(FIXTURES / fixture, cible)
    return cible


def ecrire_png(chemin: Path, largeur: int, hauteur: int, octets: int, type_couleur: int = 2) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    ihdr = struct.pack(">II", largeur, hauteur) + bytes([8, type_couleur, 0, 0, 0])
    entete = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"
    chemin.write_bytes(entete + b"\x00" * max(0, octets - len(entete)))


def ecrire_gif_anime(chemin: Path, largeur: int, hauteur: int, octets: int, images: int = 5) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    entete = b"GIF89a" + struct.pack("<HH", largeur, hauteur) + b"\x00\x00\x00" + b"\x21\xf9\x04\x00\x00\x00\x00\x00" * images
    chemin.write_bytes(entete + b"\x00" * max(0, octets - len(entete)))


def ecrire_binaire(chemin: Path, octets: int, debut: bytes = b"\x00") -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_bytes(debut + b"\x00" * max(0, octets - len(debut)))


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
    assert greenit.REGLES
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


def test_fichier_mal_forme_ne_casse_rien(tmp_path):
    (tmp_path / "page.html").write_text("<html><img src=<<<'\"><script src=", encoding="utf-8")
    (tmp_path / "app.js").write_text("setInterval(( {[ fetch(", encoding="utf-8")
    (tmp_path / "package.json").write_text("{ pas du json", encoding="utf-8")
    res = scanner(tmp_path)
    assert not any("erreur interne" in l for l in res.limites), res.limites


def test_tous_les_candidats_sont_valides():
    for fixture in ("green-dependances", "green-requetes", "green-interface", "green-medias"):
        for c in scanner(FIXTURES / fixture).candidats:
            assert c.axe == "greenit" and c.source == "scanner:greenit"
            assert c.regle.startswith("green.")
            assert c.correction_proposee, c.regle
            assert c.reference.startswith(("RGESN", "GreenIT")), c.regle


def test_rapide_sur_un_gros_depot(tmp_path):
    for i in range(200):
        (tmp_path / f"page{i}.html").write_text(
            "<html><head><script src='a.js'></script></head><body>" + "<img src='x.png'>" * 20 + "</body></html>",
            encoding="utf-8",
        )
        (tmp_path / f"script{i}.js").write_text("for (const x of xs) { fetch(x); }\n" * 50, encoding="utf-8")
    debut = time.monotonic()
    scanner(tmp_path)
    assert time.monotonic() - debut < 5


# --- Helpers ---------------------------------------------------------------------------------


def test_candidat_remplit_axe_et_source():
    c = greenit._candidat(
        regle="green.exemple", titre="Exemple", fichier="index.html", ligne=3,
        extrait="  <img src='a.png'>  ", indice="1,2 Mo", severite="majeure",
        correction="Convertir en WebP.", reference="RGESN 5.1", certain=True,
    )
    assert (c.axe, c.source, c.certain) == ("greenit", "scanner:greenit", True)
    assert c.extrait == "<img src='a.png'>"
    assert c.correction_proposee == "Convertir en WebP."


def test_extrait_tronque_et_masque():
    assert len(greenit._extrait("x" * 1000)) == greenit.LONGUEUR_EXTRAIT
    # Fausse clé assemblée à l'exécution : écrite en clair, elle bloque le push (protection des secrets de GitHub).
    fausse_cle = "sk_" + "live_" + "51Hx9QaZbC8dE7fG6hI5jK4lM"
    assert fausse_cle not in greenit._extrait(f'key = "{fausse_cle}"')


@pytest.mark.parametrize("octets, attendu", [(512, "512 o"), (1536, "1,5 Ko"), (2 * Mo, "2,0 Mo")])
def test_taille_lisible(octets, attendu):
    assert greenit._taille_lisible(octets) == attendu


@pytest.mark.parametrize("fichier, attendu", [
    ("tests/fixtures/a.png", True), ("docs/capture.png", True), ("src/app.test.js", True),
    ("public/img/a.png", False), ("src/app.js", False),
])
def test_hors_production(fichier, attendu):
    assert greenit._hors_production(fichier) is attendu


@pytest.mark.parametrize("expr, attendu", [("5000", 5000), ("60 * 1000", 60000), ("1_000", 1000), ("INTERVALLE", 5000), ("x + 1", None)])
def test_delai_ms(expr, attendu):
    assert greenit._delai_ms("const INTERVALLE = 5000;\n", expr) == attendu


def test_apparier_saute_les_chaines():
    texte = 'f("a)b", { c: "}" }, 3)'
    assert greenit._apparier(texte, 1) == len(texte) - 1
    assert greenit._arguments(texte, 1) == ['"a)b"', '{ c: "}" }', "3"]


# --- 1. Images et médias ---------------------------------------------------------------------


@pytest.fixture
def depot_medias(tmp_path) -> Path:
    depot = copier("green-medias", tmp_path)
    ecrire_png(depot / "img/logo.png", 600, 600, 300 * Ko, type_couleur=6)   # RGBA : format correct
    ecrire_png(depot / "img/photo.png", 1600, 1100, 1536 * Ko)               # photo en PNG, 1,5 Mo
    ecrire_gif_anime(depot / "img/anim.gif", 400, 300, 400 * Ko)
    ecrire_binaire(depot / "img/vignette.webp", 20 * Ko, b"RIFF\x00\x00\x00\x00WEBP")
    ecrire_binaire(depot / "img/oubliee.jpg", 300 * Ko, b"\xff\xd8")          # jamais référencée
    ecrire_binaire(depot / "video/presentation.mp4", 3 * Mo)
    ecrire_binaire(depot / "video/fond.mp4", 500 * Ko)
    ecrire_png(depot / "docs/capture.png", 1920, 1080, 2 * Mo)               # documentation : ignorée
    ecrire_binaire(depot / "fonts/titre.ttf", 150 * Ko)
    return depot


def test_image_lourde_seuils(depot_medias):
    res = scanner(depot_medias)
    severites = {c.fichier: c.severite_proposee for c in par_regle(res, "green.image-lourde")}
    assert severites == {
        "img/photo.png": "critique",
        "img/anim.gif": "mineure",
        "img/logo.png": "mineure",
        "video/presentation.mp4": "mineure",
    }
    photo = next(c for c in par_regle(res, "green.image-lourde") if c.fichier == "img/photo.png")
    assert photo.certain and "1,5 Mo" in photo.indice and "1600×1100" in photo.indice


def test_documentation_ignoree(depot_medias):
    res = scanner(depot_medias)
    assert not any(c.fichier.startswith("docs/") for c in res.candidats)


def test_asset_inutilise(depot_medias):
    res = scanner(depot_medias)
    assert emplacements(res, "green.asset-inutilise") == {("img/oubliee.jpg", None)}


def test_format_image(depot_medias):
    res = scanner(depot_medias)
    formats = {c.fichier: c.indice for c in par_regle(res, "green.format-image")}
    assert set(formats) == {"img/photo.png", "img/anim.gif"}  # pas le logo RGBA, pas le WebP
    assert "PNG RGB" in formats["img/photo.png"]
    assert "animé" in formats["img/anim.gif"]


def test_format_police(depot_medias):
    res = scanner(depot_medias)
    assert emplacements(res, "green.format-police") == {("fonts/titre.ttf", None)}
    (depot_medias / "fonts/titre.woff2").write_bytes(b"wOF2")
    assert par_regle(scanner(depot_medias), "green.format-police") == []


def test_image_surdimensionnee(depot_medias):
    res = scanner(depot_medias)
    surdim = par_regle(res, "green.image-surdimensionnee")
    assert [(c.fichier, c.ligne) for c in surdim] == [("index.html", 11)]
    assert "600 px de large pour 100 px" in surdim[0].indice


def test_lazy_loading(depot_medias):
    res = scanner(depot_medias)
    # Ligne 11 : première image (au-dessus de la ligne de flottaison) ; ligne 14 : déjà lazy.
    assert emplacements(res, "green.lazy-loading") == {("index.html", 12), ("index.html", 13), ("index.html", 17)}


def test_lecture_auto(depot_medias):
    res = scanner(depot_medias)
    auto = {c.ligne: c.severite_proposee for c in par_regle(res, "green.lecture-auto")}
    assert auto == {15: "majeure", 16: "mineure"}  # la vidéo de fond muette en boucle est moins grave


def test_polices_google(depot_medias):
    res = scanner(depot_medias)
    polices = par_regle(res, "green.polices")
    assert len(polices) == 1 and polices[0].ligne == 6
    assert "3 familles" in polices[0].indice and "7 graisses" in polices[0].indice


def test_script_lourd_et_bloquant(depot_medias):
    res = scanner(depot_medias)
    lourde = par_regle(res, "green.dependance-lourde")
    assert [(c.fichier, c.ligne) for c in lourde] == [("index.html", 8)]
    assert "non minifiée" in lourde[0].indice and "1 usage" in lourde[0].indice
    assert emplacements(res, "green.script-bloquant") == {("index.html", 8)}  # app.js a defer


def test_iframe_tierce(depot_medias):
    res = scanner(depot_medias)
    assert ("index.html", 17) in emplacements(res, "green.service-tiers")


def test_poids_page(depot_medias):
    res = scanner(depot_medias)
    poids = par_regle(res, "green.poids-page")
    assert len(poids) == 1 and poids[0].severite_proposee == "critique"  # > 3 Mo avec les vidéos
    assert "img/photo.png" in poids[0].indice
    assert any(v.startswith("poids estimé de index.html") for v in res.verifications)


# --- 2. Dépendances --------------------------------------------------------------------------


def test_dependances_npm():
    res = scanner(FIXTURES / "green-dependances")
    inutiles = {c.extrait for c in par_regle(res, "green.dependance-inutilisee") if c.fichier == "package.json"}
    assert inutiles == {'"lodash": "^4.17.21",', '"left-pad": "^1.3.0",'}  # sqlite3 et nodemon : implicites
    lodash = next(c for c in par_regle(res, "green.dependance-inutilisee") if "lodash" in c.extrait)
    assert lodash.certain and lodash.severite_proposee == "majeure" and lodash.ligne == 10


def test_dependance_lourde_npm():
    res = scanner(FIXTURES / "green-dependances")
    lourdes = par_regle(res, "green.dependance-lourde")
    assert [(c.fichier, c.ligne) for c in lourdes] == [("package.json", 9)]
    assert "moment" in lourdes[0].indice and "1 usage" in lourdes[0].indice
    assert not lourdes[0].certain  # remplaçable ou non : c'est au juge de trancher


def test_dependances_python():
    res = scanner(FIXTURES / "green-dependances")
    python = [c for c in par_regle(res, "green.dependance-inutilisee") if c.fichier == "requirements.txt"]
    assert [c.ligne for c in python] == [3]  # requests ; flask et dotenv importés, gunicorn implicite
    assert not python[0].certain


# --- 3. Compression et cache -----------------------------------------------------------------


def test_serveur_sans_compression_ni_cache():
    res = scanner(FIXTURES / "green-serveur/positif")
    assert emplacements(res, "green.compression-absente") == {("nginx.conf", 1), ("server.js", 3)}
    cache = {c.ligne: c.severite_proposee for c in par_regle(res, "green.cache-absent")}
    assert cache == {5: "mineure", 8: "majeure"}


def test_gzip_nginx_couvre_express(tmp_path):
    depot = copier("green-serveur/positif", tmp_path)
    (depot / "nginx.conf").write_text("server {\n  gzip on;\n}\n", encoding="utf-8")
    assert par_regle(scanner(depot), "green.compression-absente") == []


def test_serveur_sain():
    res = scanner(FIXTURES / "green-serveur/sain")
    assert par_regle(res, "green.compression-absente") == []
    assert par_regle(res, "green.cache-absent") == []  # no-store ciblé sur une route : légitime


def test_site_statique_limite():
    res = scanner(FIXTURES / "green-medias")
    assert any("aucun serveur" in l for l in res.limites)


# --- 4. Polling et saisie --------------------------------------------------------------------


def test_polling():
    res = scanner(FIXTURES / "green-requetes")
    polling = par_regle(res, "green.polling")
    assert [(c.fichier, c.ligne, c.severite_proposee) for c in polling] == [("app.js", 8, "majeure")]
    assert "5 s" in polling[0].indice  # l'horloge de la ligne 11 n'appelle pas le réseau


def test_polling_critique_et_indirect(tmp_path):
    (tmp_path / "app.js").write_text(
        "function maj() { charger(); }\nfunction charger() { $.getJSON('/api'); }\nsetInterval(maj, 1000);\n",
        encoding="utf-8",
    )
    polling = par_regle(scanner(tmp_path), "green.polling")
    assert [(c.ligne, c.severite_proposee) for c in polling] == [(3, "critique")]


def test_requete_saisie():
    res = scanner(FIXTURES / "green-requetes")
    assert emplacements(res, "green.requete-saisie") == {("app.js", 17)}  # le keyup temporisé est ignoré


def test_requete_saisie_attribut_html(tmp_path):
    (tmp_path / "index.html").write_text(
        '<input oninput="chercher(this.value)">\n<script>\nfunction chercher(q) { fetch("/s?q=" + q); }\n</script>\n',
        encoding="utf-8",
    )
    assert emplacements(scanner(tmp_path), "green.requete-saisie") == {("index.html", 1)}


# --- 5. Requêtes en boucle, lectures sans limite ---------------------------------------------


def test_requete_boucle():
    res = scanner(FIXTURES / "green-requetes")
    assert emplacements(res, "green.requete-boucle") == {("app.js", 32), ("routes.js", 12), ("stats.py", 3)}


def test_select_sans_limite():
    res = scanner(FIXTURES / "green-requetes")
    select = par_regle(res, "green.select-sans-limite")
    assert [(c.fichier, c.ligne, c.severite_proposee) for c in select] == [("routes.js", 4, "majeure")]


# --- 7. Interface sobre ----------------------------------------------------------------------


def test_defilement_infini():
    res = scanner(FIXTURES / "green-interface")
    assert emplacements(res, "green.defilement-infini") == {("fil.js", 4)}  # pas l'observateur d'images


def test_ecouteur_couteux():
    res = scanner(FIXTURES / "green-interface")
    assert emplacements(res, "green.ecouteur-couteux") == {("fil.js", 18)}


def test_capteurs():
    res = scanner(FIXTURES / "green-interface")
    capteurs = par_regle(res, "green.capteurs")
    assert [(c.ligne, c.severite_proposee) for c in capteurs] == [(24, "majeure")]  # pas la notification sur clic


def test_traceur_et_carrousel():
    res = scanner(FIXTURES / "green-interface")
    traceur = par_regle(res, "green.service-tiers")
    assert [(c.fichier, c.ligne, c.severite_proposee) for c in traceur] == [("index.html", 6, "majeure")]
    auto = emplacements(res, "green.lecture-auto")
    assert ("index.html", 9) in auto and ("fil.js", 32) in auto


def test_appel_ia():
    res = scanner(FIXTURES / "green-interface")
    ia = par_regle(res, "green.appel-ia")
    assert [(c.fichier, c.ligne) for c in ia] == [("assistant.js", 6)]
    assert "limite de tokens" in ia[0].indice


# --- Bonus : dossiers générés ----------------------------------------------------------------


def test_dossiers_generes(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist/app.js").write_text("x", encoding="utf-8")
    (tmp_path / "node_modules/lodash").mkdir(parents=True)
    res = scanner(tmp_path)
    assert {(c.fichier, c.severite_proposee) for c in par_regle(res, "green.dossier-genere")} == {
        ("dist/", "mineure"), ("node_modules/", "majeure"),
    }
    (tmp_path / ".gitignore").write_text("node_modules/\n/dist\n", encoding="utf-8")
    assert par_regle(scanner(tmp_path), "green.dossier-genere") == []


# --- Faux positifs : un site sobre ne produit aucun candidat ---------------------------------


def test_site_sobre_sans_candidat():
    res = scanner(FIXTURES / "green-sain")
    assert res.candidats == [], [(c.regle, c.fichier, c.ligne) for c in res.candidats]
    assert len(res.verifications) >= 15


def test_dossier_genere_gitignore_parent_et_tests(tmp_path):
    (tmp_path / "front/node_modules/react").mkdir(parents=True)
    (tmp_path / "front/.gitignore").write_text("node_modules\n", encoding="utf-8")
    (tmp_path / "tests/fixtures/mini/node_modules").mkdir(parents=True)
    (tmp_path / "back/dist").mkdir(parents=True)
    res = scanner(tmp_path)
    assert emplacements(res, "green.dossier-genere") == {("back/dist/", None)}


def test_select_par_identifiant_ignore(tmp_path):
    (tmp_path / "db.js").write_text(
        'db.query("SELECT * FROM users WHERE id = ?", [id]);\ndb.query("SELECT * FROM logs WHERE niveau = 1");\n',
        encoding="utf-8",
    )
    select = par_regle(scanner(tmp_path), "green.select-sans-limite")
    assert [(c.ligne, c.severite_proposee) for c in select] == [(2, "mineure")]


def test_noms_pypi_differents_du_module(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "google-api-python-client\ngoogle-auth-httplib2\nbeautifulsoup4\nuvicorn[standard]\n", encoding="utf-8"
    )
    (tmp_path / "main.py").write_text("from googleapiclient.discovery import build\nimport bs4\n", encoding="utf-8")
    assert par_regle(scanner(tmp_path), "green.dependance-inutilisee") == []


# --- Cas relevés sur audit-finale : chemins dynamiques, appels indirects, composants masqués -----


@pytest.fixture
def depot_indirect(tmp_path) -> Path:
    depot = copier("green-indirect", tmp_path)
    for i, taille in enumerate((900 * Ko, 1200 * Ko), 1):
        ecrire_png(depot / f"public/img/avatars/membre-{i}.png", 700, 700, taille)
    return depot


def test_asset_cite_par_chemin_dynamique(depot_indirect):
    res = scanner(depot_indirect)
    assert par_regle(res, "green.asset-inutilise") == []  # `avatars/<%= m.avatar %>` les utilise
    assert {c.fichier for c in par_regle(res, "green.image-lourde")} == {
        "public/img/avatars/membre-1.png", "public/img/avatars/membre-2.png",
    }


def test_image_surdimensionnee_chemin_dynamique(depot_indirect):
    surdim = par_regle(scanner(depot_indirect), "green.image-surdimensionnee")
    assert [(c.fichier, c.ligne) for c in surdim] == [("views/liste.ejs", 11)]
    assert "2 images" in surdim[0].indice and "700 px de large pour 48 px" in surdim[0].indice


def test_requete_boucle_via_fonction_mais_pas_au_clic(depot_indirect):
    res = scanner(depot_indirect)
    boucles = par_regle(res, "green.requete-boucle")
    assert [(c.fichier, c.ligne) for c in boucles] == [("routes/trajets.js", 11)]
    assert "geocoder" in boucles[0].indice


def test_select_etoile_prefixe_et_cle_unique(depot_indirect):
    select = par_regle(scanner(depot_indirect), "green.select-sans-limite")
    assert [(c.fichier, c.ligne) for c in select] == [("routes/trajets.js", 10)]  # pas la lecture par e-mail


def test_font_awesome_pour_deux_icones(depot_indirect):
    lourdes = par_regle(scanner(depot_indirect), "green.dependance-lourde")
    fa = [c for c in lourdes if "Font Awesome" in c.indice]
    assert [(c.fichier, c.ligne) for c in fa] == [("views/liste.ejs", 4)]
    assert "2 icône(s)" in fa[0].indice and "non minifiée" not in fa[0].indice


def test_composant_masque(depot_indirect):
    masque = par_regle(scanner(depot_indirect), "green.composant-masque")
    assert [(c.fichier, c.ligne) for c in masque] == [("public/js/carte.js", 1)]
    assert ".carte" in masque[0].indice


def test_session_systematique(depot_indirect):
    sessions = par_regle(scanner(depot_indirect), "green.session-systematique")
    assert [(c.fichier, c.ligne) for c in sessions] == [("server.js", 8)]
    assert "resave" in sessions[0].indice


def test_petites_images_sans_lazy_ignorees(tmp_path):
    (tmp_path / "index.html").write_text(
        '<img src="logo.svg">\n<img src="vague.svg">\n<img src="photo.jpg">\n', encoding="utf-8"
    )
    (tmp_path / "logo.svg").write_text("<svg/>", encoding="utf-8")
    (tmp_path / "vague.svg").write_text("<svg/>", encoding="utf-8")
    ecrire_binaire(tmp_path / "photo.jpg", 80 * Ko, b"\xff\xd8")
    assert emplacements(scanner(tmp_path), "green.lazy-loading") == {("index.html", 3)}


# --- Sous-agents enquêteurs « front » et « back » ---------------------------------------------


def test_sous_agents_declares():
    from auditor import enqueteur

    sous = enqueteur.sous_enqueteurs(greenit)
    assert [nom for nom, _, _ in sous] == ["front", "back"]
    for nom, consigne, cible in sous:
        assert consigne.strip() and len(consigne.splitlines()) <= 20  # règle d'or n°7
        assert f"« {nom} »" in consigne
        assert callable(cible.FICHIERS_ENQUETEUR)


def test_repartition_front_back():
    from auditor import enqueteur

    inv = Inventaire(FIXTURES / "green-indirect")
    fichiers = {nom: enqueteur.fichiers_pour("greenit", inv, cible) for nom, _, cible in enqueteur.sous_enqueteurs(greenit)}
    assert fichiers == {
        "front": ["public/css/style.css", "public/js/carte.js", "views/liste.ejs"],
        "back": ["routes/trajets.js", "server.js"],
    }
    assert sorted(greenit.FICHIERS_ENQUETEUR(inv)) == sorted(fichiers["front"] + fichiers["back"])  # repli


def test_repartition_js_sans_dossier_parlant(tmp_path):
    (tmp_path / "index.html").write_text('<script src="interface.js" defer></script>\n', encoding="utf-8")
    (tmp_path / "interface.js").write_text("const x = 1;\n", encoding="utf-8")                 # chargé par la page
    (tmp_path / "widget.js").write_text("document.body.append('x');\n", encoding="utf-8")      # API du navigateur
    (tmp_path / "index.js").write_text('const app = require("express")();\napp.listen(3000);\n', encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/index.test.js").write_text("test('x', () => {});\n", encoding="utf-8")  # jamais envoyé
    (tmp_path / "README.md").write_text("# Projet\n", encoding="utf-8")
    assert greenit._repartition(Inventaire(tmp_path)) == {
        "front": ["index.html", "interface.js", "widget.js"],
        "back": ["index.js"],
    }
