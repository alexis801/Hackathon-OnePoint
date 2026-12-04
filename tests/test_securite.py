"""Tests de l'axe sécurité (P2), sans LLM ni réseau. Voir docs/securite.md."""

from __future__ import annotations

import re
import shutil
import time
from pathlib import Path

import pytest

from auditeur.axes import securite
from auditeur.contrat import Inventaire, ResultatScan

RACINE = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
SENSIBLE = FIXTURES / "sec-fichier-sensible"
ENV_POSITIF = FIXTURES / "sec-env-hors-gitignore" / "positif"
ENV_SAIN = FIXTURES / "sec-env-hors-gitignore" / "sain"


def scanner(chemin: Path) -> ResultatScan:
    return securite.trouver_candidats(Inventaire(chemin))


def par_regle(res: ResultatScan, regle: str) -> dict[str, object]:
    return {c.fichier: c for c in res.candidats if c.regle == regle}


# --- Interface (contrat §2) --------------------------------------------------------


def test_interface_du_module():
    assert securite.AXE == "securite"
    assert callable(securite.trouver_candidats)
    assert isinstance(securite.CONSIGNE_JUGE, str) and securite.CONSIGNE_JUGE.strip()
    assert isinstance(securite.CONSIGNE_ENQUETEUR, str) and securite.CONSIGNE_ENQUETEUR.strip()
    res = scanner(SENSIBLE)
    assert isinstance(res, ResultatScan)
    for c in res.candidats:
        assert c.axe == "securite"
        assert c.source == "scanner:securite"
        assert c.regle.startswith("sec.")


def test_deterministe():
    assert scanner(SENSIBLE).model_dump_json() == scanner(SENSIBLE).model_dump_json()


def test_candidats_citent_des_fichiers_de_l_inventaire():
    inv = Inventaire(SENSIBLE)
    for c in securite.trouver_candidats(inv).candidats:
        assert c.fichier in inv.fichiers or c.fichier in inv.assets


# --- sec.fichier-sensible ---------------------------------------------------------------


def test_fichier_sensible_positifs():
    trouves = par_regle(scanner(SENSIBLE), "sec.fichier-sensible")
    attendus = {
        ".env": "critique",
        "config/.env.production": "critique",
        "certs/serveur.pem": "critique",
        "certs/serveur.key": "critique",
        "certs/client.p12": "critique",
        "ssh/id_rsa": "critique",
        "data/app.db": "majeure",
        "data/cache.sqlite3": "majeure",
    }
    assert set(trouves) == set(attendus)
    for fichier, severite in attendus.items():
        c = trouves[fichier]
        assert c.certain is True
        assert c.ligne is None
        assert c.severite_proposee == severite
        assert c.correction_proposee
        assert c.reference


def test_fichier_sensible_bases_sont_des_assets():
    """.db et .sqlite3 sont rangés dans inv.assets : la règle doit les y chercher."""
    inv = Inventaire(SENSIBLE)
    assert "data/app.db" in inv.assets and "data/app.db" not in inv.fichiers


@pytest.mark.parametrize("sain", [
    ".env.example", ".env.sample", ".env.template", ".env.dist",
    "certs/public.pem", "ssh/id_rsa.pub", "src/db.js", "src/keys.md", "package.json",
])
def test_fichier_sensible_cas_sains(sain):
    assert sain not in par_regle(scanner(SENSIBLE), "sec.fichier-sensible")


def test_fichier_sensible_env_montre_les_noms_pas_les_valeurs():
    c = par_regle(scanner(SENSIBLE), "sec.fichier-sensible")[".env"]
    assert "DB_PASSWORD" in c.extrait and "API_TOKEN" in c.extrait
    assert "factice-pour-les-tests-42" not in c.extrait


# --- sec.env-hors-gitignore ------------------------------------------------------------


def test_env_hors_gitignore_positif():
    trouves = par_regle(scanner(ENV_POSITIF), "sec.env-hors-gitignore")
    assert list(trouves) == [".gitignore"]
    c = trouves[".gitignore"]
    assert c.certain is True
    assert c.severite_proposee == "majeure"  # un vrai .env est commité
    assert c.correction_proposee


def test_env_hors_gitignore_sain():
    assert not par_regle(scanner(ENV_SAIN), "sec.env-hors-gitignore")


def _copie(src: Path, dest: Path) -> Path:
    shutil.copytree(src, dest)
    return dest


@pytest.mark.parametrize("motif", [".env", "/.env", ".env*", "*.env", "**/.env", ".env   ", ".e?v"])
def test_env_hors_gitignore_motifs_qui_couvrent(tmp_path, motif):
    depot = _copie(ENV_POSITIF, tmp_path / "depot")
    (depot / ".gitignore").write_text(f"# secrets\nnode_modules/\n{motif}\n")
    assert not par_regle(scanner(depot), "sec.env-hors-gitignore")


@pytest.mark.parametrize("contenu", ["# .env\nnode_modules/\n", ".env/\n", "config/.env\n", ".env\n!.env\n"])
def test_env_hors_gitignore_motifs_qui_ne_couvrent_pas(tmp_path, contenu):
    depot = _copie(ENV_POSITIF, tmp_path / "depot")
    (depot / ".gitignore").write_text(contenu)
    assert ".gitignore" in par_regle(scanner(depot), "sec.env-hors-gitignore")


def test_env_hors_gitignore_sans_gitignore_cite_le_env(tmp_path):
    depot = _copie(ENV_POSITIF, tmp_path / "depot")
    (depot / ".gitignore").unlink()
    trouves = par_regle(scanner(depot), "sec.env-hors-gitignore")
    assert list(trouves) == [".env"]


def test_env_hors_gitignore_dotenv_seul_est_mineur(tmp_path):
    depot = _copie(ENV_SAIN, tmp_path / "depot")
    (depot / ".gitignore").unlink()
    (depot / ".env.example").unlink()
    trouves = par_regle(scanner(depot), "sec.env-hors-gitignore")
    assert list(trouves) == ["package.json"]
    assert trouves["package.json"].severite_proposee == "mineure"


def test_env_hors_gitignore_projet_sans_env(tmp_path):
    (tmp_path / "index.js").write_text("console.log('bonjour');\n")
    assert not par_regle(scanner(tmp_path), "sec.env-hors-gitignore")


# --- verifications, robustesse ---------------------------------------------------------------


def test_chaque_regle_apparait_dans_verifications():
    res = scanner(SENSIBLE)
    texte = "\n".join(res.verifications)
    assert "fichiers sensibles commités" in texte
    assert ".env couvert par le .gitignore" in texte
    assert len(res.verifications) >= len(securite.REGLES)


def test_depot_vide(tmp_path):
    res = scanner(tmp_path)
    assert isinstance(res, ResultatScan)
    assert res.candidats == []


def test_regle_qui_plante_devient_une_limite(monkeypatch):
    def _regle_boum(inv, res):
        res.candidats.append(securite._candidat(
            "sec.boum", "partiel", ".env", None, "", "", "mineure", "", ""))
        raise RuntimeError("boum")

    monkeypatch.setattr(securite, "REGLES", [("sec.boum", _regle_boum)] + list(securite.REGLES))
    res = scanner(SENSIBLE)
    assert any("sec.boum" in l and "erreur interne" in l for l in res.limites)
    assert not [c for c in res.candidats if c.regle == "sec.boum"]  # résultats partiels annulés
    assert par_regle(res, "sec.fichier-sensible")  # les autres règles tournent quand même


def test_inventaire_qui_plante_ne_leve_pas():
    class InventaireCasse:
        def __getattr__(self, nom):
            raise OSError("disque débranché")

    res = securite.trouver_candidats(InventaireCasse())
    assert isinstance(res, ResultatScan)
    assert res.limites


def test_fichier_illisible_va_dans_limites(monkeypatch):
    inv = Inventaire(SENSIBLE)
    monkeypatch.setattr(inv, "lire", lambda f: "")
    res = securite.trouver_candidats(inv)
    assert any(".env" in l and "illisible" in l for l in res.limites)
    assert ".env" in par_regle(res, "sec.fichier-sensible")  # le nom suffit à signaler


def test_duree_inferieure_a_5_secondes():
    debut = time.monotonic()
    for chemin in (SENSIBLE, ENV_POSITIF, ENV_SAIN):
        scanner(chemin)
    assert time.monotonic() - debut < 5


# --- Masquage ----------------------------------------------------------------------------


def test_masquer_secret():
    assert securite.masquer_secret("abcdefgh") == "abcd****"
    assert securite.masquer_secret("abc") == "****"


def test_candidat_masque_toujours_extrait_et_indice():
    c = securite._candidat("sec.test", "t", "f", 1, 'api_key = "sk_live_abcdefghijklmnop"',
                           "password=motdepasse123", "mineure", "", "")
    assert "sk_live_abcdefghijklmnop" not in c.extrait
    assert "motdepasse123" not in c.indice


@pytest.mark.parametrize("chemin", [SENSIBLE, ENV_POSITIF])
def test_aucune_valeur_du_env_en_clair(chemin):
    json = scanner(chemin).model_dump_json()
    for fichier in sorted(chemin.rglob(".env*")):
        for ligne in fichier.read_text().splitlines():
            valeur = ligne.partition("=")[2].strip()
            if len(valeur) > 4:
                assert valeur not in json, f"{fichier.name} : valeur en clair"


# --- Cohérence de la documentation -----------------------------------------------------------


def identifiants_regles() -> set[str]:
    source = Path(securite.__file__).read_text(encoding="utf-8")
    ids = set(re.findall(r"[\"'](sec\.[a-z0-9-]+)[\"']", source))
    ids |= {regle for regle, _ in securite.REGLES}
    return ids


def test_regles_documentees():
    ids = identifiants_regles()
    assert {"sec.fichier-sensible", "sec.env-hors-gitignore"} <= ids
    doc = (RACINE / "docs" / "securite.md").read_text(encoding="utf-8")
    changelog = (RACINE / "CHANGELOG.md").read_text(encoding="utf-8")
    manquants_doc = sorted(i for i in ids if i not in doc)
    manquants_changelog = sorted(i for i in ids if i not in changelog)
    assert not manquants_doc, f"absents de docs/securite.md : {manquants_doc}"
    assert not manquants_changelog, f"absents de CHANGELOG.md : {manquants_changelog}"
