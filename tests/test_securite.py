"""Tests de l'axe sécurité (P2), sans LLM ni réseau. Voir docs/securite.md."""

from __future__ import annotations

import json as json_module
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from auditor.axes import securite
from auditor.contrat import Inventaire, ResultatScan

RACINE = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
SENSIBLE = FIXTURES / "sec-fichier-sensible"
ENV_POSITIF = FIXTURES / "sec-env-hors-gitignore" / "positif"
ENV_SAIN = FIXTURES / "sec-env-hors-gitignore" / "sain"
SECRET = FIXTURES / "sec-secret-en-dur"
SQL = FIXTURES / "sec-sql-concat"
XSS = FIXTURES / "sec-xss"
EXEC = FIXTURES / "sec-exec-commande"
HASH = FIXTURES / "sec-hash-faible"
VULN = FIXTURES / "sec-dependance-vulnerable"
ABANDON = FIXTURES / "sec-dependance-abandonnee"
NON_FIGEE = FIXTURES / "sec-version-non-figee"


@pytest.fixture(autouse=True)
def sans_outils_externes(monkeypatch):
    """Résultats reproductibles et aucun réseau : gitleaks et npm sont considérés absents,
    sauf dans les tests qui les simulent."""
    vrai_which = shutil.which

    def which(nom, *args, **kwargs):
        return None if nom in ("gitleaks", "npm") else vrai_which(nom, *args, **kwargs)

    monkeypatch.setattr(securite.shutil, "which", which)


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


# --- Consignes LLM (docs/securite.md §8) ------------------------------------------------

CONSIGNES = {"CONSIGNE_JUGE": securite.CONSIGNE_JUGE, "CONSIGNE_ENQUETEUR": securite.CONSIGNE_ENQUETEUR}
SEVERITES = ("critique", "majeure", "mineure")


def champs_cites(consigne: str) -> set[str]:
    """Noms de champs JSON cités : identifiants snake_case (`vrai_probleme`) et mots suivis de ` = `."""
    snake = re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", consigne)
    affectes = re.findall(r"\b([a-z_]+)\s*=(?!=)", consigne)
    return set(snake) | set(affectes)


@pytest.mark.parametrize("nom", CONSIGNES)
def test_consigne_courte(nom):
    consigne = CONSIGNES[nom]
    assert consigne.strip()
    assert len(consigne.splitlines()) <= 20, f"{nom} : {len(consigne.splitlines())} lignes"


@pytest.mark.parametrize("nom", CONSIGNES)
def test_consigne_sans_motif_de_secret(nom):
    from auditor.masquage import masquer

    assert masquer(CONSIGNES[nom]) == CONSIGNES[nom]


@pytest.mark.parametrize("nom", CONSIGNES)
def test_consigne_ne_repete_pas_le_preambule(nom):
    from auditor import enqueteur, juge

    preambules = juge.PREAMBULE + "\n" + enqueteur.PREAMBULE.format(prefixe="sec")
    for ligne in preambules.splitlines():
        if ligne.strip():
            assert ligne.strip() not in CONSIGNES[nom]


def test_consigne_juge_cite_les_champs_du_verdict():
    from auditor.contrat import Verdict

    consigne = securite.CONSIGNE_JUGE
    assert "vrai_probleme" in consigne
    for severite in SEVERITES:
        assert re.search(rf"^- {severite} :", consigne, re.M), severite
    cites = champs_cites(consigne)
    assert {"vrai_probleme", "severite"} <= cites
    assert cites <= set(Verdict.model_fields), cites - set(Verdict.model_fields)


def test_consigne_juge_se_construit():
    from auditor import juge

    complete = juge.consigne_juge(securite.CONSIGNE_JUGE)
    assert complete.startswith(juge.PREAMBULE)
    assert complete.endswith(securite.CONSIGNE_JUGE.strip())


def test_consigne_enqueteur_cite_le_prefixe_et_les_champs():
    from auditor.contrat import ConstatEnqueteur

    consigne = securite.CONSIGNE_ENQUETEUR
    assert "sec." in consigne
    for severite in SEVERITES:
        assert re.search(rf"^- {severite} :", consigne, re.M), severite
    cites = champs_cites(consigne)
    assert cites <= set(ConstatEnqueteur.model_fields), cites - set(ConstatEnqueteur.model_fields)
    # Chaque identifiant proposé est préfixé par sec. et en kebab-case.
    identifiants = re.findall(r"^- (sec\.\S+) :", consigne, re.M)
    assert identifiants
    for regle in identifiants:
        assert re.fullmatch(r"sec\.[a-z0-9]+(?:-[a-z0-9]+)*", regle), regle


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
    assert "requêtes SQL construites par concaténation ou interpolation" in texte
    assert "rendu HTML non échappé d'une valeur dynamique" in texte
    assert "exécution de commande ou de code avec une valeur dynamique" in texte
    assert "chemin de fichier construit depuis l'entrée utilisateur" in texte
    assert "CORS ouvert à toutes les origines" in texte
    assert "cookies sans HttpOnly ou Secure" in texte
    assert "conteneurs en root ou privilégiés" in texte
    assert "mode debug actif" in texte
    assert "mots de passe hachés en MD5/SHA1 ou comparés en clair" in texte
    assert "dépendances aux versions vulnérables connues" in texte
    assert "dépendances dépréciées ou abandonnées" in texte
    assert "versions de dépendances non figées" in texte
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
    for chemin in (SENSIBLE, ENV_POSITIF, ENV_SAIN, SECRET, SQL, XSS, EXEC, CHEMIN, CORS, COOKIE, DOCKER, DEBUG,
                   HASH, VULN, ABANDON, NON_FIGEE):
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
    assert {
        "sec.fichier-sensible", "sec.env-hors-gitignore", "sec.secret-en-dur", "sec.sql-concat",
        "sec.xss", "sec.exec-commande", "sec.chemin-entree", "sec.cors-ouvert", "sec.cookie-sans-httponly",
        "sec.docker-root", "sec.debug-actif", "sec.hash-faible", "sec.dependance-vulnerable",
        "sec.dependance-abandonnee", "sec.version-non-figee",
    } <= ids
    doc = (RACINE / "docs" / "securite.md").read_text(encoding="utf-8")
    changelog = (RACINE / "CHANGELOG.md").read_text(encoding="utf-8")
    manquants_doc = sorted(i for i in ids if i not in doc)
    manquants_changelog = sorted(i for i in ids if i not in changelog)
    assert not manquants_doc, f"absents de docs/securite.md : {manquants_doc}"
    assert not manquants_changelog, f"absents de CHANGELOG.md : {manquants_changelog}"


# --- sec.secret-en-dur ---------------------------------------------------------------------------

# (fichier, ligne) -> valeur factice de la fixture commitée.
SECRETS_FIXTURE = {
    ("src/config.js", 2): "factice-pour-les-tests-42",
    ("src/config.js", 3): "cle-factice-9f8e7d6c",
    ("src/db.py", 4): "factice-mdp-123",
    ("src/db.py", 5): "factice-secret-django-0001",
    ("config/settings.yml", 4): "factice-yaml-mdp-77",
    ("docker-compose.yml", 6): "factice-compose-55",
    ("public/js/app.js", 2): "factice-front-cle-31",
    ("test/auth.spec.js", 2): "factice-test-mdp-99",
    ("Dockerfile", 3): "factice-docker-jeton-8",
}


def secrets_en_dur(res: ResultatScan) -> dict[tuple[str, int], object]:
    return {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.secret-en-dur"}


def test_secret_en_dur_positifs_et_cas_sains():
    """Ensemble exact : chaque positif est trouvé, aucun cas sain de la fixture n'est signalé."""
    trouves = secrets_en_dur(scanner(SECRET))
    assert set(trouves) == set(SECRETS_FIXTURE)
    for c in trouves.values():
        assert c.certain is False  # affectations et URL : le juge tranche
        assert c.correction_proposee and c.reference


@pytest.mark.parametrize("sain", ["README.md", ".env", "views/login.html", "locales/fr.json"])
def test_secret_en_dur_fichiers_sains(sain):
    assert sain not in {f for f, _ in secrets_en_dur(scanner(SECRET))}


def test_secret_en_dur_exemple_aws_officiel_ecarte():
    """AKIAIOSFODNN7EXAMPLE (exemple de la documentation AWS) est une valeur d'exemple : cas sain."""
    assert ("src/config.js", 4) not in secrets_en_dur(scanner(SECRET))


def test_secret_en_dur_severites():
    trouves = secrets_en_dur(scanner(SECRET))
    assert trouves[("src/config.js", 2)].severite_proposee == "critique"
    assert trouves[("test/auth.spec.js", 2)].severite_proposee == "majeure"  # fichier de test du dépôt
    front = trouves[("public/js/app.js", 2)]
    assert front.severite_proposee == "critique"
    assert "navigateur" in front.indice


def test_secret_en_dur_extrait_masque():
    trouves = secrets_en_dur(scanner(SECRET))
    for cle, valeur in SECRETS_FIXTURE.items():
        c = trouves[cle]
        assert valeur not in c.extrait and valeur not in c.indice
        if cle == ("src/db.py", 4):
            # URL affectée à DATABASE_URL : le filet auditor.masquage masque toute la valeur.
            assert c.extrait == 'DATABASE_URL = "post****"'
        else:
            assert valeur[:4] + "****" in c.extrait, c.extrait


def test_secret_en_dur_aucun_secret_en_clair():
    json = scanner(SECRET).model_dump_json()
    for valeur in list(SECRETS_FIXTURE.values()) + ["factice-env-1234", "factice-readme-123"]:
        assert valeur not in json, valeur


def test_secret_en_dur_dans_verifications_et_limites():
    res = scanner(SECRET)
    assert any(v.startswith("secrets en dur") for v in res.verifications)
    assert any("gitleaks absent" in l for l in res.limites)


def _jetons_generes() -> dict[str, str]:
    """Jetons au format réaliste, construits par concaténation : jamais écrits en entier dans le dépôt."""
    return {
        "aws": "AKIA" + "Q7R3" * 4,
        "stripe": "sk_" + "live_" + "a1B2" * 6,
        "stripe_rk": "rk_" + "live_" + "c3D4" * 6,
        "github": "gh" + "p_" + "A1b2C3d4" * 4 + "E5f6",
        "github_pat": "github" + "_pat_" + "11ABCDEFG0" + "a1b2c3d4e5" * 4,
        "slack": "xo" + "xb-" + "1234567890-" + "abcdefABCDEF1234",
        "google": "AI" + "za" + "Sy" + "A1b2C3d4E5" * 3 + "f6g",
    }


def test_secret_en_dur_jetons_generes(tmp_path):
    jetons = _jetons_generes()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "cles.js").write_text("".join(f'const {n} = "{v}";\n' for n, v in jetons.items()))
    entete = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    pied = "-----END " + "RSA PRIVATE" + " KEY-----"
    corps = "MIIEowIBAAKCAQEA" + "q9w8e7r6t5y4" * 3
    (tmp_path / "deploy.yml").write_text(f"cle: |\n  {entete}\n  {corps}\n  {pied}\n")
    (tmp_path / "cle.ts").write_text(f'export const CLE = "{entete}\\n{corps}\\n{pied}";\n')

    res = scanner(tmp_path)
    trouves = secrets_en_dur(res)
    attendus = {("src/cles.js", n) for n in range(1, len(jetons) + 1)} | {("deploy.yml", 2), ("cle.ts", 1)}
    assert set(trouves) == attendus
    for n, valeur in enumerate(jetons.values(), 1):
        c = trouves[("src/cles.js", n)]
        assert c.certain is True
        assert c.severite_proposee == "critique"
        assert valeur[:4] + "****" in c.extrait, c.extrait
    assert "clé privée" in trouves[("deploy.yml", 2)].indice
    json = res.model_dump_json()
    for valeur in list(jetons.values()) + [corps]:
        assert valeur not in json


def test_secret_en_dur_une_ligne_un_candidat(tmp_path):
    (tmp_path / "app.py").write_text('password = "factice-mdp-aaaa1"; token = "factice-jeton-bbbb2"\n')
    res = scanner(tmp_path)
    trouves = [c for c in res.candidats if c.regle == "sec.secret-en-dur"]
    assert len(trouves) == 1
    assert "fact****" in trouves[0].extrait
    json = res.model_dump_json()
    assert "factice-mdp-aaaa1" not in json and "factice-jeton-bbbb2" not in json


@pytest.mark.parametrize("ligne", [
    'password = os.environ.get("DB_PASSWORD", "")',
    "const token = process.env.TOKEN || '';",
    'API_KEY = "${API_KEY}"',
    'password: "{{ vault_db_password }}"',
    'secret = "xxxxxxxxxxxxxxxx"',
    'apiKey: "your_api_key_here"',
    'password = "********"',
    'SECRET_KEY = "dummy-secret-key"',
    'token_url = "https://auth.exemple.org/token"',
    'password_label = "Mot de passe"',
    'secret_name = "mon-secret-k8s"',
    "<input type=\"password\" name=\"password\" value=\"\">",
    'Token: "#dddddd",',
    '_TOKEN_RE = r"[A-Z]\\w*"',
])
def test_secret_en_dur_faux_positifs_ecartes(tmp_path, ligne):
    (tmp_path / "app.py").write_text(ligne + "\n")
    assert not secrets_en_dur(scanner(tmp_path))


@pytest.mark.parametrize("fichier, ligne", [
    ("wp-config.php", "define('DB_PASSWORD', 'factice-php-123');"),
    ("config.php", "$cfg = ['password' => 'factice-php-456'];"),
    ("client.ts", 'private apiKey: string = "factice-ts-789";'),
    ("main.go", 'token := "factice-go-0123"'),
    ("app.py", 'config["secret"] = "factice-dict-456"'),
    ("app.py", "PASSWORD = b'factice-octets-1'"),
    ("application.properties", "spring.datasource.password=factice-prop-1"),
    ("deploy/.npmrc", "//registry.npmjs.org/:_authToken=factice-npm-jeton-2"),
])
def test_secret_en_dur_syntaxes(tmp_path, fichier, ligne):
    chemin = tmp_path / fichier
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text("# fixture\n" + ligne + "\n")
    res = scanner(tmp_path)
    assert set(secrets_en_dur(res)) == {(fichier, 2)}
    valeur = re.findall(r"factice-[\w-]+", ligne)[0]
    assert valeur not in res.model_dump_json()


# --- gitleaks (simulé : l'outil n'est jamais lancé pour de vrai) ---------------------------------


def _faux_gitleaks(monkeypatch, rapport=None, code=1, exception=None):
    """Fait croire que gitleaks est installé ; renvoie la liste des appels à subprocess.run."""
    appels = []

    def faux_run(cmd, **kwargs):
        appels.append((cmd, kwargs))
        if exception is not None:
            raise exception
        Path(cmd[cmd.index("--report-path") + 1]).write_text(json_module.dumps(rapport or []))
        return subprocess.CompletedProcess(cmd, code, "", "")

    monkeypatch.setattr(securite.shutil, "which", lambda nom, *a, **k: "/usr/bin/gitleaks" if nom == "gitleaks" else None)
    monkeypatch.setattr(securite.subprocess, "run", faux_run)
    return appels


def _fuite(fichier: str, ligne: int, match: str = "REDACTED", secret: str = "REDACTED") -> dict:
    return {"File": fichier, "StartLine": ligne, "RuleID": "generic-api-key",
            "Description": "Generic API Key", "Match": match, "Secret": secret}


def test_gitleaks_resultats_convertis_et_masques(monkeypatch):
    racine = Inventaire(SECRET).racine
    en_clair = "factice-gitleaks-77"
    appels = _faux_gitleaks(monkeypatch, rapport=[
        _fuite(str(racine / "src/config.js"), 12, f'passwordMinLength = "{en_clair}"', en_clair),
        _fuite(str(racine / "src/config.js"), 2),  # doublon d'un constat regex
        _fuite(str(racine / ".env"), 1),  # .env : couvert par sec.fichier-sensible
        _fuite("/ailleurs/hors-depot.js", 1),  # hors inventaire
    ])
    res = scanner(SECRET)

    cmd, kwargs = appels[0]
    assert cmd[:2] == ["/usr/bin/gitleaks", "detect"]
    assert {"--no-git", "--redact", "--no-banner"} <= set(cmd)
    assert kwargs.get("timeout") and not kwargs.get("shell")

    trouves = secrets_en_dur(res)
    assert set(trouves) == set(SECRETS_FIXTURE) | {("src/config.js", 12)}
    assert "gitleaks" in trouves[("src/config.js", 12)].indice
    assert en_clair not in res.model_dump_json()
    assert not any("gitleaks" in l for l in res.limites)
    assert any("gitleaks" in v for v in res.verifications if v.startswith("secrets en dur"))


@pytest.mark.parametrize("exception, code", [
    (subprocess.TimeoutExpired("gitleaks", 4), 1),
    (OSError("introuvable"), 1),
    (None, 2),
])
def test_gitleaks_en_erreur_repli_sur_regex(monkeypatch, exception, code):
    _faux_gitleaks(monkeypatch, exception=exception, code=code)
    res = scanner(SECRET)
    assert any("gitleaks" in l and "repli sur regex" in l for l in res.limites)
    assert set(secrets_en_dur(res)) == set(SECRETS_FIXTURE)


# --- sec.sql-concat ------------------------------------------------------------------------------

# (fichier, ligne) -> sévérité proposée attendue dans la fixture commitée.
SQL_FIXTURE = {
    ("routes/users.js", 8): "majeure",  # concaténation, aucune entrée utilisateur proche
    ("routes/users.js", 14): "majeure",  # template literal sur plusieurs lignes
    ("routes/users.js", 20): "critique",  # + req.params.id
    ("routes/users.js", 26): "critique",  # `${nom}`, nom lu dans req.query
    ("routes/users.js", 31): "critique",  # concaténation poursuivie à la ligne suivante
    ("app.py", 14): "majeure",  # .format()
    ("app.py", 15): "majeure",  # "UPDATE " + table + " SET …"
    ("app.py", 22): "critique",  # f-string, request.args
    ("app.py", 30): "critique",  # opérateur %
    ("db.php", 5): "critique",  # "… $id"
    ("db.php", 6): "critique",  # "…" . $_GET['id']
    ("db.php", 7): "critique",  # sprintf("… '%s'", $_POST['nom'])
    ("src/UserDao.java", 13): "majeure",
    ("test/users.test.js", 3): "majeure",  # fichier de test : plafonné à majeure
}


def sql_concat(res: ResultatScan) -> dict[tuple[str, int], object]:
    return {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.sql-concat"}


def test_sql_concat_positifs_et_cas_sains():
    """Ensemble exact : chaque positif est trouvé, aucun cas sain de la fixture n'est signalé."""
    trouves = sql_concat(scanner(SQL))
    assert set(trouves) == set(SQL_FIXTURE)
    for cle, severite in SQL_FIXTURE.items():
        c = trouves[cle]
        assert c.severite_proposee == severite, cle
        assert c.certain is False  # le juge tranche
        assert c.titre.startswith("Requête SQL construite")
        assert "paramètre" in c.correction_proposee or "préparée" in c.correction_proposee
        assert c.reference == "OWASP A03, CWE-89"


@pytest.mark.parametrize("sain", ["README.md", "sain/requetes.ts"])
def test_sql_concat_fichiers_sains(sain):
    assert sain not in {f for f, _ in sql_concat(scanner(SQL))}


def test_sql_concat_indices():
    trouves = sql_concat(scanner(SQL))
    assert "req.params.id concaténé dans une requête SQL" in trouves[("routes/users.js", 20)].indice
    assert "template literal" in trouves[("routes/users.js", 26)].indice
    assert "req.query.nom" in trouves[("routes/users.js", 26)].indice  # source à la ligne précédente
    assert "req.body.email" in trouves[("routes/users.js", 31)].indice
    assert "req.body.email" in trouves[("routes/users.js", 31)].extrait  # la ligne suivante est citée
    assert "f-string" in trouves[("app.py", 22)].indice
    assert "opérateur %" in trouves[("app.py", 30)].indice
    assert ".format(" in trouves[("app.py", 14)].indice
    assert "$id interpolé" in trouves[("db.php", 5)].indice
    assert "$_GET['id'] concaténé" in trouves[("db.php", 6)].indice
    assert "sprintf" in trouves[("db.php", 7)].indice
    assert "fichier de test" in trouves[("test/users.test.js", 3)].indice


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", 'db.query("SELECT * FROM t WHERE id = " + id);'),
    ("a.js", "db.query('SELECT nom, email FROM t WHERE nom = \"' + nom + '\"');"),
    ("a.js", 'db.query(colonnes + " FROM t WHERE id = 1");'),
    ("a.ts", "const q = `DELETE FROM t WHERE id = ${id}`;"),
    ("a.vue", "api.query(`UPDATE t SET nom = '${nom}' WHERE id = 1`);"),
    ("a.py", 'cur.execute(f"SELECT * FROM t WHERE id = {uid}")'),
    ("a.py", "cur.execute(F'UPDATE t SET nom = {nom} WHERE id = 1')"),
    ("a.py", 'q = f"""SELECT * FROM t WHERE id = {uid}"""'),
    ("a.py", 'cur.execute("SELECT * FROM t WHERE id = %s" % uid)'),
    ("a.py", 'cur.execute("SELECT * FROM t WHERE id = {}".format(uid))'),
    ("a.py", "cur.execute(\"INSERT INTO t (nom) VALUES ('\" + nom + \"')\")"),
    ("a.php", '$r = mysqli_query($c, "SELECT * FROM t WHERE id = {$id}");'),
    ("a.php", '$r = mysqli_query($c, "DELETE FROM t WHERE id = " . $id);'),
    ("a.php", "$r = mysqli_query($c, 'SELECT * FROM t WHERE id = ' . $id);"),
    ("Repo.java", 'stmt.executeQuery("SELECT * FROM t WHERE id = " + id);'),
    ("main.go", "db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE nom = '%s'\", nom))"),
    ("a.js", 'sql += " WHERE id = " + id;'),
])
def test_sql_concat_syntaxes(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text("// fixture\n" + ligne + "\n")
    trouves = sql_concat(scanner(tmp_path))
    assert set(trouves) == {(fichier, 2)}
    assert trouves[(fichier, 2)].severite_proposee == "majeure"  # aucune entrée utilisateur visible


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", 'db.query("SELECT * FROM t WHERE id = ?", [id]);'),
    ("a.js", 'client.query("SELECT * FROM t WHERE id = $1", [id]);'),
    ("a.py", 'cur.execute("SELECT * FROM t WHERE id = %s", (uid,))'),
    ("a.py", 'cur.execute("SELECT * FROM t WHERE id = :id", {"id": uid})'),
    ("a.py", 'q = f"SELECT * FROM t WHERE id = {{id}}"'),
    ("a.js", 'const q = "SELECT * FROM t " + "WHERE id = 1";'),
    ("a.js", 'const q = "SELECT * FROM t WHERE id = " + 42;'),
    ("a.js", "const q = `SELECT * FROM t WHERE id = 1`;"),
    ("a.js", "await sql`SELECT * FROM t WHERE id = ${id}`;"),
    ("a.ts", "await SQL`SELECT * FROM t WHERE id = ${id}`;"),
    ("a.ts", "await prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}`;"),
    ("a.js", '// db.query("SELECT * FROM t WHERE id = " + id);'),
    ("a.js", ' * db.query("SELECT * FROM t WHERE id = " + id);'),
    ("a.py", '# cur.execute(f"SELECT * FROM t WHERE id = {uid}")'),
    ("a.php", "$r = $pdo->query('SELECT * FROM t WHERE id = $id');"),
    ("a.php", '$sql = sprintf("SELECT * FROM t WHERE id = %d", $id);'),
    ("a.js", 'sql += " WHERE id = 1";'),
    ("a.js", 'q = q + " WHERE id = 1";'),
    ("a.py", 'msg = "Select a file from the list, then choose where to go: " + nom'),
    ("a.js", "const m = `Delete from cart: ${produit}`;"),
    ("notes.md", 'db.query("SELECT * FROM t WHERE id = " + id);'),
    ("requete.sql", "SELECT * FROM t WHERE id = ' + id + ';"),
])
def test_sql_concat_cas_sains(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text(ligne + "\n")
    assert not sql_concat(scanner(tmp_path))


def test_sql_concat_chaines_sur_plusieurs_lignes(tmp_path):
    (tmp_path / "a.py").write_text(
        'def f(uid):\n'
        '    """Select rows from the table where {uid} is given."""\n'
        '    cur.execute(f"""\n'
        '        SELECT * FROM t\n'
        '        WHERE id = {uid}\n'
        '    """)\n'
        '    cur.execute("""\n'
        '        SELECT * FROM t WHERE id = {uid}\n'
        '    """)\n'
    )
    (tmp_path / "b.js").write_text(
        "const a = sql`\n  SELECT * FROM t\n  WHERE id = ${id}\n`;\n"
        "const b = `\n  SELECT * FROM t\n  WHERE id = ${id}\n`;\n"
    )
    assert set(sql_concat(scanner(tmp_path))) == {("a.py", 5), ("b.js", 7)}


def test_sql_concat_source_proche_rend_critique(tmp_path):
    lignes = ["const id = req.params.id;"] + ["// …"] * 9 + ['db.query("SELECT * FROM t WHERE id = " + id);']
    (tmp_path / "a.js").write_text("\n".join(lignes) + "\n")
    c = sql_concat(scanner(tmp_path))[("a.js", 11)]
    assert c.severite_proposee == "critique"
    assert "req.params.id" in c.indice
    (tmp_path / "a.js").write_text("\n".join(lignes[:1] + ["// …"] + lignes[1:]) + "\n")  # 11 lignes d'écart
    assert sql_concat(scanner(tmp_path))[("a.js", 12)].severite_proposee == "majeure"


@pytest.mark.parametrize("ligne, source", [
    ("const id = req.query.id;", "req.query.id"),
    ("x = req.body['nom']", "req.body['nom']"),
    ('uid = request.args.get("id")', 'request.args.get("id")'),
    ("nom = request.form['nom']", "request.form['nom']"),
    ("v = request.GET.get('q')", "request.GET.get('q')"),
    ("$id = $_GET['id'];", "$_GET['id']"),
    ("$n = $_POST['nom'];", "$_POST['nom']"),
    ("const q = ctx.query.q;", "ctx.query.q"),
    ("const b = ctx.request.body.nom;", "ctx.request.body.nom"),
    ("@user = User.find(params[:id])", "params[:id]"),
])
def test_source_proche(ligne, source):
    assert securite._source_proche([ligne], 0) == source


def test_source_proche_rayon():
    lignes = ["id = req.params.id", "a = 1", "b = 2", "db.query(q)"]
    assert securite._source_proche(lignes, 3) == "req.params.id"
    assert securite._source_proche(lignes, 3, rayon=2) is None
    assert securite._source_proche(["const r = require('x');", "this.params[0]"], 1) is None


def test_sql_concat_verification_sans_fichier(tmp_path):
    res = scanner(tmp_path)
    assert "requêtes SQL construites par concaténation ou interpolation : 0 fichiers examinés" in res.verifications


# --- sec.xss -------------------------------------------------------------------------------------

# (fichier, ligne) des positifs de la fixture commitée : sévérité toujours « majeure ».
XSS_FIXTURE = {
    ("public/app.js", 5),  # innerHTML = "…" + terme + "…"
    ("public/app.js", 10),  # innerHTML += `…${terme}…`
    ("public/app.js", 11),  # outerHTML = construireCarte(terme)
    ("public/app.js", 12),  # document.write("…" + terme)
    ("public/app.js", 14),  # insertAdjacentHTML("beforeend", "…" + terme)
    ("public/app.js", 20),  # innerHTML = template literal sur plusieurs lignes avec ${terme}
    ("views/profil.ejs", 4),  # <%- utilisateur.bio %>
    ("templates/page.html", 4),  # {{ article.contenu|safe }}
    ("templates/page.html", 5),  # {{ article.resume | striptags | safe }}
    ("templates/commentaire.hbs", 1),  # {{{ commentaire.texte }}}
    ("src/Comp.jsx", 6),  # dangerouslySetInnerHTML={{ __html: profil.bio }}
    ("src/Comp.vue", 3),  # v-html="message.contenu"
    ("recherche.php", 3),  # echo … $_GET['q']
    ("recherche.php", 6),  # <?= $_POST['nom'] ?>
}


def xss(res: ResultatScan) -> dict[tuple[str, int], object]:
    return {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.xss"}


def test_xss_positifs_et_cas_sains():
    """Ensemble exact : chaque positif est trouvé, aucun cas sain de la fixture n'est signalé."""
    trouves = xss(scanner(XSS))
    assert set(trouves) == XSS_FIXTURE
    for cle, c in trouves.items():
        assert c.severite_proposee == "majeure", cle
        assert c.certain is False
        assert c.reference == "OWASP A03, CWE-79"
        assert c.titre == "Rendu HTML non échappé d'une valeur dynamique"
        assert c.correction_proposee


def test_xss_indices():
    trouves = xss(scanner(XSS))
    assert "innerHTML" in trouves[("public/app.js", 5)].indice
    assert "URLSearchParams" in trouves[("public/app.js", 5)].indice  # source navigateur proche
    assert "outerHTML" in trouves[("public/app.js", 11)].indice
    assert "document.write" in trouves[("public/app.js", 12)].indice
    assert "insertAdjacentHTML" in trouves[("public/app.js", 14)].indice
    assert "<%-" in trouves[("views/profil.ejs", 4)].indice
    assert "|safe" in trouves[("templates/page.html", 4)].indice
    assert "{{{ }}}" in trouves[("templates/commentaire.hbs", 1)].indice
    assert "dangerouslySetInnerHTML" in trouves[("src/Comp.jsx", 6)].indice
    assert "v-html" in trouves[("src/Comp.vue", 3)].indice
    assert "$_GET['q']" in trouves[("recherche.php", 3)].indice
    assert "<%=" in trouves[("views/profil.ejs", 4)].correction_proposee
    assert "textContent" in trouves[("public/app.js", 5)].correction_proposee


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", "el.innerHTML = html;"),
    ("a.js", "el.innerHTML = ok ? html : '';"),
    ("a.js", "el.innerHTML += '<li>' + x + '</li>';"),
    ("a.ts", "el.outerHTML = `<p>${x}</p>`;"),
    ("a.js", "document.writeln(x);"),
    ("a.js", "el.insertAdjacentHTML('afterbegin', x);"),
    ("a.jsx", "<div dangerouslySetInnerHTML={{__html: x}} />"),
    ("a.vue", "<div v-html='x'></div>"),
    ("a.ejs", "<%- x -%>"),
    ("a.jinja", "{{ x|safe }}"),
    ("a.njk", "{{ x | safe }}"),
    ("a.twig", "{{ x|e|safe }}"),
    ("a.hbs", "{{{x}}}"),
    ("a.html", "<div>{{{ x }}}</div>"),
    ("a.php", "print $_REQUEST['x'];"),
])
def test_xss_syntaxes(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text("<!-- fixture -->\n" + ligne + "\n")
    trouves = xss(scanner(tmp_path))
    assert set(trouves) == {(fichier, 2)}
    assert trouves[(fichier, 2)].severite_proposee == "majeure"


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", 'el.innerHTML = "";'),
    ("a.js", "el.innerHTML = '<b>ok</b>';"),
    ("a.js", "el.innerHTML = `<b>ok</b>`;"),
    ("a.js", "el.innerHTML = '<b>' + 'ok' + '</b>';"),
    ("a.js", "el.innerHTML = ie ? '<b>5</b>' : '<b>6</b>';"),
    ("a.js", "el.textContent = x;"),
    ("a.js", "el.innerText = x;"),
    ("a.js", "el.innerHTML = DOMPurify.sanitize(x);"),
    ("a.js", "el.innerHTML = sanitizeHtml(x);"),
    ("a.js", "el.innerHTML = escapeHtml(x);"),
    ("a.js", "el.innerHTML = _.escape(x);"),
    ("a.js", "if (el.innerHTML === x) {}"),
    ("a.js", "// el.innerHTML = x;"),
    ("a.js", "document.write('<p>fixe</p>');"),
    ("a.jsx", '<div dangerouslySetInnerHTML={{ __html: "<br/>" }} />'),
    ("a.vue", "<div v-html=\"'<b>fixe</b>'\"></div>"),
    ("a.ejs", "<%- include('entete') %>"),
    ("a.ejs", "<%- include partials/menu %>"),
    ("a.ejs", "<%= x %>"),
    ("a.ejs", "<%- '<hr>' %>"),
    ("a.jinja", "{{ x }}"),
    ("a.jinja", "{{ '<br>'|safe }}"),
    ("a.jinja", "{# {{ x|safe }} #}"),
    ("a.hbs", "{{ x }}"),
    ("a.hbs", "{{{body}}}"),
    ("a.php", "echo htmlspecialchars($_GET['x']);"),
    ("a.php", "echo $titre;"),
    ("notes.md", "el.innerHTML = x;"),
])
def test_xss_cas_sains(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text(ligne + "\n")
    assert not xss(scanner(tmp_path))


def test_xss_source_serveur_dans_l_indice(tmp_path):
    (tmp_path / "a.js").write_text("const nom = req.query.nom;\nel.innerHTML = '<b>' + nom + '</b>';\n")
    c = xss(scanner(tmp_path))[("a.js", 2)]
    assert "req.query.nom" in c.indice
    assert c.severite_proposee == "majeure"


def test_xss_verification_sans_fichier(tmp_path):
    texte = "\n".join(scanner(tmp_path).verifications)
    assert "rendu HTML non échappé d'une valeur dynamique" in texte and "0 fichiers examinés" in texte


# --- sec.exec-commande ---------------------------------------------------------------------------

# (fichier, ligne) -> sévérité proposée attendue dans la fixture commitée.
EXEC_FIXTURE = {
    ("routes/outils.js", 6): "majeure",  # execSync(`… ${dossier}`)
    ("routes/outils.js", 10): "majeure",  # spawn("ls " + dossier, { shell: true })
    ("routes/outils.js", 14): "majeure",  # execFile(programme, …)
    ("routes/outils.js", 32): "majeure",  # eval(expression)
    ("routes/outils.js", 36): "majeure",  # new Function("a", corps)
    ("routes/outils.js", 46): "critique",  # cp.exec(… + hote), hote = req.query.hote
    ("routes/outils.js", 50): "critique",  # exec(`… ${req.query.n} …`)
    ("app.py", 22): "majeure",  # os.system("…" + dossier)
    ("app.py", 30): "majeure",  # subprocess.run(f"…", shell=True)
    ("app.py", 45): "critique",  # eval(expression), request.args
    ("app.py", 51): "critique",  # os.popen("cat " + nom), request.args
    ("index.php", 4): "majeure",  # passthru("…" . $dossier)
    ("index.php", 13): "critique",  # system("…" . $hote), $_GET
    ("index.php", 14): "critique",  # shell_exec("…" . $_POST['dossier'])
    ("index.php", 15): "critique",  # `ls -la $hote`
}
EXEC_CODE = {("routes/outils.js", 32), ("routes/outils.js", 36), ("app.py", 45)}  # eval, new Function


def exec_commande(res: ResultatScan) -> dict[tuple[str, int], object]:
    return {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.exec-commande"}


def test_exec_commande_positifs_et_cas_sains():
    """Ensemble exact : chaque positif est trouvé, aucun cas sain de la fixture n'est signalé."""
    trouves = exec_commande(scanner(EXEC))
    assert set(trouves) == set(EXEC_FIXTURE)
    for cle, severite in EXEC_FIXTURE.items():
        c = trouves[cle]
        assert c.severite_proposee == severite, cle
        assert c.certain is False
        assert c.correction_proposee
        if cle in EXEC_CODE:
            assert c.reference == "OWASP A03, CWE-95", cle
            assert c.titre == "Exécution de code avec une valeur dynamique"
        else:
            assert c.reference == "OWASP A03, CWE-78", cle
            assert c.titre == "Exécution de commande avec une valeur dynamique"


def test_exec_commande_indices():
    trouves = exec_commande(scanner(EXEC))
    assert "execSync" in trouves[("routes/outils.js", 6)].indice
    assert "shell: true" in trouves[("routes/outils.js", 10)].indice
    assert "req.query.hote" in trouves[("routes/outils.js", 46)].indice
    assert "req.query.n" in trouves[("routes/outils.js", 50)].indice
    assert "shell=True" in trouves[("app.py", 30)].indice
    assert 'request.args.get("expr")' in trouves[("app.py", 45)].indice
    assert "$_POST['dossier']" in trouves[("index.php", 14)].indice
    assert "backticks" in trouves[("index.php", 15)].indice
    assert "escapeshellarg" in trouves[("index.php", 13)].correction_proposee
    assert "liste" in trouves[("app.py", 22)].correction_proposee


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", "const { exec } = require('child_process');\nexec('rm -rf ' + dossier);"),
    ("a.js", "import { execSync } from 'node:child_process';\nexecSync(cmd);"),
    ("a.js", "const proc = require('child_process');\nproc.execSync(cmd);"),
    ("a.js", "import * as proc from 'child_process';\nproc.spawnSync(cmd, { shell: true });"),
    ("a.js", "// child_process\nrequire('child_process').exec(cmd);"),
    ("a.js", "const childProcess = require('child_process');\nchildProcess.execFileSync(prog);"),
    ("a.ts", "// a\neval(code);"),
    ("a.js", "// a\nconst f = new Function(corps);"),
    ("a.py", "import os\nos.system(cmd)"),
    ("a.py", "import os\nos.popen('ls %s' % d)"),
    ("a.py", "import subprocess\nsubprocess.call('ls ' + d, shell=True)"),
    ("a.py", "import subprocess\nsubprocess.Popen('ls {}'.format(d), shell = True)"),
    ("a.py", "import subprocess\nsubprocess.getoutput(cmd)"),
    ("a.py", "import subprocess as sp\nsp.check_output(cmd, shell=True)"),
    ("a.py", "from subprocess import run\nrun(cmd, shell=True)"),
    ("a.py", "# a\nexec(code)"),
    ("a.py", "# a\neval(expression)"),
    ("a.php", "<?php\nexec($cmd);"),
    ("a.php", "<?php\n$r = shell_exec(\"ls $d\");"),
    ("a.php", "<?php\n$r = `ls {$d}`;"),
    ("a.php", "<?php\neval($code);"),
])
def test_exec_commande_syntaxes(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text(ligne + "\n")
    trouves = exec_commande(scanner(tmp_path))
    assert set(trouves) == {(fichier, 2)}
    assert trouves[(fichier, 2)].severite_proposee == "majeure"  # aucune entrée utilisateur visible


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", "const { exec } = require('child_process');\nexec('git status');"),
    ("a.js", "const { execSync } = require('child_process');\nexecSync('git rev-parse HEAD').toString();"),
    ("a.js", "const { spawn } = require('child_process');\nspawn('ls', ['-la', d]);"),
    ("a.js", "const { spawn } = require('child_process');\nspawn('npm run build', { shell: true });"),
    ("a.js", "const { execFile } = require('child_process');\nexecFile('git', ['log', branche]);"),
    ("a.js", "const { exec } = require('child_process');\nconst m = regex.exec(texte);"),
    ("a.js", "const { exec } = require('child_process');\nconst m = /a(b)/.exec(texte);"),
    ("a.js", "const { exec } = require('child_process');\ndb.exec(sql);"),
    ("a.js", "// aucun import du module de processus\nexec(cmd);"),
    ("a.js", "const { exec } = require('child_process');\n// exec(cmd);"),
    ("a.js", "const { exec } = require('child_process');\nconst s = 'exec(cmd)';"),
    ("a.js", "const { exec } = require('child_process');\nfunction exec(cmd) {}"),
    ("a.js", "// a\nconst f = new Function('return 1');"),
    ("a.js", "// a\nconst v = obj.eval(x);"),
    ("a.py", 'import os\nos.system("clear")'),
    ("a.py", "import subprocess\nsubprocess.run(['ls', '-la', d])"),
    ("a.py", "import subprocess\nsubprocess.run(cmd)"),
    ("a.py", "import subprocess\nsubprocess.run('ls -la', shell=True)"),
    ("a.py", "# a\nmodel.eval()"),
    ("a.py", "# a\nx = ast.literal_eval(texte)"),
    ("a.py", "# a\ndef eval(self, x):"),
    ("a.py", '# a\n"""\neval(code)\n"""'),
    ("a.php", "<?php\n$pdo->exec($sql);"),
    ("a.php", "<?php\npassthru('uptime');"),
    ("a.php", "<?php\n$u = `whoami`;"),
    ("a.php", "<?php\n// system($cmd);"),
    ("a.php", "<script>\nconst t = `Bonjour ${nom}`;"),
    ("notes.md", "os.system(cmd)"),
])
def test_exec_commande_cas_sains(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text(ligne + "\n")
    assert not exec_commande(scanner(tmp_path))


def test_exec_commande_appel_sur_plusieurs_lignes(tmp_path):
    (tmp_path / "a.py").write_text(
        "import subprocess\n"
        "subprocess.run(\n"
        "    cmd,\n"
        "    shell=True,\n"
        ")\n"
    )
    (tmp_path / "b.js").write_text(
        "const { spawn } = require('child_process');\n"
        "spawn(commande, {\n"
        "  shell: true,\n"
        "});\n"
    )
    assert set(exec_commande(scanner(tmp_path))) == {("a.py", 2), ("b.js", 2)}


def test_exec_commande_test_plafonne_a_majeure(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_outils.py").write_text(
        "import os\nnom = request.args['nom']\nos.system('cat ' + nom)\n"
    )
    c = exec_commande(scanner(tmp_path))[("tests/test_outils.py", 3)]
    assert c.severite_proposee == "majeure"
    assert "fichier de test" in c.indice


def test_exec_commande_source_trop_loin(tmp_path):
    lignes = ["nom = request.args['nom']"] + ["# …"] * 10 + ["os.system('cat ' + nom)"]
    (tmp_path / "a.py").write_text("\n".join(lignes) + "\n")
    assert exec_commande(scanner(tmp_path))[("a.py", 12)].severite_proposee == "majeure"


def test_exec_commande_verification_sans_fichier(tmp_path):
    texte = "\n".join(scanner(tmp_path).verifications)
    assert "exécution de commande ou de code avec une valeur dynamique" in texte and "0 fichiers examinés" in texte


@pytest.mark.parametrize("fichier, ligne", [
    ("a.js", "const t = _.template('<p><%- nom %></p>');"),  # lodash : <%- échappe
    ("a.py", 'MOTIF = r"(<%-|<%)"'),
    ("a.py", 'html = "{{ x|safe }}"'),
    ("a.java", 's = "el.innerHTML = " + x;'),
])
def test_xss_syntaxe_hors_de_ses_fichiers(tmp_path, fichier, ligne):
    (tmp_path / fichier).write_text(ligne + "\n")
    assert not xss(scanner(tmp_path))


def test_xss_et_exec_commande_ligne_minifiee_rapide(tmp_path):
    """Un bundle minifié (une seule ligne de ~180 Ko) ne doit pas faire exploser la durée."""
    morceau = "a.innerHTML=b;var c=require('child_process');c.exec(d);eval(e);"
    (tmp_path / "app.js").write_text(morceau * 3000 + "\n")
    debut = time.monotonic()
    res = scanner(tmp_path)
    assert time.monotonic() - debut < 2
    assert set(xss(res)) == {("app.js", 1)} and set(exec_commande(res)) == {("app.js", 1)}
    assert all(len(c.extrait) <= securite.LONGUEUR_EXTRAIT for c in res.candidats)


# --- Règles de configuration : chemin, CORS, cookie, Docker, debug ---------------------------------

CHEMIN = FIXTURES / "sec-chemin-entree"
CORS = FIXTURES / "sec-cors-ouvert"
COOKIE = FIXTURES / "sec-cookie-sans-httponly"
DOCKER = FIXTURES / "sec-docker-root"
DEBUG = FIXTURES / "sec-debug-actif"


def trouves(res: ResultatScan, regle: str) -> dict[tuple[str, int], str]:
    return {(c.fichier, c.ligne): c.severite_proposee for c in res.candidats if c.regle == regle}


# Ensemble exact (fichier, ligne) -> sévérité : tout autre appel des fixtures est un cas sain.
ATTENDUS = {
    "sec.chemin-entree": (CHEMIN, "OWASP A01, CWE-22", {
        ("server.js", 7): "critique",  # fs.readFile(req.query.nom) : tel quel
        ("server.js", 12): "majeure",  # res.download(path.join(…, nom)), nom = req.params.nom
        ("server.js", 16): "majeure",  # createReadStream("./uploads/" + req.query.f)
        ("app.py", 7): "majeure",  # open("/srv/data/" + nom), nom = request.args.get
        ("app.py", 12): "critique",  # send_file(request.args["chemin"])
        ("page.php", 2): "critique",  # include($_GET['page'] . '.php')
        ("page.php", 4): "majeure",  # file_get_contents('uploads/' . $f)
    }),
    "sec.cors-ouvert": (CORS, "OWASP A05, CWE-942", {
        ("server.js", 5): "majeure",  # cors() + Access-Control-Allow-Credentials
        ("server.js", 7): "majeure",
        ("api.js", 3): "mineure",  # origin: "*"
        ("api.js", 4): "mineure",  # origin: true
        ("nginx.conf", 3): "mineure",
        ("app.py", 4): "majeure",  # CORS(app, supports_credentials=True)
    }),
    "sec.cookie-sans-httponly": (COOKIE, None, {
        ("server.js", 6): "majeure",  # res.cookie("sid", …) sans options
        ("server.js", 7): "mineure",  # theme, options sans httpOnly
        ("server.js", 8): "majeure",  # auth_token, options sur plusieurs lignes sans httpOnly
        ("server.js", 21): "majeure",  # express-session : httpOnly: false, secure: false
        ("public/app.js", 2): "majeure",  # document.cookie = "session_id=…"
        ("app.py", 3): "majeure",  # SESSION_COOKIE_HTTPONLY = False
        ("app.py", 8): "majeure",  # set_cookie("token", …) sans httponly
        ("settings.py", 1): "majeure",  # SESSION_COOKIE_SECURE = False
    }),
    "sec.docker-root": (DOCKER, "OWASP A05, CWE-250", {
        ("Dockerfile", 1): "mineure",  # aucune instruction USER
        ("api/Dockerfile.prod", 6): "mineure",  # USER seulement dans l'étape de build
        ("worker.dockerfile", 1): "mineure",  # dernier USER = root
        ("docker-compose.yml", 4): "majeure",  # privileged: true
        ("docker-compose.yml", 7): "mineure",  # user: root
    }),
    "sec.debug-actif": (DEBUG, "OWASP A05, CWE-489", {
        ("config/settings.py", 2): "majeure",
        ("app.py", 3): "majeure",  # app.debug = True
        ("app.py", 6): "majeure",  # app.run(…, debug=True)
        ("Dockerfile", 2): "majeure",  # ENV FLASK_DEBUG=1
        ("docker-compose.yml", 5): "majeure",  # APP_DEBUG=true
        ("index.php", 2): "majeure",
        ("php.ini", 1): "majeure",
    }),
}


@pytest.mark.parametrize("regle", ATTENDUS)
def test_regles_config_positifs_et_cas_sains(regle):
    chemin, reference, attendus = ATTENDUS[regle]
    res = scanner(chemin)
    assert trouves(res, regle) == attendus
    for c in res.candidats:
        if c.regle == regle:
            assert c.certain is False
            assert c.correction_proposee and c.indice and c.extrait
            assert c.reference == reference if reference else c.reference.startswith("OWASP A05 / A07, CWE-")


def test_cookie_references():
    refs = {(c.fichier, c.ligne): c.reference for c in scanner(COOKIE).candidats if c.regle == "sec.cookie-sans-httponly"}
    assert refs[("settings.py", 1)] == "OWASP A05 / A07, CWE-614"
    assert refs[("server.js", 6)] == "OWASP A05 / A07, CWE-1004"


def test_debug_exclut_env_et_tests():
    fichiers = {c.fichier for c in scanner(DEBUG).candidats if c.regle == "sec.debug-actif"}
    assert ".env.local" not in fichiers
    assert "tests/lancer.py" not in fichiers


def _un(tmp_path, fichier: str, contenu: str, regle: str) -> dict[tuple[str, int], str]:
    cible = tmp_path / fichier
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_text(contenu)
    return trouves(scanner(tmp_path), regle)


@pytest.mark.parametrize("fichier, contenu, attendu", [
    # options de cookie sur plusieurs lignes
    ("a.js", 'res.cookie("sid", v, {\n  httpOnly: true,\n  secure: true,\n});\n', {}),
    ("a.js", 'res.cookie("sid", v, {\n  maxAge: 10,\n  secure: true,\n});\n', {("a.js", 1): "majeure"}),
    ("a.js", 'res.cookie("pref", v, {\n  httpOnly: true,\n  secure: false,\n});\n', {("a.js", 1): "mineure"}),
    ("a.js", 'res.cookie("sid", v, options);\n', {}),  # options dans une variable : invérifiable
    ("a.js", 'document.cookie = "theme=clair";\n', {}),
    ("a.py", 'r.set_cookie("sessionid", v, httponly=True, secure=False)\n', {("a.py", 1): "majeure"}),
])
def test_cookie_cas(tmp_path, fichier, contenu, attendu):
    assert _un(tmp_path, fichier, contenu, "sec.cookie-sans-httponly") == attendu


@pytest.mark.parametrize("contenu, attendu", [
    ("FROM node:20 AS build\nRUN x\nFROM node:20-alpine\nUSER node\n", {}),
    ("FROM node:20 AS build\nUSER node\nFROM node:20-alpine\nCMD x\n", {("Dockerfile", 3): "mineure"}),
    ("FROM node:20\nUSER node\nUSER 0:0\n", {("Dockerfile", 1): "mineure"}),
    ("FROM node:20\nUSER 1000:1000\n", {}),
    ("# pas d'image\nRUN x\n", {}),
])
def test_docker_multi_etapes(tmp_path, contenu, attendu):
    assert _un(tmp_path, "Dockerfile", contenu, "sec.docker-root") == attendu


@pytest.mark.parametrize("fichier, contenu, attendu", [
    ("a.js", 'app.use(cors({ origin: "https://app.exemple.fr" }));\n', {}),
    ("a.js", "app.use(cors({ origin: '*', credentials: true }));\n", {("a.js", 1): "majeure"}),
    ("a.js", "app.use(cors({\n  origin: true,\n}));\n", {("a.js", 2): "mineure"}),
    ("a.php", "<?php header('Access-Control-Allow-Origin: *');\n", {("a.php", 1): "mineure"}),
    ("a.py", "resp.headers['Access-Control-Allow-Origin'] = '*'\n", {("a.py", 1): "mineure"}),
    ("a.py", "CORS(app, resources={r'/api/*': {'origins': 'https://a.fr'}})\n", {}),
    ("a.py", "CORS_ALLOW_ALL_ORIGINS = True\n", {("a.py", 1): "mineure"}),
])
def test_cors_cas(tmp_path, fichier, contenu, attendu):
    assert _un(tmp_path, fichier, contenu, "sec.cors-ouvert") == attendu


@pytest.mark.parametrize("fichier, contenu, attendu", [
    ("a.js", 'fs.readFile(path.join("docs", "aide.md"), cb);\n', {}),
    ("a.js", "const f = req.query.f;\nres.sendFile(f);\n", {("a.js", 2): "critique"}),
    ("a.js", "res.sendFile(`${__dirname}/up/${req.params.f}`);\n", {("a.js", 1): "majeure"}),
    ("a.py", "f = secure_filename(request.args['f'])\nopen(f)\n", {}),
    ("tests/a.spec.js", "fs.readFileSync(req.query.f);\n", {("tests/a.spec.js", 1): "majeure"}),
    ("a.js", "const f = req.query.f;\n" + "x();\n" * 12 + "fs.readFileSync(f);\n", {}),  # source trop loin
])
def test_chemin_cas(tmp_path, fichier, contenu, attendu):
    assert _un(tmp_path, fichier, contenu, "sec.chemin-entree") == attendu


@pytest.mark.parametrize("fichier, contenu, attendu", [
    ("settings.py", 'DEBUG = os.environ.get("DEBUG") == "1"\n', {}),
    ("settings.py", "# DEBUG = True\n", {}),
    ("main.py", "DEBUG = True\n", {}),  # hors settings*/config*
    ("main.py", 'app.run(\n    host="0.0.0.0",\n    debug=True,\n)\n', {("main.py", 1): "majeure"}),
    ("main.py", 'print("app.debug = True")\n', {}),
    ("deploy.yml", "env:\n  FLASK_DEBUG: 1\n", {("deploy.yml", 2): "majeure"}),
    (".env", "APP_DEBUG=true\n", {}),
])
def test_debug_cas(tmp_path, fichier, contenu, attendu):
    assert _un(tmp_path, fichier, contenu, "sec.debug-actif") == attendu


def test_regles_config_fichier_illisible(monkeypatch):
    inv = Inventaire(DOCKER)
    monkeypatch.setattr(inv, "lire", lambda f: "")
    res = securite.trouver_candidats(inv)
    assert any("Dockerfile" in l and "illisible" in l for l in res.limites)


# --- sec.hash-faible -------------------------------------------------------------------------------

ATTENDUS_HASH = {
    ("auth.js", 4): "OWASP A02, CWE-328 / CWE-916",  # createHash("md5") sur req.body.password
    ("auth.js", 10): "OWASP A02, CWE-256",  # user.password === req.body.password
    ("auth.py", 6): "OWASP A02, CWE-328 / CWE-916",  # hashlib.sha1 sur pwd
    ("auth.py", 10): "OWASP A02, CWE-256",  # row["password"] == request.form["password"]
    ("login.php", 3): "OWASP A02, CWE-328 / CWE-916",  # md5($mot_de_passe)
    ("login.php", 4): "OWASP A02, CWE-256",
    ("Hash.java", 5): "OWASP A02, CWE-328 / CWE-916",  # MessageDigest.getInstance("SHA-1")
}


def test_hash_faible_positifs_et_cas_sains():
    res = scanner(HASH)
    trouves_hash = {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.hash-faible"}
    assert {k: c.reference for k, c in trouves_hash.items()} == ATTENDUS_HASH  # rien sous sain/
    for c in trouves_hash.values():
        assert c.severite_proposee == "majeure" and c.certain is False
        assert c.extrait and c.indice and c.correction_proposee


def test_hash_faible_indices():
    trouves_hash = {(c.fichier, c.ligne): c.indice for c in scanner(HASH).candidats if c.regle == "sec.hash-faible"}
    assert "md5" in trouves_hash[("auth.js", 4)] and "password" in trouves_hash[("auth.js", 4)]
    assert "en clair" in trouves_hash[("auth.js", 10)]
    assert "sha1" in trouves_hash[("auth.py", 6)].lower()


@pytest.mark.parametrize("fichier, contenu, attendu", [
    ("a.py", "h = hashlib.md5(password.encode())\n", {("a.py", 1)}),
    ("a.py", "h = hashlib.new('sha1', mdp.encode())\n", {("a.py", 1)}),
    ("a.py", "h = hashlib.md5(password.encode(), usedforsecurity=False)\n", set()),
    ("a.py", "h = hashlib.sha256(password.encode())\n", set()),
    ("a.py", "# hashlib.md5(password)\n", set()),
    ("a.py", 'print("hashlib.md5(password)")\n', set()),
    ("a.js", "const h = CryptoJS.MD5(motDePasse + sel);\n// mot_de_passe\n", {("a.js", 1)}),
    ("a.js", "const h = crypto.createHash('sha1').update(data);\n", set()),
    ("a.js", "if (user.password == password) ok();\n", {("a.js", 1)}),
    ("a.js", "if (user.passwordHash === hash(password)) ok();\n", set()),
    ("a.js", "if (password.length === 0) return;\n", set()),
    ("a.js", "if (typeof password === 'string') ok();\n", set()),
    ("a.py", "if pwd == request.form.get('pwd'):\n", {("a.py", 1)}),
    ("a.py", "if form.password.data != form.confirm_password.data:\n", set()),
    ("a.php", "<?php if ($row['pwd'] === $_POST['pwd']) {}\n", {("a.php", 1)}),
    ("A.java", 'MessageDigest.getInstance("MD5"); // sel du password\n', {("A.java", 1)}),
])
def test_hash_faible_cas(tmp_path, fichier, contenu, attendu):
    assert set(_un(tmp_path, fichier, contenu, "sec.hash-faible")) == attendu


def test_hash_faible_proximite(tmp_path):
    # md5 à 3 lignes du mot de passe : signalé ; à 5 lignes : écarté.
    contenu = "password = lire()\n" + "x()\n" * 2 + "h = hashlib.md5(x)\n" + "y()\n" * 4 + "h2 = hashlib.md5(y)\n"
    assert set(_un(tmp_path, "a.py", contenu, "sec.hash-faible")) == {("a.py", 4)}


# --- Dépendances : versions vulnérables, paquets abandonnés, versions non figées -------------------

ATTENDUS_DEPENDANCES = {
    "sec.dependance-vulnerable": (VULN, "majeure", False, {
        ("package.json", 5),  # express ^4.16.0 < 4.17.3
        ("package.json", 7),  # minimist ~1.2.5 < 1.2.6
        ("package.json", 13),  # jquery 3.4.1 (devDependencies) < 3.5.0
        ("requirements.txt", 2),  # requests==2.25.0 < 2.31.0
        ("requirements.txt", 3),  # PyYAML==5.3.1 < 5.4 (nom normalisé)
        ("front/package.json", 5),  # lodash ^4.17.15 < 4.17.21 (npm absent : table)
    }),
    "sec.dependance-abandonnee": (ABANDON, "mineure", True, {
        ("package.json", 4),  # request
        ("package.json", 6),  # node-uuid
        ("package.json", 10),  # tslint
        ("requirements.txt", 1),  # pycrypto
    }),
    "sec.version-non-figee": (NON_FIGEE, "mineure", True, {
        ("package.json", 4),  # "*"
        ("package.json", 5),  # "latest"
        ("package.json", 6),  # "x"
        ("package.json", 7),  # ""
        ("requirements.txt", 3),  # flask
        ("requirements.txt", 6),  # celery[redis] ; marqueur d'environnement
        ("requirements-dev.txt", 1),  # pytest
    }),
}
REFERENCES_DEPENDANCES = {
    "sec.dependance-vulnerable": "OWASP A06",
    "sec.dependance-abandonnee": "OWASP A06",
    "sec.version-non-figee": "OWASP A06 / A08",
}


@pytest.mark.parametrize("regle", ATTENDUS_DEPENDANCES)
def test_dependances_positifs_et_cas_sains(regle):
    chemin, severite, certain, attendus = ATTENDUS_DEPENDANCES[regle]
    candidats = [c for c in scanner(chemin).candidats if c.regle == regle]
    assert {(c.fichier, c.ligne) for c in candidats} == attendus
    for c in candidats:
        assert c.severite_proposee == severite and c.certain is certain
        assert c.reference.startswith(REFERENCES_DEPENDANCES[regle])
        assert c.extrait and c.indice and c.correction_proposee


def test_dependance_vulnerable_indices_et_limites():
    res = scanner(VULN)
    indices = {(c.fichier, c.ligne): c.indice for c in res.candidats if c.regle == "sec.dependance-vulnerable"}
    assert "4.16.0" in indices[("package.json", 5)] and "4.17.3" in indices[("package.json", 5)]
    assert "CVE-2022-24999" in indices[("package.json", 5)]
    assert any("outil-interne" in l and "illisible" in l for l in res.limites)
    assert any("npm audit absent ou sans package-lock.json" in l for l in res.limites)


def test_dependances_ignorent_le_champ_version_du_projet(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "version": "", "dependencies": {}}')
    res = scanner(tmp_path)
    assert not [c for c in res.candidats if c.regle.startswith(("sec.dependance", "sec.version"))]


def test_dependances_package_json_invalide(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"request": "1.0.0",}')
    res = scanner(tmp_path)
    assert any("package.json" in l and "JSON invalide" in l for l in res.limites)
    assert not [c for c in res.candidats if c.regle.startswith(("sec.dependance", "sec.version"))]


@pytest.mark.parametrize("plage, minimale", [
    ("^4.16.0", (4, 16, 0)),
    ("~1.2.5", (1, 2, 5)),
    (">=0.21.1", (0, 21, 1)),
    ("=2.0.0", (2, 0, 0)),
    ("4.17.21", (4, 17, 21)),
    ("v1.2.3", (1, 2, 3)),
    ("4", (4, 0, 0)),
    ("4.x", (4, 0, 0)),
    ("^4.17", (4, 17, 0)),
    (">=1.2.3 <2.0.0", (1, 2, 3)),
    ("1.2.3 - 2.0.0", (1, 2, 3)),
    ("^1.0.0 || ^2.0.0", (1, 0, 0)),
    ("3.0.0-beta.2", (3, 0, 0)),
    ("<2.0.0", None),
    ("github:exemple/outil", None),
    ("file:../lib", None),
    ("npm:autre@1.0.0", None),
    ("*", None),
    ("latest", None),
])
def test_version_minimale(plage, minimale):
    assert securite._version_minimale(plage) == minimale


@pytest.mark.parametrize("a, b, inferieure", [
    ((4, 16, 0), (4, 17, 3), True),
    ((4, 17, 3), (4, 17, 3), False),
    ((4, 17, 10), (4, 17, 3), False),  # comparaison numérique, pas lexicale
    ((0, 9, 9), (1, 0, 0), True),
])
def test_comparaison_de_versions(a, b, inferieure):
    assert (a < b) is inferieure


def test_table_des_versions_vulnerables_bien_formee():
    for (ecosysteme, nom), (corrigee, _indice) in securite._VERSIONS_VULNERABLES.items():
        assert ecosysteme in ("npm", "pypi") and nom == nom.lower()
        assert isinstance(corrigee, tuple) and len(corrigee) == 3
    assert securite._VERSIONS_VULNERABLES[("npm", "express")][0] == (4, 17, 3)
    assert securite._VERSIONS_VULNERABLES[("npm", "lodash")][0] == (4, 17, 21)


# --- npm audit (simulé : jamais lancé pour de vrai, aucun réseau) ----------------------------------

RAPPORT_NPM = {
    "auditReportVersion": 2,
    "vulnerabilities": {
        "lodash": {
            "name": "lodash", "severity": "high", "isDirect": True, "range": "<4.17.21",
            "via": [{"source": 1, "name": "lodash", "title": "Command Injection in lodash",
                     "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm", "severity": "high",
                     "range": "<4.17.21"}],
        },
        "qs": {
            "name": "qs", "severity": "moderate", "isDirect": False, "range": "<6.10.3",
            "via": [{"source": 2, "name": "qs", "title": "qs vulnerable to Prototype Pollution",
                     "url": "https://github.com/advisories/GHSA-hrpp-h998-j3pp", "severity": "moderate"}],
        },
        "body-parser": {"name": "body-parser", "severity": "low", "isDirect": False, "via": ["qs"]},
    },
}


def _faux_npm(monkeypatch, sortie=None, code=1, exception=None):
    """Fait croire que npm est installé ; renvoie les appels à subprocess.run, avec les fichiers vus dans cwd."""
    appels = []

    def faux_run(cmd, **kwargs):
        cwd = Path(kwargs.get("cwd") or ".")
        appels.append((cmd, kwargs, sorted(p.name for p in cwd.iterdir())))
        if exception is not None:
            raise exception
        return subprocess.CompletedProcess(cmd, code, json_module.dumps(sortie) if sortie is not None else "", "")

    monkeypatch.setattr(securite.shutil, "which", lambda nom, *a, **k: "/usr/bin/npm" if nom == "npm" else None)
    monkeypatch.setattr(securite.subprocess, "run", faux_run)
    return appels


def vulnerables(res: ResultatScan) -> dict[tuple[str, int | None], object]:
    return {(c.fichier, c.ligne): c for c in res.candidats if c.regle == "sec.dependance-vulnerable"}


def test_npm_audit_commande_et_conversion(monkeypatch):
    appels = _faux_npm(monkeypatch, sortie=RAPPORT_NPM)
    res = scanner(VULN)

    assert len(appels) == 1  # seulement front/, le seul package.json avec un package-lock.json
    cmd, kwargs, fichiers_copies = appels[0]
    assert cmd == ["/usr/bin/npm", "audit", "--json", "--package-lock-only", "--ignore-scripts"]
    assert not kwargs.get("shell") and 0 < kwargs["timeout"] <= securite.DELAI_NPM
    assert fichiers_copies == ["package-lock.json", "package.json"]  # pas le .npmrc du dépôt audité
    assert str(VULN) not in str(kwargs["cwd"])

    trouves_vuln = vulnerables(res)
    lodash = trouves_vuln[("front/package.json", 5)]
    assert "npm audit" in lodash.indice and "GHSA-35jh-r3h4-6jhm" in lodash.indice
    assert lodash.severite_proposee == "majeure" and lodash.certain is False
    qs = trouves_vuln[("front/package-lock.json", None)]
    assert qs.severite_proposee == "mineure" and "indirecte" in qs.indice
    assert not [k for k in trouves_vuln if k[0].startswith("front/") and k not in
                {("front/package.json", 5), ("front/package-lock.json", None)}]
    assert ("package.json", 5) in trouves_vuln  # racine sans package-lock.json : table
    assert not any("npm audit" in l and "front" in l for l in res.limites)
    assert any("npm audit" in v for v in res.verifications if v.startswith("dépendances aux versions"))


@pytest.mark.parametrize("exception, code, sortie", [
    (subprocess.TimeoutExpired("npm", 3), 1, None),
    (OSError("introuvable"), 1, None),
    (None, 1, {"error": {"code": "ENOTFOUND", "summary": "réseau indisponible"}}),
    (None, 1, None),  # sortie vide
    (None, 0, {"format": "inconnu"}),
])
def test_npm_audit_en_erreur_repli_sur_la_table(monkeypatch, exception, code, sortie):
    _faux_npm(monkeypatch, sortie=sortie, code=code, exception=exception)
    res = scanner(VULN)
    assert set(vulnerables(res)) == ATTENDUS_DEPENDANCES["sec.dependance-vulnerable"][3]
    assert any("npm audit" in l and "repli" in l for l in res.limites)


def test_npm_audit_jamais_sans_package_lock(monkeypatch):
    appels = _faux_npm(monkeypatch, sortie=RAPPORT_NPM)
    scanner(ABANDON)
    scanner(NON_FIGEE)
    assert appels == []


def test_npm_audit_saute_si_le_budget_est_epuise(monkeypatch):
    appels = _faux_npm(monkeypatch, sortie=RAPPORT_NPM)
    monkeypatch.setattr(securite, "BUDGET_SCAN", 0.0)
    res = scanner(VULN)
    assert appels == []
    assert any("npm audit" in l and "temps" in l for l in res.limites)
    assert ("front/package.json", 5) in vulnerables(res)  # repli sur la table


def test_aucune_commande_install(monkeypatch):
    appels = _faux_npm(monkeypatch, sortie=RAPPORT_NPM)
    for chemin in (VULN, ABANDON, NON_FIGEE, SENSIBLE, SECRET):
        scanner(chemin)
    for cmd, _kwargs, _fichiers in appels:
        assert "install" not in cmd and "ci" not in cmd
        assert cmd[1] == "audit"
