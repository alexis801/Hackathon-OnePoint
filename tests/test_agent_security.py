"""Tests de l'agent sécurité (agents/security/) : l'agent juge et l'agent enquêteur.

Aucun appel réseau ni LLM : un faux backend remplace le modèle, gitleaks et npm sont rendus absents.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from auditor import llm, orchestrateur
from auditor.axes import securite
from auditor.inventaire import Inventaire
from auditor.llm.backends import Backend, ErreurLLM
from auditor.llm.config import Config
from auditor.trace import Trace, definir_trace

RACINE = Path(__file__).resolve().parents[1]
DOSSIER_AGENT = RACINE / "agents" / "security"
FIXTURES = Path(__file__).parent / "fixtures"
TEMPLATE = json.loads((RACINE / "agents" / "Template.json").read_text(encoding="utf-8"))

# Le paquet `agent` de l'accessibilité porte le même nom : on importe celui de la sécurité.
for _nom in [m for m in sys.modules if m == "agent" or m.startswith("agent.")]:
    del sys.modules[_nom]
sys.path.insert(0, str(DOSSIER_AGENT))
from agent import agents as agents_secu  # noqa: E402
from agent import llm as agent_llm  # noqa: E402
from agent.project import DepotIntrouvable, construire_inventaire  # noqa: E402
from agent.schemas import SEVERITES, AuditReport, SecurityMapping  # noqa: E402

sys.path.remove(str(DOSSIER_AGENT))
for _nom in [m for m in sys.modules if m == "agent" or m.startswith("agent.")]:
    del sys.modules[_nom]  # les modules restent référencés ici, sans gêner les autres fichiers de tests


# --- outils de test ------------------------------------------------------------


class FauxBackend(Backend):
    """Renvoie une réponse calculée à partir du message et note les appels."""

    def __init__(self, reponses):
        super().__init__(Config("ollama", "faux", None, "http://x"))
        self.reponses = reponses
        self.appels: list[tuple[str, str]] = []

    def completer(self, consigne, message, schema):
        self.appels.append((consigne, message))
        r = self.reponses(consigne, message)
        if isinstance(r, Exception):
            raise r
        return r


def brancher(reponses) -> FauxBackend:
    b = FauxBackend(reponses)
    llm.configurer(Config("ollama", "faux", None, "http://x", cache=False), b)
    return b


def reponse_juge_json(vrai=True, severite="majeure") -> str:
    """Réponse au format ReponseJuge de auditor/juge.py."""
    return json.dumps({"probleme": "Impact réel.", "a_corriger": "oui" if vrai else "non", "severite": severite,
                       "correction": "Corriger."})


@pytest.fixture(autouse=True)
def etat_propre(monkeypatch):
    """Pas d'outil externe, pas de pause entre essais, et l'état global remis à zéro après chaque test."""
    vrai_which = shutil.which

    def which(nom, *args, **kwargs):
        return None if nom in ("gitleaks", "npm") else vrai_which(nom, *args, **kwargs)

    monkeypatch.setattr(securite.shutil, "which", which)
    monkeypatch.setattr(llm, "PAUSES_REESSAI", (0, 0))
    yield
    llm.configurer(Config("aucun", None, None, "http://x", cache=False))
    definir_trace(Trace())


def sans_modele():
    llm.configurer(Config("aucun", None, None, "http://x", cache=False))


def juger(fixture: str, paralleles: int = 1) -> agents_secu.ResultatAgent:
    inv = Inventaire.depuis(FIXTURES / fixture)
    return agents_secu.agent_juge(inv, inv.nom, paralleles=paralleles)


def ecrire(resultat: agents_secu.ResultatAgent, tmp_path: Path) -> str:
    chemin = tmp_path / "agent-juge.json"
    chemin.write_text(json.dumps(resultat.rapport.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")
    return chemin.read_text(encoding="utf-8")


# --- format de l'enveloppe ------------------------------------------------------


def test_json_valide_et_cles_identiques_au_template(tmp_path):
    sans_modele()
    texte = ecrire(juger("sec-secret-en-dur"), tmp_path)
    rapport = AuditReport.model_validate_json(texte)
    brut = json.loads(texte)
    assert set(brut) == set(TEMPLATE)
    assert rapport.findings
    for f in brut["findings"]:
        assert set(f) == set(TEMPLATE["findings"][0])


def test_agent_ids_categorie_severites():
    sans_modele()
    rapport = juger("sec-secret-en-dur").rapport
    assert rapport.schema_version == "1.0"
    assert rapport.agent == "juge"
    assert rapport.project == "sec-secret-en-dur"
    ids = [f.id for f in rapport.findings]
    assert len(ids) == len(set(ids))
    assert ids == [f"SEC-JUGE-{n:03d}" for n in range(1, len(ids) + 1)]
    for f in rapport.findings:
        assert f.category == "securite"
        assert f.severity in ("critical", "high", "medium")
    assert rapport.mappings == []


def test_table_des_severites():
    assert SEVERITES == {"critique": "critical", "majeure": "high", "mineure": "medium"}


def test_mapping_securite_accepte_null():
    m = SecurityMapping(finding_id="SEC-JUGE-001", owasp_top10=None, cwe=None, cheat_sheet=None,
                        justification="incertain", mapping_confidence="low")
    assert m.owasp_top10 is None


def test_regles_et_constats_pour_les_agents_suivants():
    sans_modele()
    res = juger("sec-sql-concat")
    assert set(res.regles) == {f.id for f in res.rapport.findings}
    assert set(res.regles.values()) == {"sec.sql-concat"}
    assert len(res.constats) == len(res.rapport.findings)


def test_verifications_et_limites_du_scanner_reprises():
    sans_modele()
    rapport = juger("sec-sql-concat").rapport
    inv = Inventaire.depuis(FIXTURES / "sec-sql-concat")
    _, bilan = orchestrateur.scanner("securite", securite, inv)
    assert rapport.manual_checks == sorted(set(bilan.verifications))
    assert any("SQL" in v for v in rapport.manual_checks)
    assert any("gitleaks absent" in lim for lim in rapport.limitations)


# --- verification / confidence ---------------------------------------------------


@pytest.mark.parametrize("fixture", ["sec-version-non-figee", "sec-fichier-sensible"])
def test_candidat_certain_automated_sans_appel_au_modele(fixture):
    b = brancher(lambda c, m: reponse_juge_json())
    rapport = juger(fixture).rapport
    assert rapport.findings
    assert not b.appels  # que des candidats certains : le juge n'est pas appelé
    for f in rapport.findings:
        assert (f.verification, f.confidence) == ("automated", "high")


def test_candidat_confirme_par_le_juge_est_mixed():
    b = brancher(lambda c, m: reponse_juge_json(severite="critique"))
    res = juger("sec-sql-concat")
    assert b.appels
    assert res.rapport.findings
    for f in res.rapport.findings:
        assert (f.verification, f.confidence) == ("mixed", "medium")
        assert f.severity == "critical"
        assert f.explanation == "Impact réel."
    assert all(c.modele == "ollama:faux" for c in res.constats)
    assert "ollama:faux" in res.rapport.summary
    assert not any("aucun modèle" in lim for lim in res.rapport.limitations)


def test_faux_positif_fait_disparaitre_le_finding():
    sans_modele()
    tous = juger("sec-sql-concat").rapport.findings
    cible = (tous[0].file, tous[0].line)
    signalement = f"Fichier : {cible[0]}, ligne {cible[1]}\n"
    brancher(lambda c, m: reponse_juge_json(vrai=signalement not in m))
    restants = juger("sec-sql-concat").rapport.findings
    assert len(restants) == len(tous) - 1
    assert cible not in {(f.file, f.line) for f in restants}
    assert [f.id for f in restants] == [f"SEC-JUGE-{n:03d}" for n in range(1, len(restants) + 1)]


def test_echec_du_modele_garde_le_candidat_en_low():
    brancher(lambda c, m: ErreurLLM("hors service"))
    rapport = juger("sec-sql-concat").rapport
    assert rapport.findings
    for f in rapport.findings:
        assert (f.verification, f.confidence) == ("automated", "low")


def test_sans_modele_candidats_rapportes_et_limite():
    sans_modele()
    rapport = juger("sec-sql-concat").rapport
    assert rapport.findings
    assert all((f.verification, f.confidence) == ("automated", "low") for f in rapport.findings)
    assert agents_secu.LIMITE_SANS_MODELE in rapport.limitations
    assert "aucun modèle configuré : candidats non jugés, faux positifs possibles" in rapport.limitations
    assert agent_llm.sans_modele()


# --- secrets ------------------------------------------------------------------------


VALEURS_FACTICES = [
    "AKIAIOSFODNN7EXAMPLE",
    "factice-pour-les-tests-42", "cle-factice-9f8e7d6c", "factice-mdp-123", "factice-secret-django-0001",
    "factice-yaml-mdp-77", "factice-compose-55", "factice-front-cle-31", "factice-test-mdp-99",
    "factice-docker-jeton-8", "factice-env-1234",
]


@pytest.mark.parametrize("avec_modele", [False, True])
def test_aucun_secret_en_clair(tmp_path, avec_modele):
    if avec_modele:
        brancher(lambda c, m: reponse_juge_json())
    else:
        sans_modele()
    texte = ecrire(juger("sec-secret-en-dur"), tmp_path)
    assert "****" in texte
    for valeur in VALEURS_FACTICES:
        assert valeur not in texte, valeur


def test_reponse_du_modele_masquee(tmp_path):
    """Même si le modèle recopie un secret, il est masqué dans le JSON."""
    fuite = json.dumps({"probleme": "Le jeton AKIAIOSFODNN7EXAMPLE fuit.", "a_corriger": "oui",
                        "severite": "critique", "correction": 'password = "factice-pour-les-tests-42"'})
    brancher(lambda c, m: fuite)
    texte = ecrire(juger("sec-secret-en-dur"), tmp_path)
    assert "AKIAIOSFODNN7EXAMPLE" not in texte
    assert "factice-pour-les-tests-42" not in texte


# --- projet et ligne de commande ------------------------------------------------------


def test_dossier_inexistant_refuse(tmp_path):
    with pytest.raises(DepotIntrouvable, match="introuvable"):
        construire_inventaire(tmp_path / "absent")


def _lancer(*args: str, tmp_path: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "AUDIT_LLM": "aucun", "PATH": str(tmp_path / "vide")}  # ni gitleaks ni npm
    return subprocess.run(
        [sys.executable, "agents/security/main.py", *args],
        cwd=RACINE, env=env, capture_output=True, text=True, timeout=60,
    )


def test_main_bout_en_bout(tmp_path):
    sortie = tmp_path / "rapports"
    proc = _lancer("tests/fixtures/sec-sql-concat", "--sortie", str(sortie), "--enqueteur", tmp_path=tmp_path)
    assert proc.returncode == 0, proc.stderr
    chemin = sortie / "sec-sql-concat" / "agent-juge.json"
    assert chemin.is_file()
    rapport = AuditReport.model_validate_json(chemin.read_text(encoding="utf-8"))
    assert rapport.agent == "juge" and rapport.findings
    assert "aucun" in rapport.summary
    assert (sortie / "sec-sql-concat" / "trace.jsonl").is_file()
    assert "Rapport généré" in proc.stdout


def test_main_chemin_invalide_code_non_nul(tmp_path):
    proc = _lancer(str(tmp_path / "absent"), "--sortie", str(tmp_path / "r"), tmp_path=tmp_path)
    assert proc.returncode != 0
    assert "introuvable" in proc.stderr


# --- agent enquêteur ------------------------------------------------------------------

LIGNE_REELLE = 18  # tests/fixtures/sec-sql-concat/app.py : route sans authentification, loin des constats du juge


def constat_enqueteur(fichier="app.py", ligne=LIGNE_REELLE, extrait='@app.route("/user")', **autres) -> dict:
    """Un ConstatEnqueteur (auditor/contrat.py) tel que le modèle le renverrait."""
    return {"regle": "sec.route-sans-auth", "titre": "Route sans authentification", "severite": "majeure",
            "fichier": fichier, "ligne": ligne, "extrait": extrait,
            "probleme": "N'importe qui lit les utilisateurs.", "correction": "Exiger une session.", **autres}


def repondre_enqueteur(*constats: dict):
    """Réponse RapportEnqueteur pour l'enquêteur ; toute autre étape (juge) est une erreur de test."""
    def reponses(consigne, message):
        assert "auditeur de code expert" in consigne, "seul l'enquêteur doit appeler le modèle ici"
        return json.dumps({"constats": list(constats)})
    return reponses


def juge_puis_enqueteur(fixture: str, reponses, actif: bool = True):
    """Juge sans modèle (constats déterministes), puis enquêteur branché sur le faux backend."""
    sans_modele()
    inv = Inventaire.depuis(FIXTURES / fixture)
    juge_res = agents_secu.agent_juge(inv, inv.nom, paralleles=1)
    b = brancher(reponses)
    return agents_secu.agent_enqueteur(inv, inv.nom, juge_res.constats, actif=actif), juge_res, b


def test_enqueteur_non_demande_rapport_vide(tmp_path):
    b = brancher(lambda c, m: pytest.fail("le modèle ne doit pas être appelé"))
    inv = Inventaire.depuis(FIXTURES / "sec-sql-concat")
    res = agents_secu.agent_enqueteur(inv, inv.nom, [], actif=False)
    assert not b.appels
    rapport = AuditReport.model_validate_json(json.dumps(res.rapport.model_dump()))
    assert rapport.agent == "enqueteur" and rapport.findings == []
    assert rapport.limitations == ["enquêteur non demandé (--enqueteur)"]
    assert "--enqueteur" in rapport.summary
    assert res.regles == {} and res.constats == []


def test_enqueteur_sans_modele_rapport_vide():
    sans_modele()
    inv = Inventaire.depuis(FIXTURES / "sec-sql-concat")
    res = agents_secu.agent_enqueteur(inv, inv.nom, [], actif=True)
    rapport = AuditReport.model_validate(res.rapport.model_dump())
    assert rapport.findings == []
    assert rapport.limitations == ["enquêteur impossible sans modèle (AUDIT_LLM=aucun)"]
    assert "AUDIT_LLM=aucun" in rapport.summary


def test_enqueteur_garde_le_vrai_et_rejette_l_invente(capsys):
    vrai = constat_enqueteur()
    invente = constat_enqueteur(ligne=5, extrait="db.execute(user_input)  # n'existe pas")
    res, _, b = juge_puis_enqueteur("sec-sql-concat", repondre_enqueteur(vrai, invente))
    assert b.appels
    assert "Attention : l'enquêteur envoie les fichiers source" in capsys.readouterr().out
    findings = res.rapport.findings
    assert [f.id for f in findings] == ["SEC-ENQ-001"]
    f = findings[0]
    assert (f.file, f.line) == ("app.py", LIGNE_REELLE)
    assert (f.category, f.verification, f.confidence, f.severity) == ("securite", "manual", "medium", "high")
    assert f.code_evidence == '@app.route("/user")'  # la ligne réelle, pas la copie du modèle
    assert res.regles == {"SEC-ENQ-001": "sec.route-sans-auth"}
    assert len(res.constats) == 1
    lims = res.rapport.limitations
    assert any("2 constat(s) proposé(s)" in lim and "1 gardé(s)" in lim and "1 rejeté(s)" in lim
               and "1 extrait(s) introuvable(s)" in lim and "0 doublon(s)" in lim for lim in lims), lims
    assert "petit modèle, résultats de l'enquêteur limités" in lims  # le faux backend est un ollama


def test_enqueteur_rejette_un_doublon_du_juge():
    sans_modele()
    inv = Inventaire.depuis(FIXTURES / "sec-sql-concat")
    deja = agents_secu.agent_juge(inv, inv.nom).constats
    cible = next(c for c in deja if c.emplacements[0].fichier == "app.py")
    ligne = cible.emplacements[0].ligne
    extrait = inv.lignes("app.py")[ligne - 2].strip() or inv.lignes("app.py")[ligne - 1].strip()
    doublon = constat_enqueteur(ligne=ligne - 1, extrait=extrait, regle="sec.injection-indirecte")
    res, _, _ = juge_puis_enqueteur("sec-sql-concat", repondre_enqueteur(doublon))
    assert res.rapport.findings == []
    assert any("1 rejeté(s)" in lim and "1 doublon(s) du juge" in lim for lim in res.rapport.limitations)


def test_enqueteur_enveloppe_identique_au_template_et_sans_secret(tmp_path):
    fuite = constat_enqueteur(
        fichier="src/config.js", ligne=4, extrait='const awsExemple = "AKIAIOSFODNN7EXAMPLE";',
        regle="injection-indirecte", probleme="La clé AKIAIOSFODNN7EXAMPLE fuit.",
        correction='Retirer "AKIAIOSFODNN7EXAMPLE" du code.',
    )
    res, _, _ = juge_puis_enqueteur("sec-secret-en-dur", repondre_enqueteur(fuite))
    chemin = tmp_path / "agent-enqueteur.json"
    chemin.write_text(json.dumps(res.rapport.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")
    texte = chemin.read_text(encoding="utf-8")
    brut = json.loads(texte)
    AuditReport.model_validate(brut)
    assert set(brut) == set(TEMPLATE)
    assert brut["agent"] == "enqueteur"
    if brut["findings"]:  # gardé seulement si le juge ne l'a pas déjà signalé
        for f in brut["findings"]:
            assert set(f) == set(TEMPLATE["findings"][0])
    assert "AKIAIOSFODNN7EXAMPLE" not in texte


def test_enqueteur_constat_hors_juge_sans_secret_en_clair(tmp_path):
    """Constat gardé (pas de juge) dont le modèle recopie une clé : tout est masqué."""
    inv = Inventaire.depuis(FIXTURES / "sec-secret-en-dur")
    brancher(repondre_enqueteur(constat_enqueteur(
        fichier="src/config.js", ligne=4, extrait='const awsExemple = "AKIAIOSFODNN7EXAMPLE";',
        probleme="La clé AKIAIOSFODNN7EXAMPLE fuit.", correction='Retirer "AKIAIOSFODNN7EXAMPLE".',
    )))
    res = agents_secu.agent_enqueteur(inv, inv.nom, [], actif=True)
    assert [f.id for f in res.rapport.findings] == ["SEC-ENQ-001"]
    texte = json.dumps(res.rapport.model_dump(), ensure_ascii=False)
    assert "AKIAIOSFODNN7EXAMPLE" not in texte
    assert "****" in texte
    for f in json.loads(texte)["findings"]:
        assert set(f) == set(TEMPLATE["findings"][0])


def test_enqueteur_echec_du_modele_ne_plante_pas():
    res, _, b = juge_puis_enqueteur("sec-sql-concat", lambda c, m: ErreurLLM("hors service"))
    assert b.appels
    assert res.rapport.findings == []
    assert any("non analysé" in lim for lim in res.rapport.limitations)
    assert any("0 constat(s) proposé(s)" in lim for lim in res.rapport.limitations)


def test_enqueteur_erreur_inattendue_ecrite_dans_limitations(monkeypatch):
    def plante(*args, **kwargs):
        raise RuntimeError("panne imprévue")

    monkeypatch.setattr(agents_secu.enqueteur, "enqueter", plante)
    res, _, _ = juge_puis_enqueteur("sec-sql-concat", repondre_enqueteur())
    assert res.rapport.findings == []
    assert any("enquêteur interrompu" in lim and "panne imprévue" in lim for lim in res.rapport.limitations)


def test_main_enqueteur_ecrit_les_deux_json(tmp_path):
    sortie = tmp_path / "rapports"
    proc = _lancer("tests/fixtures/sec-xss", "--enqueteur", "--sortie", str(sortie), tmp_path=tmp_path)
    assert proc.returncode == 0, proc.stderr
    dossier = sortie / "sec-xss"
    juge_ = AuditReport.model_validate_json((dossier / "agent-juge.json").read_text(encoding="utf-8"))
    enq = AuditReport.model_validate_json((dossier / "agent-enqueteur.json").read_text(encoding="utf-8"))
    assert juge_.agent == "juge" and enq.agent == "enqueteur"
    assert enq.findings == []
    assert "enquêteur impossible sans modèle (AUDIT_LLM=aucun)" in enq.limitations
    assert "Enquêteur : 0 finding(s)" in proc.stdout


def test_main_sans_option_enqueteur_non_demande(tmp_path):
    sortie = tmp_path / "rapports"
    proc = _lancer("tests/fixtures/sec-xss", "--sortie", str(sortie), tmp_path=tmp_path)
    assert proc.returncode == 0, proc.stderr
    enq = AuditReport.model_validate_json((sortie / "sec-xss" / "agent-enqueteur.json").read_text(encoding="utf-8"))
    assert enq.limitations == ["enquêteur non demandé (--enqueteur)"]
