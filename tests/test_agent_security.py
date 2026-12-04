"""Tests de l'agent sécurité (agents/security/) : l'agent juge, l'agent enquêteur et l'agent conformité.

Aucun appel réseau ni LLM : un faux backend remplace le modèle, gitleaks, npm et semgrep sont rendus absents
(semgrep est simulé, jamais lancé).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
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
from agent import referentiels  # noqa: E402
from agent import semgrep as agent_semgrep  # noqa: E402
from agent.project import DepotIntrouvable, construire_inventaire  # noqa: E402
from agent.schemas import SEVERITES, AuditReport, Finding, SecurityMapping  # noqa: E402

# main.py importé sous un autre nom (pas de conflit avec un autre `main`), avec le même paquet `agent`.
_spec = importlib.util.spec_from_file_location("main_agent_securite", DOSSIER_AGENT / "main.py")
main_secu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main_secu)

while str(DOSSIER_AGENT) in sys.path:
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
        return None if nom in ("gitleaks", "npm", "semgrep") else vrai_which(nom, *args, **kwargs)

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


# --- agent conformité -----------------------------------------------------------------

DOC_OWASP = RACINE / "docs" / "securite-owasp.md"


def finding(id_="SEC-ENQ-001", titre="URL utilisateur passée à requests.get", **autres) -> Finding:
    valeurs = {
        "id": id_, "category": "securite", "title": titre, "severity": "high", "file": "app.py", "line": 12,
        "code_evidence": "requests.get(request.args['url'])",
        "explanation": "Le serveur appelle une URL choisie par l'utilisateur.",
        "recommendation": "Liste blanche d'hôtes.", "confidence": "medium", "verification": "manual",
    }
    return Finding(**{**valeurs, **autres})


def resultat(agent: str, regles: dict[str, str], findings: list[Finding] | None = None) -> agents_secu.ResultatAgent:
    findings = findings if findings is not None else [finding(id_) for id_ in regles]
    rapport = agents_secu.build_report(agent=agent, project="demo", findings=findings, manual_checks=[])
    return agents_secu.ResultatAgent(rapport=rapport, regles=regles)


def vide(agent: str) -> agents_secu.ResultatAgent:
    return resultat(agent, {})


def reponse_conformite(**autres) -> str:
    valeurs = {"justification": "URL utilisateur appelée par le serveur.", "owasp_top10": "A10:2021 Server-Side "
               "Request Forgery (SSRF)", "cwe": "CWE-918", "cheat_sheet": "Server Side Request Forgery Prevention "
               "Cheat Sheet", "mapping_confidence": "high"}
    return json.dumps({**valeurs, **autres})


def conformite_ssrf(reponses) -> tuple[AuditReport, FauxBackend]:
    b = brancher(reponses)
    rapport = agents_secu.agent_conformite(vide("juge"), resultat("enqueteur", {"SEC-ENQ-001": "sec.ssrf"}), "demo")
    return rapport, b


def test_conformite_enveloppe_du_template_et_aucun_finding(tmp_path):
    sans_modele()
    rapport = agents_secu.agent_conformite(juger("sec-sql-concat"), vide("enqueteur"), "sec-sql-concat")
    chemin = tmp_path / "agent-conformite.json"
    chemin.write_text(json.dumps(rapport.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")
    brut = json.loads(chemin.read_text(encoding="utf-8"))
    AuditReport.model_validate(brut)
    assert set(brut) == set(TEMPLATE)
    assert brut["agent"] == "conformite" and brut["findings"] == []
    assert brut["mappings"]
    for m in brut["mappings"]:
        assert set(m) == set(SecurityMapping.model_fields)
    assert agents_secu.LIMITE_STATIQUE in brut["limitations"]
    assert "correspondance(s)" in brut["summary"]


def test_une_correspondance_par_finding_du_juge_et_de_l_enqueteur():
    vrai = constat_enqueteur()
    res_enq, res_juge, _ = juge_puis_enqueteur("sec-sql-concat", repondre_enqueteur(vrai))
    assert res_juge.rapport.findings and res_enq.rapport.findings
    brancher(lambda c, m: reponse_conformite(owasp_top10="A01:2021 Broken Access Control", cwe="CWE-306",
                                             cheat_sheet="Authorization Cheat Sheet"))
    rapport = agents_secu.agent_conformite(res_juge, res_enq, "sec-sql-concat")
    ids = [f.id for f in res_juge.rapport.findings + res_enq.rapport.findings]
    assert sorted(m.finding_id for m in rapport.mappings) == sorted(ids)
    par_id = {m.finding_id: m for m in rapport.mappings}
    for f in res_juge.rapport.findings:
        m = par_id[f.id]
        assert (m.owasp_top10, m.cwe, m.cheat_sheet) == (
            "A03:2021 Injection", "CWE-89", "SQL Injection Prevention Cheat Sheet")
        assert m.mapping_confidence == "high"
    enq = par_id["SEC-ENQ-001"]
    assert (enq.owasp_top10, enq.cwe, enq.cheat_sheet) == (
        "A01:2021 Broken Access Control", "CWE-306", "Authorization Cheat Sheet")
    assert rapport.findings == []


def test_regles_de_la_table_sans_appel_au_modele():
    sans_modele()
    res_juge = juger("sec-secret-en-dur")
    b = brancher(lambda c, m: pytest.fail("une règle de la table ne doit pas appeler le modèle"))
    rapport = agents_secu.agent_conformite(res_juge, vide("enqueteur"), "sec-secret-en-dur")
    assert b.appels == []
    assert len(rapport.mappings) == len(res_juge.rapport.findings)
    assert all(m.mapping_confidence == "high" for m in rapport.mappings)
    assert rapport.manual_checks == []


def test_hors_table_reponse_valide_reprise():
    rapport, b = conformite_ssrf(lambda c, m: reponse_conformite())
    assert len(b.appels) == 1
    consigne, message = b.appels[0]
    assert consigne.startswith(agents_secu.CONSIGNE_CONFORMITE)
    assert "Règle : sec.ssrf" in message and "SEC-ENQ-001" not in message
    [m] = rapport.mappings
    assert m.finding_id == "SEC-ENQ-001"
    assert m.owasp_top10 == "A10:2021 Server-Side Request Forgery (SSRF)"
    assert m.cwe == "CWE-918"
    assert m.cheat_sheet == "Server Side Request Forgery Prevention Cheat Sheet"
    assert m.mapping_confidence == "medium"  # le modèle plafonne à medium : seule la table donne high
    assert rapport.manual_checks == []
    assert "1 par le modèle" in rapport.summary


def test_hors_table_reponse_inventee_null_et_low():
    rapport, _ = conformite_ssrf(lambda c, m: reponse_conformite(
        owasp_top10="A11:2021 Prompt Injection", cwe="CWE-abc", cheat_sheet="Super Secure Coding Cheat Sheet"))
    [m] = rapport.mappings
    assert (m.owasp_top10, m.cwe, m.cheat_sheet) == (None, None, None)
    assert m.mapping_confidence == "low"
    assert "Vérifier la catégorie OWASP de SEC-ENQ-001" in rapport.manual_checks
    assert "Vérifier la CWE de SEC-ENQ-001" in rapport.manual_checks
    assert "Vérifier la fiche OWASP Cheat Sheet de SEC-ENQ-001" in rapport.manual_checks
    assert any("3 référence(s) proposée(s) par le modèle hors des listes fermées" in lim
               for lim in rapport.limitations)


def test_hors_table_une_seule_valeur_inventee_abaisse_a_low():
    rapport, _ = conformite_ssrf(lambda c, m: reponse_conformite(cwe="918"))
    [m] = rapport.mappings
    assert m.owasp_top10 == "A10:2021 Server-Side Request Forgery (SSRF)"
    assert m.cwe is None and m.mapping_confidence == "low"
    assert rapport.manual_checks == ["Vérifier la CWE de SEC-ENQ-001"]


def test_finding_id_pose_par_le_code():
    rapport, _ = conformite_ssrf(lambda c, m: json.dumps({**json.loads(reponse_conformite()),
                                                         "finding_id": "SEC-ENQ-999"}))
    assert [m.finding_id for m in rapport.mappings] == ["SEC-ENQ-001"]


def test_hors_table_sans_modele_null_et_limite():
    sans_modele()
    rapport = agents_secu.agent_conformite(vide("juge"), resultat("enqueteur", {"SEC-ENQ-001": "sec.ssrf"}), "demo")
    [m] = rapport.mappings
    assert (m.owasp_top10, m.cwe, m.cheat_sheet, m.mapping_confidence) == (None, None, None, "low")
    assert any("AUDIT_LLM=aucun" in lim and "1 correspondance(s)" in lim for lim in rapport.limitations)
    assert "Vérifier la catégorie OWASP de SEC-ENQ-001" in rapport.manual_checks


def test_hors_table_erreur_llm_null_et_limite():
    rapport, b = conformite_ssrf(lambda c, m: ErreurLLM("hors service"))
    assert b.appels
    [m] = rapport.mappings
    assert (m.owasp_top10, m.mapping_confidence) == (None, "low")
    assert any("1 correspondance(s) laissée(s) à null : échec du modèle" in lim for lim in rapport.limitations)


def test_conformite_ne_fuit_aucun_secret():
    fuite = finding(code_evidence='key = "AKIAIOSFODNN7EXAMPLE"', explanation="La clé AKIAIOSFODNN7EXAMPLE fuit.")
    b = brancher(lambda c, m: reponse_conformite(justification="Clé AKIAIOSFODNN7EXAMPLE exposée."))
    rapport = agents_secu.agent_conformite(
        vide("juge"), resultat("enqueteur", {"SEC-ENQ-001": "sec.ssrf"}, [fuite]), "demo")
    assert "AKIAIOSFODNN7EXAMPLE" not in b.appels[0][1]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(rapport.model_dump(), ensure_ascii=False)


def test_consigne_conformite_courte():
    consigne = agents_secu.CONSIGNE_CONFORMITE
    assert len(consigne.strip().splitlines()) <= 20
    assert "N'invente jamais d'identifiant" in consigne
    assert "null" in consigne
    assert "Ne crée aucun finding" in consigne


@pytest.mark.parametrize("valeur, attendu", [
    ("A03:2021 Injection", "A03:2021 Injection"),
    ("A03:2021-Injection", "A03:2021 Injection"),
    ("a10:2021 server-side request forgery (ssrf)", "A10:2021 Server-Side Request Forgery (SSRF)"),
    ("A01:2021", "A01:2021 Broken Access Control"),
    ("A11:2021 Prompt Injection", None),
    ("A03:2021 Broken Access Control", None),
    ("A1:2017 Injection", None),
    ("Injection", None),
    (None, None),
])
def test_owasp_valide(valeur, attendu):
    assert referentiels.owasp_valide(valeur) == attendu


def test_cwe_et_fiche_valides():
    assert referentiels.cwe_valide(" cwe-918 ") == "CWE-918"
    assert referentiels.cwe_valide("CWE-abc") is None
    assert referentiels.cwe_valide("918") is None
    assert referentiels.cheat_sheet_valide("sql injection prevention cheat sheet") == (
        "SQL Injection Prevention Cheat Sheet")
    assert referentiels.cheat_sheet_valide("Authorization") == "Authorization Cheat Sheet"
    assert referentiels.cheat_sheet_valide("Super Secure Coding Cheat Sheet") is None


def test_table_couvre_les_regles_du_scanner_et_respecte_les_listes_fermees():
    assert set(referentiels.CORRESPONDANCES) == {regle for regle, _ in securite.REGLES}
    assert len(referentiels.CORRESPONDANCES) == 15
    for regle, entree in referentiels.CORRESPONDANCES.items():
        assert set(entree) == {"owasp_top10", "cwe", "cheat_sheet", "justification"}, regle
        assert entree["owasp_top10"] in referentiels.OWASP_TOP10_2021, regle
        assert entree["cwe"] is None or referentiels.MOTIF_CWE.match(entree["cwe"]), regle
        assert entree["cheat_sheet"] is None or entree["cheat_sheet"] in referentiels.CHEAT_SHEETS, regle
        assert entree["justification"], regle


def _table_du_document() -> dict[str, tuple[str, str | None, str | None]]:
    """Règle -> (premier code OWASP « A0x », première CWE ou None, fiche ou None), lus dans docs/securite-owasp.md."""
    table = {}
    for ligne in DOC_OWASP.read_text(encoding="utf-8").splitlines():
        if not ligne.startswith("| `sec."):
            continue
        cellules = [c.strip() for c in ligne.strip("|").split("|")]
        regle = cellules[0].strip("`")
        owasp = re.search(r"A\d\d", cellules[1]).group(0)
        cwe = re.search(r"CWE-\d+", cellules[2])
        fiche = cellules[3] if cellules[3] not in ("—", "") else None
        table[regle] = (owasp, cwe.group(0) if cwe else None, fiche)
    return table


def test_table_en_code_identique_au_document():
    doc = _table_du_document()
    assert list(doc) == list(referentiels.CORRESPONDANCES)
    for regle, entree in referentiels.CORRESPONDANCES.items():
        attendu = (entree["owasp_top10"][:3], entree["cwe"], entree["cheat_sheet"])
        assert doc[regle] == attendu, regle


# --- contrôle de main.py et bout en bout ------------------------------------------------


def _run_avec_faux_conformite(monkeypatch, tmp_path, faux):
    monkeypatch.setattr(main_secu, "configurer_llm", lambda: (llm.configurer(
        Config("aucun", None, None, "http://x", cache=False)), []))
    monkeypatch.setattr(main_secu, "agent_conformite", faux)
    return main_secu.run(FIXTURES / "sec-sql-concat", tmp_path / "rapports")


def test_faux_agent_conformite_qui_cree_un_finding_leve(monkeypatch, tmp_path):
    def faux(juge_, enq, projet):
        rapport = agents_secu.agent_conformite(juge_, enq, projet)
        rapport.findings = [finding("SEC-CONF-001")]
        return rapport

    with pytest.raises(RuntimeError, match="créé des findings"):
        _run_avec_faux_conformite(monkeypatch, tmp_path, faux)
    assert not (tmp_path / "rapports" / "sec-sql-concat" / "agent-conformite.json").exists()


def test_correspondance_d_un_finding_inconnu_leve(monkeypatch, tmp_path):
    def faux(juge_, enq, projet):
        rapport = agents_secu.agent_conformite(juge_, enq, projet)
        rapport.mappings.append(agents_secu.correspondance_nulle("SEC-ENQ-042", "inventé"))
        return rapport

    with pytest.raises(RuntimeError, match="SEC-ENQ-042"):
        _run_avec_faux_conformite(monkeypatch, tmp_path, faux)


def test_main_ecrit_les_trois_json_sans_secret(tmp_path):
    sortie = tmp_path / "rapports"
    proc = _lancer("tests/fixtures/sec-secret-en-dur", "--sortie", str(sortie), tmp_path=tmp_path)
    assert proc.returncode == 0, proc.stderr
    dossier = sortie / "sec-secret-en-dur"
    rapports = {}
    for nom in ("juge", "enqueteur", "conformite"):
        texte = (dossier / f"agent-{nom}.json").read_text(encoding="utf-8")
        for valeur in VALEURS_FACTICES:
            assert valeur not in texte, (nom, valeur)
        rapports[nom] = AuditReport.model_validate_json(texte)
        assert set(json.loads(texte)) == set(TEMPLATE)
    conf = rapports["conformite"]
    assert conf.agent == "conformite" and conf.findings == []
    assert [m.finding_id for m in conf.mappings] == [f.id for f in rapports["juge"].findings]
    assert f"Conformité : {len(conf.mappings)} correspondance(s)" in proc.stdout


# --- semgrep (simulé : ni semgrep, ni réseau) ---------------------------------------------

SQL = FIXTURES / "sec-sql-concat"
LIGNE_LOIN = 10  # app.py : `db = sqlite3.connect("app.db")`, à plus de 2 lignes des candidats du scanner (14, 15…)
SECRET_SEMGREP = "factice-semgrep-0042"
CHECK_SQL = "python.lang.security.audit.formatted-sql-query.formatted-sql-query"


def resultat_semgrep(chemin=SQL / "app.py", ligne=LIGNE_LOIN, check_id=CHECK_SQL, severite="WARNING",
                     owasp=("A01:2017 - Injection", "A03:2021 - Injection"),
                     cwe=("CWE-89: Improper Neutralization of Special Elements used in an SQL Command",)) -> dict:
    return {
        "check_id": check_id, "path": str(chemin),
        "start": {"line": ligne, "col": 1}, "end": {"line": ligne, "col": 10},
        "extra": {
            "message": "Detected possible formatted SQL query.", "severity": severite,
            "lines": f'password = "{SECRET_SEMGREP}"',  # jamais recopié : l'extrait vient de l'Inventaire
            "metadata": {"owasp": list(owasp), "cwe": list(cwe)},
        },
    }


class FauxSemgrep:
    """Remplace subprocess.run dans agent.semgrep et note les appels."""

    def __init__(self, sortie: str | Exception = "", code: int = 0, stderr: str = ""):
        self.sortie, self.code, self.stderr = sortie, code, stderr
        self.appels: list[tuple[list[str], dict]] = []

    def __call__(self, cmd, **kwargs):
        self.appels.append((cmd, kwargs))
        if isinstance(self.sortie, Exception):
            raise self.sortie
        return subprocess.CompletedProcess(cmd, self.code, stdout=self.sortie, stderr=self.stderr)


def simuler_semgrep(monkeypatch, *resultats: dict, sortie: str | Exception | None = None, code: int = 0,
                    stderr: str = "") -> FauxSemgrep:
    """semgrep « installé » et sa sortie JSON factice."""
    vrai_which = shutil.which
    monkeypatch.setattr(agent_semgrep.shutil, "which",
                        lambda nom, *a, **k: "/usr/bin/semgrep" if nom == "semgrep" else vrai_which(nom, *a, **k))
    if sortie is None:
        sortie = json.dumps({"results": list(resultats), "errors": []})
    faux = FauxSemgrep(sortie, code, stderr)
    monkeypatch.setattr(agent_semgrep.subprocess, "run", faux)
    return faux


def ligne_reelle(fixture: Path, fichier: str, ligne: int) -> str:
    return (fixture / fichier).read_text(encoding="utf-8").splitlines()[ligne - 1].strip()


def test_semgrep_absent_aucun_candidat_et_limite():
    inv = Inventaire.depuis(SQL)
    assert agent_semgrep.candidats_semgrep(inv, []) == ([], ["semgrep absent, non utilisé"])
    sans_modele()
    rapport = juger("sec-sql-concat").rapport
    assert "semgrep absent, non utilisé" in rapport.limitations
    assert not any("semgrep" in m for m in rapport.manual_checks)
    assert all(not f.title.startswith("Signalé par semgrep") for f in rapport.findings)


@pytest.mark.parametrize("sortie,code,stderr,attendu", [
    (subprocess.TimeoutExpired(["semgrep"], 60), 0, "", "délai de 60 s dépassé"),
    ("", 2, "Fatal error: invalid configuration", "semgrep en erreur (code 2)"),
    ("ceci n'est pas du JSON", 0, "", "JSON illisible"),
    ('{"pas": "de results"}', 0, "", "JSON illisible"),
    ("", 7, "Failed to download configuration from https://semgrep.dev/c/p/owasp-top-ten", "réseau nécessaire"),
    (OSError("introuvable"), 0, "", "semgrep en erreur (OSError)"),
])
def test_semgrep_en_echec_aucune_exception_et_limite(monkeypatch, sortie, code, stderr, attendu):
    simuler_semgrep(monkeypatch, sortie=sortie, code=code, stderr=stderr)
    candidats, limites = agent_semgrep.candidats_semgrep(Inventaire.depuis(SQL), [])
    assert candidats == []
    assert any(attendu in lim for lim in limites), limites
    sans_modele()
    rapport = juger("sec-sql-concat").rapport  # l'agent continue comme sans semgrep
    assert rapport.findings and any(attendu in lim for lim in rapport.limitations)
    assert all(not f.title.startswith("Signalé par semgrep") for f in rapport.findings)


def test_semgrep_regles_non_telechargees_dans_errors(monkeypatch):
    sortie = json.dumps({"results": [], "errors": [{"message": "Failed to download config p/owasp-top-ten"}]})
    simuler_semgrep(monkeypatch, sortie=sortie)
    _, limites = agent_semgrep.candidats_semgrep(Inventaire.depuis(SQL), [])
    assert any("réseau nécessaire" in lim for lim in limites)


def test_commande_semgrep_lecture_seule_sans_shell(monkeypatch):
    faux = simuler_semgrep(monkeypatch)
    inv = Inventaire.depuis(SQL)
    agent_semgrep.candidats_semgrep(inv, [])
    assert len(faux.appels) == 1
    cmd, kwargs = faux.appels[0]
    assert cmd == ["semgrep", "scan", "--config", "p/owasp-top-ten", "--json", "--metrics=off", "--quiet",
                   str(inv.racine)]
    assert "--metrics=off" in cmd
    assert kwargs["timeout"] == 60
    assert not kwargs.get("shell", False)
    assert kwargs["check"] is False and kwargs["capture_output"] is True


def test_resultat_semgrep_converti_en_candidat(monkeypatch):
    simuler_semgrep(monkeypatch, resultat_semgrep())
    candidats, limites = agent_semgrep.candidats_semgrep(Inventaire.depuis(SQL), [])
    assert limites == []
    (c,) = candidats
    assert (c.axe, c.regle, c.source, c.certain) == ("securite", "sec.semgrep-formatted-sql-query", "semgrep", False)
    assert (c.fichier, c.ligne) == ("app.py", LIGNE_LOIN)
    assert c.extrait == ligne_reelle(SQL, "app.py", LIGNE_LOIN)
    assert c.severite_proposee == "majeure"
    assert "A03:2021 - Injection" in c.reference and "CWE-89" in c.reference
    assert SECRET_SEMGREP not in c.model_dump_json()


@pytest.mark.parametrize("severite,attendu", [("ERROR", "majeure"), ("WARNING", "majeure"), ("INFO", "mineure")])
def test_severite_semgrep(monkeypatch, severite, attendu):
    simuler_semgrep(monkeypatch, resultat_semgrep(severite=severite))
    (c,), _ = agent_semgrep.candidats_semgrep(Inventaire.depuis(SQL), [])
    assert c.severite_proposee == attendu


def test_extrait_semgrep_masque(monkeypatch, tmp_path):
    depot = tmp_path / "depot"
    depot.mkdir()
    (depot / "config.py").write_text('import os\n\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    simuler_semgrep(monkeypatch, resultat_semgrep(chemin=depot / "config.py", ligne=3))
    (c,), _ = agent_semgrep.candidats_semgrep(Inventaire.depuis(depot), [])
    assert "AKIAIOSFODNN7EXAMPLE" not in c.extrait and "AKIA****" in c.extrait


def test_resultat_hors_inventaire_ou_ligne_absente_ignore(monkeypatch, tmp_path):
    ailleurs = tmp_path / "ailleurs.py"
    ailleurs.write_text("x = 1\n", encoding="utf-8")
    simuler_semgrep(monkeypatch, resultat_semgrep(chemin=ailleurs, ligne=1), resultat_semgrep(ligne=999))
    candidats, limites = agent_semgrep.candidats_semgrep(Inventaire.depuis(SQL), [])
    assert candidats == []
    assert any("2 résultat(s) ignoré(s)" in lim for lim in limites)


def test_doublon_du_scanner_a_plus_ou_moins_2_lignes_ecarte(monkeypatch):
    inv = Inventaire.depuis(SQL)
    deja, _ = orchestrateur.scanner("securite", securite, inv)
    assert {(c.fichier, c.ligne) for c in deja} >= {("app.py", 14), ("app.py", 22)}
    simuler_semgrep(monkeypatch, resultat_semgrep(ligne=12), resultat_semgrep(ligne=24),
                    resultat_semgrep(ligne=LIGNE_LOIN), resultat_semgrep(ligne=LIGNE_LOIN, check_id="autre.regle"))
    candidats, _ = agent_semgrep.candidats_semgrep(inv, deja)
    assert [(c.fichier, c.ligne) for c in candidats] == [("app.py", LIGNE_LOIN)]  # 12 et 24 : doublons ; 10 : une fois


@pytest.mark.parametrize("avec_modele", [False, True])
def test_resultat_semgrep_devient_finding_du_juge(monkeypatch, tmp_path, avec_modele):
    simuler_semgrep(monkeypatch, resultat_semgrep(), resultat_semgrep(ligne=24))
    if avec_modele:
        b = brancher(lambda c, m: reponse_juge_json())
    else:
        sans_modele()
    res = juger("sec-sql-concat")
    texte = ecrire(res, tmp_path)
    semgrep_ = [f for f in res.rapport.findings if res.regles[f.id] == "sec.semgrep-formatted-sql-query"]
    assert len(semgrep_) == 1  # la ligne 24 double le candidat du scanner ligne 22
    f = semgrep_[0]
    assert (f.file, f.line, f.severity) == ("app.py", LIGNE_LOIN, "high")
    assert f.code_evidence == ligne_reelle(SQL, "app.py", LIGNE_LOIN)
    attendu = ("mixed", "medium") if avec_modele else ("automated", "low")
    assert (f.verification, f.confidence) == attendu
    if avec_modele:
        assert any(f"ligne {LIGNE_LOIN}" in m for _, m in b.appels)
    assert SECRET_SEMGREP not in texte
    assert any(m.startswith("semgrep (p/owasp-top-ten") and "1 envoyé(s) au juge" in m
               for m in res.rapport.manual_checks)
    assert "semgrep absent, non utilisé" not in res.rapport.limitations
    brut = json.loads(texte)
    AuditReport.model_validate(brut)
    assert set(brut) == set(TEMPLATE)
    for finding_ in brut["findings"]:
        assert set(finding_) == set(TEMPLATE["findings"][0])


def test_sans_semgrep_desactive_meme_installe(monkeypatch):
    faux = simuler_semgrep(monkeypatch, resultat_semgrep())
    sans_modele()
    inv = Inventaire.depuis(SQL)
    rapport = agents_secu.agent_juge(inv, inv.nom, avec_semgrep=False).rapport
    assert not faux.appels
    assert "semgrep désactivé (--sans-semgrep)" in rapport.limitations
    assert all(f.line != LIGNE_LOIN for f in rapport.findings)


def test_main_option_sans_semgrep(tmp_path):
    sortie = tmp_path / "rapports"
    proc = _lancer("tests/fixtures/sec-sql-concat", "--sortie", str(sortie), "--sans-semgrep", tmp_path=tmp_path)
    assert proc.returncode == 0, proc.stderr
    rapport = AuditReport.model_validate_json((sortie / "sec-sql-concat" / "agent-juge.json").read_text("utf-8"))
    assert "semgrep désactivé (--sans-semgrep)" in rapport.limitations
    proc = _lancer("tests/fixtures/sec-sql-concat", "--sortie", str(sortie), tmp_path=tmp_path)  # PATH vide
    rapport = AuditReport.model_validate_json((sortie / "sec-sql-concat" / "agent-juge.json").read_text("utf-8"))
    assert "semgrep absent, non utilisé" in rapport.limitations


def test_conformite_semgrep_reprend_owasp_et_cwe_des_metadonnees(monkeypatch, tmp_path):
    simuler_semgrep(monkeypatch, resultat_semgrep())
    b = brancher(lambda c, m: reponse_juge_json() if c != agents_secu.CONSIGNE_CONFORMITE else AssertionError())
    res = juger("sec-sql-concat")
    rapport = agents_secu.agent_conformite(res, vide("enqueteur"), "sec-sql-concat")
    assert not [c for c, _ in b.appels if c == agents_secu.CONSIGNE_CONFORMITE]  # aucun appel au modèle
    (fid,) = [i for i, r in res.regles.items() if r.startswith("sec.semgrep-")]
    assert set(res.regles) == {f.id for f in res.rapport.findings}
    m = next(m for m in rapport.mappings if m.finding_id == fid)
    assert (m.owasp_top10, m.cwe, m.cheat_sheet) == ("A03:2021 Injection", "CWE-89",
                                                     "SQL Injection Prevention Cheat Sheet")
    assert m.mapping_confidence == "high"
    assert "1 par semgrep" in rapport.summary
    assert [x.finding_id for x in rapport.mappings] == [f.id for f in res.rapport.findings]
    chemin = tmp_path / "agent-conformite.json"
    chemin.write_text(json.dumps(rapport.model_dump(), ensure_ascii=False), encoding="utf-8")
    brut = json.loads(chemin.read_text(encoding="utf-8"))
    assert set(brut) == set(TEMPLATE) and brut["findings"] == []
    AuditReport.model_validate(brut)


def test_conformite_semgrep_metadonnees_invalides_repli_sur_le_modele(monkeypatch):
    simuler_semgrep(monkeypatch, resultat_semgrep(owasp=("A01:2017 - Injection",), cwe=("CWE-abc",)))
    sans_modele()
    res = juger("sec-sql-concat")
    (fid,) = [i for i, r in res.regles.items() if r.startswith("sec.semgrep-")]
    rapport = agents_secu.agent_conformite(res, vide("enqueteur"), "sec-sql-concat")
    m = next(m for m in rapport.mappings if m.finding_id == fid)
    assert (m.owasp_top10, m.cwe, m.mapping_confidence) == (None, None, "low")
    assert m.justification == agents_secu.JUSTIFICATION_SANS_MODELE


def test_correspondance_semgrep_partielle_et_validee():
    m = agents_secu.correspondance_semgrep("SEC-JUGE-001", "sec.semgrep-x", "OWASP : A03:2021 - Injection")
    assert (m.owasp_top10, m.cwe, m.cheat_sheet, m.mapping_confidence) == ("A03:2021 Injection", None, None, "medium")
    m = agents_secu.correspondance_semgrep("SEC-JUGE-001", "sec.semgrep-x", "OWASP : A03:2021 - Broken Access "
                                           "Control ; CWE-78: OS Command Injection")
    assert (m.owasp_top10, m.cwe, m.cheat_sheet) == (None, "CWE-78", "OS Command Injection Defense Cheat Sheet")
    assert agents_secu.correspondance_semgrep("SEC-JUGE-001", "sec.ssrf", "CWE-918") is None
