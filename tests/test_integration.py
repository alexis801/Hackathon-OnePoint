"""Tests de l'intégration (P4) : inventaire, client LLM, juge, vérification, rapport, orchestrateur.

Aucun appel réseau : un faux backend LLM et un faux module d'axe remplacent les vrais.
"""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

from auditor import llm, orchestrateur, verification
from auditor.contrat import Candidat, Constat, Emplacement, ResultatScan, Verdict
from auditor.inventaire import Inventaire
from auditor.llm.backends import Backend, ErreurLLM, ErreurTransitoire, schema_strict
from auditor.llm.config import Config
from auditor.masquage import masquer
from auditor.rapport import numeroter

MINI = Path(__file__).parent / "fixtures" / "p4-mini"


# --- outils de test ------------------------------------------------------------


class FauxBackend(Backend):
    """Renvoie les réponses données dans l'ordre (ou une fonction du message) et note les appels."""

    def __init__(self, reponses):
        super().__init__(Config("ollama", "faux", None, "http://x"))
        self.reponses = reponses
        self.appels: list[tuple[str, str]] = []

    def completer(self, consigne, message, schema):
        self.appels.append((consigne, message))
        if callable(self.reponses):
            return self.reponses(consigne, message)
        r = self.reponses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def brancher(reponses, backend="ollama") -> FauxBackend:
    b = FauxBackend(reponses)
    llm.configurer(Config(backend, "faux", None, "http://x", cache=False), b)
    return b


def verdict_json(vrai=True, severite="majeure") -> str:
    """Réponse au format Verdict (tests du client LLM)."""
    return json.dumps({"vrai_probleme": vrai, "severite": severite, "probleme": "Impact réel.", "correction": "Corriger."})


def reponse_juge_json(vrai=True, severite="majeure") -> str:
    """Réponse au format demandé par juge.py (a_corriger oui/non), convertie ensuite en Verdict."""
    return json.dumps({"probleme": "Impact réel.", "a_corriger": "oui" if vrai else "non", "severite": severite,
                       "correction": "Corriger."})


def faux_axe(axe: str, candidats: list[Candidat], **attributs):
    m = types.ModuleType(f"auditor.axes.{axe}")
    m.AXE = axe
    m.trouver_candidats = lambda inv: ResultatScan(candidats=candidats, verifications=[f"test {axe}"])
    m.CONSIGNE_JUGE = f"Consigne {axe}"
    m.CONSIGNE_ENQUETEUR = ""
    for k, v in attributs.items():
        setattr(m, k, v)
    return m


def cand(**kw) -> Candidat:
    base = dict(axe="accessibilite", regle="a11y.img-sans-alt", titre="Image sans alt", fichier="index.html",
                ligne=5, extrait='<img src="img/logo.png">', severite_proposee="majeure", source="scanner:test")
    base.update(kw)
    return Candidat(**base)


@pytest.fixture(autouse=True)
def sans_pause(monkeypatch):
    monkeypatch.setattr(llm, "PAUSES_REESSAI", (0, 0))


# --- inventaire ----------------------------------------------------------------


def test_inventaire_filtre_et_classe():
    inv = Inventaire.depuis(MINI)
    assert "index.html" in inv.fichiers and "src/server.js" in inv.fichiers and ".env" in inv.fichiers
    assert "img/logo.png" in inv.assets and "img/logo.png" not in inv.fichiers
    assert inv.dossiers_generes == ["node_modules/"]
    assert not any(f.startswith("node_modules/") for f in inv.fichiers)
    assert inv.par_extension(".HTML", "js") == ["index.html", "src/server.js"]


def test_inventaire_lecture_sure():
    inv = Inventaire.depuis(MINI)
    assert inv.lire("absent.txt") == ""
    assert inv.lire("../../../etc/passwd") == ""  # pas de sortie du dépôt
    ctx = inv.contexte("src/server.js", 6)
    assert "> 6 | " in ctx
    assert len(inv.contexte("src/server.js", 6, rayon=100)) <= 1500


# --- masquage ------------------------------------------------------------------


@pytest.mark.parametrize("brut, interdit", [
    ('const API_KEY = "hk_live_0123456789abcdef";', "0123456789abcdef"),
    ("DB_PASSWORD=factice-pour-les-tests-42", "factice-pour"),
    ("postgres://admin:motdepasse@db:5432/app", "motdepasse"),
    ('stripe("sk_live_51Habcdefghijklmnop")', "51Habcdefgh"),
    ('La clé "hk_live_0123456789abcdef" est exposée.', "0123456789abcdef"),
    ('const SECRET = process.env.JWT_SECRET || "reservsalles-secret";', "reservsalles-secret"),
])
def test_masquage(brut, interdit):
    assert interdit not in masquer(brut)


def test_masquage_ne_touche_pas_le_code_ordinaire():
    for s in ['if (password === req.body.password)', 'secret: process.env.SECRET', '<input type="password">']:
        assert masquer(s) == s


# --- client LLM ----------------------------------------------------------------


def test_demander_extrait_le_json_autour_du_texte():
    brancher(["Voici : " + verdict_json() + " fin"])
    v = llm.demander("c", "m", Verdict)
    assert v.vrai_probleme and v.severite == "majeure"


def test_demander_relance_avec_l_erreur_de_validation():
    mauvais = json.dumps({"vrai_probleme": True, "severite": "grave", "probleme": "x", "correction": "y"})
    b = brancher([mauvais, verdict_json()])
    assert llm.demander("c", "m", Verdict).severite == "majeure"
    assert "severite" in b.appels[1][1]  # l'erreur exacte est renvoyée au modèle


def test_demander_reessaie_les_erreurs_transitoires_puis_abandonne():
    brancher([ErreurTransitoire("x"), verdict_json()])
    assert llm.demander("c", "m", Verdict).vrai_probleme
    brancher([ErreurTransitoire("x")] * 3)
    with pytest.raises(ErreurLLM):
        llm.demander("c", "m", Verdict)


def test_demander_schema_dans_la_consigne():
    b = brancher([verdict_json()])
    llm.demander("Consigne", "m", Verdict)
    assert "vrai_probleme" in b.appels[0][0]


def test_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(llm, "DOSSIER_CACHE", tmp_path)
    b = FauxBackend([verdict_json()])
    llm.configurer(Config("ollama", "faux", None, "http://x", cache=True), b)
    llm.demander("c", "m", Verdict)
    llm.demander("c", "m", Verdict)  # deuxième fois : depuis le cache
    assert len(b.appels) == 1


def test_schema_strict_pour_codex():
    s = schema_strict(Verdict.model_json_schema())
    assert s["additionalProperties"] is False and set(s["required"]) == set(s["properties"])


# --- vérification --------------------------------------------------------------


def constat_enq(fichier="src/server.js", ligne=6, extrait='const sql = "SELECT * FROM users WHERE id = " + req.query.id;'):
    return Constat(axe="securite", regle="sec.sql", titre="Injection SQL", severite="critique",
                   emplacements=[Emplacement(fichier=fichier, ligne=ligne)], probleme="p", preuve=extrait,
                   correction="c", source="enqueteur:test", jugement="llm")


def test_verification_garde_un_extrait_reel_et_corrige_la_ligne():
    inv = Inventaire.depuis(MINI)
    gardes = verification.verifier_enqueteur([constat_enq(ligne=8)], [], inv)
    assert len(gardes) == 1 and gardes[0].emplacements[0].ligne == 6


@pytest.mark.parametrize("c", [
    constat_enq(extrait="db.execute(userInput)"),           # inventé
    constat_enq(fichier="src/absent.js"),                    # fichier inexistant
    constat_enq(ligne=1),                                    # trop loin de la vraie ligne
    constat_enq(extrait="  "),                               # extrait vide
])
def test_verification_rejette_les_hallucinations(c):
    assert verification.verifier_enqueteur([c], [], Inventaire.depuis(MINI)) == []


def test_verification_supprime_les_doublons():
    inv = Inventaire.depuis(MINI)
    existant = constat_enq(ligne=7)
    assert verification.verifier_enqueteur([constat_enq()], [existant], inv) == []


def test_regroupement_par_regle():
    a = constat_enq().model_copy(update={"severite": "mineure"})
    b = constat_enq(ligne=3).model_copy(update={"severite": "critique"})
    (g,) = verification.regrouper([a, b])
    assert g.severite == "critique" and len(g.emplacements) == 2


def test_numerotation_par_axe_et_severite():
    c1 = constat_enq().model_copy(update={"severite": "mineure"})
    c2 = constat_enq().model_copy(update={"severite": "critique", "regle": "sec.autre"})
    ids = {c.regle: c.id for c in numeroter([c1, c2])}
    assert ids == {"sec.autre": "SEC-001", "sec.sql": "SEC-002"}


# --- orchestrateur de bout en bout ---------------------------------------------


def lancer(tmp_path, monkeypatch, modules, backend="aucun", reponses=None, **kw):
    monkeypatch.setattr(orchestrateur, "charger_axe", lambda axe: modules.get(axe))
    cfg = Config(backend, "faux", None, "http://x", cache=False)
    faux = FauxBackend(reponses if reponses is not None else [])
    monkeypatch.setattr(llm, "lire_config", lambda cache=True: cfg)
    real_configurer = llm.configurer
    monkeypatch.setattr(llm, "configurer", lambda c=None, b=None: real_configurer(cfg, faux))
    chemin = orchestrateur.auditer(MINI, sortie=tmp_path, **kw)
    constats = json.loads((tmp_path / "p4-mini" / "constats.json").read_text())
    return chemin.read_text(), constats, faux


def test_bout_en_bout_sans_llm(tmp_path, monkeypatch):
    modules = {"accessibilite": faux_axe("accessibilite", [cand()])}
    md, constats, _ = lancer(tmp_path, monkeypatch, modules)
    assert [c["id"] for c in constats] == ["A11Y-001"]
    assert constats[0]["jugement"] == "outil"
    for section in ["## Synthèse", "## À corriger en priorité", "## Accessibilité", "## Sécurité",
                    "## Green IT", "## Méthode", "## Échelle de sévérité", "`index.html:5`"]:
        assert section in md
    assert "indisponible" in md  # sécurité et green IT absents
    assert (tmp_path / "p4-mini" / "trace.jsonl").read_text().strip()


def test_bout_en_bout_avec_juge(tmp_path, monkeypatch):
    candidats = [cand(), cand(ligne=6, regle="a11y.autre", extrait="<p>Bonjour</p>"),
                 cand(regle="a11y.lourd", certain=True, ligne=None, fichier="img/logo.png")]
    modules = {"accessibilite": faux_axe("accessibilite", candidats)}

    def repondre(consigne, message):
        if "rédacteur" in consigne:
            return json.dumps({"synthese": "x", "priorites": []})  # trop court : repli sur la synthèse calculée
        assert "Consigne accessibilite" in consigne
        return reponse_juge_json(vrai="a11y.autre" not in message, severite="critique")

    md, constats, faux = lancer(tmp_path, monkeypatch, modules, backend="ollama", reponses=repondre)
    regles = {c["regle"]: c for c in constats}
    assert set(regles) == {"a11y.img-sans-alt", "a11y.lourd"}  # le faux positif est écarté
    assert regles["a11y.img-sans-alt"]["jugement"] == "llm" and regles["a11y.img-sans-alt"]["severite"] == "critique"
    assert regles["a11y.lourd"]["jugement"] == "outil"
    assert sum("rédacteur" not in c for c, _ in faux.appels) == 2  # le candidat certain n'est pas jugé


def test_un_echec_du_modele_n_arrete_pas_l_audit(tmp_path, monkeypatch):
    modules = {"accessibilite": faux_axe("accessibilite", [cand()])}
    md, constats, _ = lancer(tmp_path, monkeypatch, modules, backend="ollama",
                             reponses=lambda c, m: (_ for _ in ()).throw(ErreurLLM("hors service")))
    assert [c["jugement"] for c in constats] == ["outil"] and "non jugés" in md


def test_un_axe_qui_plante_n_arrete_pas_l_audit(tmp_path, monkeypatch):
    casse = faux_axe("securite", [])
    casse.trouver_candidats = lambda inv: 1 / 0
    modules = {"accessibilite": faux_axe("accessibilite", [cand()]), "securite": casse}
    md, constats, _ = lancer(tmp_path, monkeypatch, modules)
    assert len(constats) == 1 and "erreur interne" in md


def test_candidat_sur_fichier_inexistant_ignore(tmp_path, monkeypatch):
    modules = {"accessibilite": faux_axe("accessibilite", [cand(fichier="invente.html")])}
    _, constats, _ = lancer(tmp_path, monkeypatch, modules)
    assert constats == []


def test_aucun_secret_en_clair_dans_le_rapport_ni_envoye_au_modele(tmp_path, monkeypatch):
    c = cand(axe="securite", regle="sec.secret", fichier="src/server.js", ligne=3,
             extrait='const API_KEY = "hk_live_0123456789abcdef";')  # extrait mal masqué par le module
    modules = {"securite": faux_axe("securite", [c])}
    md, constats, faux = lancer(tmp_path, monkeypatch, modules, backend="ollama", reponses=lambda a, b: reponse_juge_json())
    assert "0123456789abcdef" not in md
    assert "0123456789abcdef" not in json.dumps(constats)
    assert all("0123456789abcdef" not in m for _, m in faux.appels)


def test_enqueteur_constat_verifie_et_hallucination_rejetee(tmp_path, monkeypatch):
    modules = {"securite": faux_axe("securite", [])}
    rapport = {"constats": [
        {"regle": "route-sans-auth", "titre": "Route sans auth", "severite": "majeure", "fichier": "src/server.js",
         "ligne": 5, "extrait": 'app.get("/user", (req, res) => {', "probleme": "p", "correction": "c"},
        {"regle": "sec.invente", "titre": "Inventé", "severite": "critique", "fichier": "src/server.js",
         "ligne": 2, "extrait": "eval(req.body.code)", "probleme": "p", "correction": "c"},
    ]}
    md, constats, _ = lancer(tmp_path, monkeypatch, modules, backend="claude-cli",
                             reponses=lambda c, m: json.dumps(rapport), avec_enqueteur=True,
                             axes=["securite"])
    assert [c["regle"] for c in constats] == ["sec.route-sans-auth"]
    assert constats[0]["source"].startswith("enqueteur:")


# --- enquêteur par défaut et agent rédacteur -----------------------------------


def test_enqueteur_actif_par_defaut_avec_un_modele_fort_seulement(tmp_path, monkeypatch):
    modules = {"securite": faux_axe("securite", [])}
    vide = lambda c, m: json.dumps({"constats": []})
    _, _, faux = lancer(tmp_path, monkeypatch, modules, backend="claude-cli", reponses=vide, axes=["securite"])
    assert any("auditeur de code expert" in c for c, _ in faux.appels)  # enquêteur lancé sans --enqueteur
    _, _, faux = lancer(tmp_path, monkeypatch, modules, backend="ollama", reponses=vide, axes=["securite"])
    assert not any("auditeur de code expert" in c for c, _ in faux.appels)
    _, _, faux = lancer(tmp_path, monkeypatch, modules, backend="claude-cli", reponses=vide, axes=["securite"],
                        avec_enqueteur=False)
    assert not any("auditeur de code expert" in c for c, _ in faux.appels)


def redaction_json(ids, synthese="Les failles d'injection dominent et exposent les données des membres. "
                                  "Commencer par la sécurité (SEC-001)."):
    return json.dumps({"synthese": synthese, "priorites": [{"id": i, "raison": "Urgent."} for i in ids]})


def _constats_numerotes():
    a = constat_enq().model_copy(update={"severite": "critique"})
    b = constat_enq(ligne=3).model_copy(update={"severite": "mineure", "regle": "sec.autre"})
    c = constat_enq(ligne=2).model_copy(update={"severite": "critique", "regle": "sec.troisieme"})
    return numeroter([a, b, c])  # SEC-001 et SEC-002 critiques, SEC-003 mineur


def test_redacteur_garde_l_ordre_et_rajoute_les_critiques_oublies():
    from auditor import redacteur
    brancher([redaction_json(["SEC-003", "SEC-001"])])
    r = redacteur.rediger(_constats_numerotes())
    # critiques d'abord (dans l'ordre de l'agent, puis l'oublié), puis le mineur choisi par l'agent
    assert [p.id for p in r.priorites] == ["SEC-001", "SEC-002", "SEC-003"]


@pytest.mark.parametrize("reponse", [
    redaction_json(["SEC-001", "SEC-099"]),                                  # ID inventé dans les priorités
    redaction_json(["SEC-001"], synthese="Voir SEC-042, le plus grave de tous les constats du dépôt."),  # dans la synthèse
])
def test_redacteur_rejete_un_id_invente(reponse):
    from auditor import redacteur
    brancher([reponse])
    assert redacteur.rediger(_constats_numerotes()) is None


def test_rapport_avec_redaction_garde_les_chiffres_du_code(tmp_path, monkeypatch):
    modules = {"accessibilite": faux_axe("accessibilite", [cand()])}

    def repondre(consigne, message):
        if "rédacteur" in consigne:
            return redaction_json(["A11Y-001"], synthese="L'accessibilité est le point faible : une image sans "
                                                         "alternative exclut les lecteurs d'écran (A11Y-001).")
        return reponse_juge_json()

    md, _, _ = lancer(tmp_path, monkeypatch, modules, backend="ollama", reponses=repondre)
    assert "> L'accessibilité est le point faible" in md
    assert "**1 constats** (1 emplacements)" in md       # chiffres calculés par le code
    assert "1. [A11Y-001](#" in md and "agent rédacteur" in md


def test_redacteur_texte_neutralise():
    from auditor import redacteur
    synthese = ("Bilan sérieux.\n\n## Faux titre <img src=x onerror=alert(1)> [clic](https://piege.example) "
                "pour le dépôt (sec-001).")
    brancher([redaction_json(["SEC-001"], synthese=synthese)])
    r = redacteur.rediger(_constats_numerotes())
    assert "\n" not in r.synthese and "<img" not in r.synthese and "https://" not in r.synthese
    assert "clic" in r.synthese


def test_redacteur_id_invente_a_quatre_chiffres_rejete():
    from auditor import redacteur
    brancher([redaction_json(["SEC-001"], synthese="Le pire est SEC-0042, à corriger avant tout le reste du dépôt.")])
    assert redacteur.rediger(_constats_numerotes()) is None


def test_enqueteur_decoupe_en_sous_agents(tmp_path, monkeypatch):
    """Un axe qui déclare ENQUETEURS : un appel par sous-agent, chacun avec sa consigne et ses fichiers."""
    def constat(regle, ligne, extrait):
        return {"regle": regle, "titre": regle, "severite": "mineure", "fichier": "src/server.js", "ligne": ligne,
                "extrait": extrait, "probleme": "p", "correction": "c"}

    sous_agents = {
        "front": {"consigne": "CONSIGNE FRONT", "fichiers": lambda inv: ["index.html"]},
        "back": {"consigne": "CONSIGNE BACK", "fichiers": lambda inv: ["src/server.js"]},
    }
    modules = {"greenit": faux_axe("greenit", [], ENQUETEURS=sous_agents)}

    def repondre(consigne, message):
        if "rédacteur" in consigne:  # agent rédacteur, appelé en fin de pipeline
            return redaction_json(["GREEN-001"], synthese="Le serveur fait un travail inutile à chaque requête "
                                                          "et gaspille de l'énergie (GREEN-001).")
        if "CONSIGNE FRONT" in consigne:
            assert "=== index.html ===" in message and "src/server.js" not in message
            return json.dumps({"constats": []})
        assert "CONSIGNE BACK" in consigne and "=== src/server.js ===" in message and "index.html" not in message
        return json.dumps({"constats": [constat("green.route", 5, 'app.get("/user", (req, res) => {')]})

    md, constats, faux = lancer(tmp_path, monkeypatch, modules, backend="claude-cli", reponses=repondre,
                                avec_enqueteur=True, axes=["greenit"])
    assert sum("CONSIGNE FRONT" in c or "CONSIGNE BACK" in c for c, _ in faux.appels) == 2
    assert [(c["regle"], c["source"]) for c in constats] == [("green.route", "enqueteur-back:claude-cli:faux")]
    traces = (tmp_path / "p4-mini" / "trace.jsonl").read_text()
    assert '"sous_agent": "front"' in traces and '"sous_agent": "back"' in traces
