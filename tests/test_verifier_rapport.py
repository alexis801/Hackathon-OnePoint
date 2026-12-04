"""Le script de vérification repère un emplacement inventé."""

import json
from pathlib import Path

import verifier_rapport

MINI = Path(__file__).parent / "fixtures" / "p4-mini"


def constat(id_, fichier, ligne, preuve):
    return {"id": id_, "axe": "securite", "regle": "sec.x", "titre": "t", "severite": "critique",
            "emplacements": [{"fichier": fichier, "ligne": ligne}], "probleme": "p", "preuve": preuve,
            "correction": "c", "reference": "", "source": "test", "jugement": "llm", "modele": None}


def ecrire(tmp_path, constats):
    (tmp_path / "constats.json").write_text(json.dumps(constats), encoding="utf-8")


def test_tous_valides(tmp_path, capsys):
    ecrire(tmp_path, [constat("SEC-001", "src/server.js", 6, 'const sql = "SELECT * FROM users WHERE id = " + req.query.id;')])
    assert verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "--tous"]) == 0


def test_emplacement_invente(tmp_path, capsys):
    ecrire(tmp_path, [constat("SEC-001", "src/server.js", 999, "x"), constat("SEC-002", "absent.js", 1, "x")])
    assert verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "--tous"]) == 1
    sortie = capsys.readouterr().out
    assert "hors du fichier" in sortie and "fichier introuvable" in sortie


def test_tirage_masque_les_secrets(tmp_path, capsys):
    ecrire(tmp_path, [constat("SEC-001", "src/server.js", 3, 'const API_KEY = "hk_l****";')])
    assert verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "-n", "1"]) == 0
    assert "0123456789abcdef" not in capsys.readouterr().out


def test_chemin_hors_du_depot_refuse(tmp_path, capsys):
    ecrire(tmp_path, [constat("SEC-001", "../../../etc/hosts", None, ""), constat("SEC-002", "/etc/hosts", None, "")])
    assert verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "--tous"]) == 1


def test_preuve_vide_ou_differente_signalee(tmp_path, capsys):
    ecrire(tmp_path, [constat("SEC-001", "src/server.js", 6, ""), constat("SEC-002", "src/server.js", 6, "eval(x)")])
    verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "--tous"])
    sortie = capsys.readouterr().out
    assert sum(1 for l in sortie.splitlines() if l.startswith("⚠️")) == 2


def test_texte_libre_masque(tmp_path, capsys):
    c = constat("SEC-001", "src/server.js", 3, 'const API_KEY = "hk_l****";')
    c["probleme"] = 'La clé "hk_live_0123456789abcdef" est exposée.'
    ecrire(tmp_path, [c])
    verifier_rapport.main([str(MINI), "--rapport", str(tmp_path), "-n", "1"])
    assert "0123456789abcdef" not in capsys.readouterr().out
