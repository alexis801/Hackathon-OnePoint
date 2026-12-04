"""Agents d'audit sécurité.

    python agents/security/main.py <chemin-du-depot> [--enqueteur] [--sans-semgrep] [--sortie DOSSIER] [--paralleles N]

Écrit <sortie>/<nom-du-depot>/agent-juge.json, agent-enqueteur.json et agent-conformite.json
(par défaut agents/security/reports/<nom>/).
L'enquêteur ne tourne qu'avec --enqueteur et un modèle ; sinon son JSON est vide et dit pourquoi.
Si semgrep est installé (et sans --sans-semgrep), ses résultats p/owasp-top-ten s'ajoutent aux candidats du juge.
L'agent conformité associe chaque finding à l'OWASP Top 10 2021, une CWE et une fiche OWASP Cheat Sheet.
Le dépôt audité n'est jamais exécuté : il est lu à travers l'Inventaire du moteur (auditor/).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DOSSIER_AGENT = Path(__file__).resolve().parent
RACINE = DOSSIER_AGENT.parents[1]

# La racine pour importer `auditor`, puis ce dossier pour importer `agent`.
for _chemin in (RACINE, DOSSIER_AGENT):
    if str(_chemin) not in sys.path:
        sys.path.insert(0, str(_chemin))

from auditor import llm as moteur_llm  # noqa: E402
from auditor.trace import Trace, definir_trace  # noqa: E402

from agent import llm  # noqa: E402
from agent.agents import agent_conformite, agent_enqueteur, agent_juge, build_report  # noqa: E402,F401
from agent.project import DepotIntrouvable, construire_inventaire  # noqa: E402
from agent.schemas import AuditReport  # noqa: E402


def write_json(path: Path, payload: dict) -> None:
    """Enregistre un rapport au format JSON."""
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def configurer_llm() -> tuple[moteur_llm.Config, list[str]]:
    """Configure le modèle. Une valeur AUDIT_LLM inconnue n'arrête pas l'audit : repli sur les scanners seuls."""
    try:
        return llm.configurer(), []
    except ValueError as erreur:
        print(f"Attention : {erreur}. Repli sur AUDIT_LLM=aucun (scanners seuls).")
        cfg = moteur_llm.configurer(moteur_llm.Config("aucun", None, None, "http://127.0.0.1:11434"))
        return cfg, [f"configuration du modèle invalide ({erreur}) : repli sur aucun modèle"]


def controler_conformite(rapport: AuditReport, ids_connus: set[str]) -> None:
    """Lève RuntimeError si l'agent conformité a créé un finding ou cite un finding_id inconnu."""
    if rapport.findings:
        raise RuntimeError("L'agent conformité a créé des findings alors que ce n'est pas autorisé.")
    inconnus = sorted({m.finding_id for m in rapport.mappings} - ids_connus)
    if inconnus:
        raise RuntimeError(f"L'agent conformité cite des findings inconnus : {', '.join(inconnus)}")


def _bilan(nom: str, findings: list) -> str:
    par_verification: dict[str, int] = {}
    for f in findings:
        par_verification[f.verification] = par_verification.get(f.verification, 0) + 1
    detail = ", ".join(f"{n} {v}" for v, n in sorted(par_verification.items())) or "aucun"
    return f"{nom} : {len(findings)} finding(s) ({detail})"


def run(project: Path, sortie: Path, enqueteur: bool = False, paralleles: int = 4, semgrep: bool = True) -> Path:
    """Lance le juge, l'enquêteur puis l'agent conformité ; renvoie le chemin de agent-juge.json.

    Lève DepotIntrouvable si le chemin est invalide, RuntimeError si l'agent conformité crée un finding
    ou cite un finding inconnu.
    """
    inv = construire_inventaire(project)
    cfg, limites_config = configurer_llm()

    dossier = sortie.expanduser().resolve() / inv.nom
    dossier.mkdir(parents=True, exist_ok=True)
    definir_trace(Trace(dossier / "trace.jsonl"))

    print(f"Projet : {inv.racine}")
    print(f"Inventaire : {inv.resume()}")
    print(f"Modèle : {cfg.description}")

    print("\nAgent juge : scanner sécurité" + (" et semgrep" if semgrep else "") + " puis jugement des candidats...")
    resultat = agent_juge(inv, inv.nom, paralleles=paralleles, avec_semgrep=semgrep)
    rapport = resultat.rapport
    rapport.limitations = limites_config + rapport.limitations
    chemin = dossier / "agent-juge.json"
    write_json(chemin, rapport.model_dump())

    print("\nAgent enquêteur : " + ("recherche de ce que les regex ratent..." if enqueteur else "non demandé"))
    res_enq = agent_enqueteur(inv, inv.nom, resultat.constats, actif=enqueteur)
    rapport_enq = res_enq.rapport
    rapport_enq.limitations = limites_config + rapport_enq.limitations
    chemin_enq = dossier / "agent-enqueteur.json"
    write_json(chemin_enq, rapport_enq.model_dump())

    print("\nAgent conformité : correspondances OWASP Top 10 / CWE / Cheat Sheet...")
    rapport_conf = agent_conformite(resultat, res_enq, inv.nom)
    controler_conformite(rapport_conf, {f.id for f in rapport.findings} | {f.id for f in rapport_enq.findings})
    rapport_conf.limitations = limites_config + rapport_conf.limitations
    chemin_conf = dossier / "agent-conformite.json"
    write_json(chemin_conf, rapport_conf.model_dump())

    # Bilan de l'analyse.
    print("\nAgents terminés.")
    print(_bilan("Juge", rapport.findings))
    print(_bilan("Enquêteur", rapport_enq.findings))
    print(f"Conformité : {len(rapport_conf.mappings)} correspondance(s)")
    limites = len(rapport.limitations) + len(rapport_enq.limitations) + len(rapport_conf.limitations)
    if limites:
        print(f"Limites : {limites} (voir les JSON)")
    print(f"Rapport généré : {chemin}")
    print(f"Rapport généré : {chemin_enq}")
    print(f"Rapport généré : {chemin_conf}")
    return chemin


def main() -> None:
    """Récupère le chemin du projet et les options depuis les arguments du terminal."""
    parser = argparse.ArgumentParser(description="Agents d'audit sécurité")
    parser.add_argument("project", help="Chemin du dépôt à auditer")
    parser.add_argument(
        "--enqueteur", action="store_true",
        help="Lance aussi l'agent enquêteur (envoie les fichiers source, secrets masqués, au modèle)",
    )
    parser.add_argument(
        "--sans-semgrep", action="store_true",
        help="N'utilise pas semgrep, même s'il est installé (sinon : p/owasp-top-ten, réseau nécessaire)",
    )
    parser.add_argument(
        "--sortie", type=Path, default=DOSSIER_AGENT / "reports",
        help="Dossier des rapports (défaut : agents/security/reports)",
    )
    parser.add_argument(
        "--paralleles", type=int, default=4,
        help="Nombre de candidats jugés en parallèle (1 avec ollama)",
    )
    args = parser.parse_args()

    try:
        run(
            Path(args.project), args.sortie, enqueteur=args.enqueteur, paralleles=max(1, args.paralleles),
            semgrep=not args.sans_semgrep,
        )
    except DepotIntrouvable as erreur:
        raise SystemExit(f"Erreur : {erreur}")
    except RuntimeError as erreur:
        raise SystemExit(f"\nErreur pendant l'audit : {erreur}")


if __name__ == "__main__":
    main()
