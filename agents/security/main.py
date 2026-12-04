"""Agents d'audit sécurité.

    python agents/security/main.py <chemin-du-depot> [--enqueteur] [--sortie DOSSIER] [--paralleles N]

Écrit <sortie>/<nom-du-depot>/agent-juge.json et agent-enqueteur.json (par défaut agents/security/reports/<nom>/).
L'enquêteur ne tourne qu'avec --enqueteur et un modèle ; sinon son JSON est vide et dit pourquoi.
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
from agent.agents import agent_enqueteur, agent_juge, build_report  # noqa: E402,F401  (build_report réexporté)
from agent.project import DepotIntrouvable, construire_inventaire  # noqa: E402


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


def _bilan(nom: str, findings: list) -> str:
    par_verification: dict[str, int] = {}
    for f in findings:
        par_verification[f.verification] = par_verification.get(f.verification, 0) + 1
    detail = ", ".join(f"{n} {v}" for v, n in sorted(par_verification.items())) or "aucun"
    return f"{nom} : {len(findings)} finding(s) ({detail})"


def run(project: Path, sortie: Path, enqueteur: bool = False, paralleles: int = 4) -> Path:
    """Lance le juge puis l'enquêteur ; renvoie le chemin de agent-juge.json.

    Lève DepotIntrouvable si le chemin est invalide.
    """
    inv = construire_inventaire(project)
    cfg, limites_config = configurer_llm()

    dossier = sortie.expanduser().resolve() / inv.nom
    dossier.mkdir(parents=True, exist_ok=True)
    definir_trace(Trace(dossier / "trace.jsonl"))

    print(f"Projet : {inv.racine}")
    print(f"Inventaire : {inv.resume()}")
    print(f"Modèle : {cfg.description}")

    print("\nAgent juge : scanner sécurité puis jugement des candidats...")
    resultat = agent_juge(inv, inv.nom, paralleles=paralleles)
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

    # Bilan de l'analyse.
    print("\nAgents terminés.")
    print(_bilan("Juge", rapport.findings))
    print(_bilan("Enquêteur", rapport_enq.findings))
    limites = len(rapport.limitations) + len(rapport_enq.limitations)
    if limites:
        print(f"Limites : {limites} (voir les JSON)")
    print(f"Rapport généré : {chemin}")
    print(f"Rapport généré : {chemin_enq}")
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
        "--sortie", type=Path, default=DOSSIER_AGENT / "reports",
        help="Dossier des rapports (défaut : agents/security/reports)",
    )
    parser.add_argument(
        "--paralleles", type=int, default=4,
        help="Nombre de candidats jugés en parallèle (1 avec ollama)",
    )
    args = parser.parse_args()

    try:
        run(Path(args.project), args.sortie, enqueteur=args.enqueteur, paralleles=max(1, args.paralleles))
    except DepotIntrouvable as erreur:
        raise SystemExit(f"Erreur : {erreur}")


if __name__ == "__main__":
    main()
