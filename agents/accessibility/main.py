import argparse
import json
from pathlib import Path

from agent.agents import (
    structure_agent,
    interactions_agent,
    compliance_agent,
)

from agent.project import collect_batches
from agent.schemas import AuditReport


def write_json(path: Path, payload: dict) -> None:
    """Enregistre un rapport au format JSON."""

    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def build_report(
    agent: str,
    project: str,
    findings: list,
    manual_checks: list,
    limitations: list | None = None,
    mappings: list | None = None,
) -> AuditReport:
    """Construit un rapport conforme à la template commune."""

    return AuditReport(
        schema_version="1.0",
        agent=agent,
        project=project,
        summary=f"{len(findings)} problème(s) détecté(s).",
        findings=findings,
        mappings=mappings or [],
        manual_checks=sorted(set(manual_checks)),
        limitations=limitations or [],
    )


def run(project: Path) -> None:
    """Lance les agents et génère les rapports d'accessibilité."""

    project = project.expanduser().resolve()

    if not project.is_dir():
        raise SystemExit(f"Dossier introuvable : {project}")

    # Explore le projet et récupère les lots de fichiers.
    batches = collect_batches(project)

    if not batches:
        raise SystemExit("Aucun fichier frontend compatible trouvé.")

    print(f"Projet : {project}")
    print(f"{len(batches)} lot(s) de fichiers à analyser.")

    # Stocke les résultats des agents.
    structure_findings = []
    structure_manual = []

    interaction_findings = []
    interaction_manual = []

    # Analyse chaque lot avec les deux agents spécialisés.
    for index, batch in enumerate(batches, start=1):

        print(f"\n[{index}/{len(batches)}] Analyse structure et sémantique...")

        structure_result = structure_agent(batch, project.name)

        structure_findings.extend(structure_result.findings)
        structure_manual.extend(structure_result.manual_checks)

        print(f"[{index}/{len(batches)}] Analyse interactions et clavier...")

        interaction_result = interactions_agent(batch, project.name)

        interaction_findings.extend(interaction_result.findings)
        interaction_manual.extend(interaction_result.manual_checks)

    # Réattribue des identifiants uniques à tous les constats.
    for prefix, findings in (
        ("STRUCT", structure_findings),
        ("INTER", interaction_findings),
    ):
        for number, finding in enumerate(findings, start=1):
            finding.id = f"{prefix}-{number:03d}"

    # Prépare le dossier de sortie.
    reports_dir = Path(__file__).resolve().parent / "reports"
    reports_dir.mkdir(exist_ok=True)

    # Construit les rapports des agents spécialisés.
    structure_report = build_report(
        agent="structure",
        project=project.name,
        findings=structure_findings,
        manual_checks=structure_manual,
    )

    interactions_report = build_report(
        agent="interactions",
        project=project.name,
        findings=interaction_findings,
        manual_checks=interaction_manual,
    )

    # Enregistre les deux premiers rapports.
    write_json(
        reports_dir / "agent-structure.json",
        structure_report.model_dump(),
    )

    write_json(
        reports_dir / "agent-interactions.json",
        interactions_report.model_dump(),
    )

    # Transmet les rapports à l'agent de conformité.
    print("\nVérification des correspondances RGAA / WCAG...")

    compliance_result = compliance_agent(
        structure_report,
        interactions_report,
        project.name,
    )

    # Vérifie que l'agent conformité n'a pas créé de nouveaux findings.
    if compliance_result.findings:
        raise RuntimeError(
            "L'agent conformité a créé des findings alors que ce n'est pas autorisé."
        )

    # Enregistre le rapport de conformité.
    write_json(
        reports_dir / "agent-conformite.json",
        compliance_result.model_dump(),
    )

    # Affiche le bilan de l'analyse.
    print("\nAgents terminés.")
    print(f"Structure : {len(structure_findings)} finding(s)")
    print(f"Interactions : {len(interaction_findings)} finding(s)")
    print(f"Conformité : {len(compliance_result.mappings)} correspondance(s)")
    print(f"Rapports générés dans : {reports_dir}")


def main() -> None:
    """Récupère le chemin du projet depuis les arguments du terminal."""

    parser = argparse.ArgumentParser(
        description="Agents d'audit accessibilité"
    )

    parser.add_argument(
        "project",
        help="Chemin du dépôt à auditer",
    )

    args = parser.parse_args()

    try:
        run(Path(args.project))

    except RuntimeError as error:
        raise SystemExit(f"\nErreur pendant l'audit : {error}")


if __name__ == "__main__":
    main()