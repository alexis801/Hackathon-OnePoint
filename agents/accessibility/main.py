import argparse
import json
from pathlib import Path

from agent.agents import (
    structure_agent,
    interactions_agent,
    compliance_agent,
)
from agent.project import collect_batches


def write_json(path: Path, payload) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def run(project: Path) -> None:
    project = project.expanduser().resolve()

    if not project.is_dir():
        raise SystemExit(f"Dossier introuvable : {project}")

    batches = collect_batches(project)

    if not batches:
        raise SystemExit("Aucun fichier frontend compatible trouvé.")

    print(f"Projet : {project}")
    print(f"{len(batches)} lot(s) de fichiers à analyser.")

    structure_findings = []
    structure_manual = []

    interaction_findings = []
    interaction_manual = []

    # Analyse de chaque lot
    for index, batch in enumerate(batches, start=1):

        print(f"\n[{index}/{len(batches)}] Analyse structure et sémantique...")

        structure_result = structure_agent(
            f"Analyse ce lot de fichiers du projet {project.name}.\n{batch}"
        )

        structure_findings.extend(
            item.model_dump()
            for item in structure_result.findings
        )

        structure_manual.extend(structure_result.manual_checks)

        print(f"[{index}/{len(batches)}] Analyse interactions et clavier...")

        interaction_result = interactions_agent(
            f"Analyse ce lot de fichiers du projet {project.name}.\n{batch}"
        )

        interaction_findings.extend(
            item.model_dump()
            for item in interaction_result.findings
        )

        interaction_manual.extend(interaction_result.manual_checks)

    # Réattribuer des identifiants uniques
    for prefix, findings in (
        ("STRUCT", structure_findings),
        ("INTER", interaction_findings),
    ):
        for number, finding in enumerate(findings, start=1):
            finding["id"] = f"{prefix}-{number:03d}"

    # Préparer les rapports
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    structure_payload = {
        "agent": "structure",
        "project": project.name,
        "summary": f"{len(structure_findings)} problème(s) détecté(s).",
        "findings": structure_findings,
        "manual_checks": sorted(set(structure_manual)),
    }

    interactions_payload = {
        "agent": "interactions",
        "project": project.name,
        "summary": f"{len(interaction_findings)} problème(s) détecté(s).",
        "findings": interaction_findings,
        "manual_checks": sorted(set(interaction_manual)),
    }

    write_json(
        reports_dir / "agent-structure.json",
        structure_payload,
    )

    write_json(
        reports_dir / "agent-interactions.json",
        interactions_payload,
    )

    # Analyse de conformité
    print("\nVérification des correspondances RGAA / WCAG...")

    from agent.schemas import SpecialistReport

    structure_report = SpecialistReport.model_validate(
        structure_payload
    )

    interactions_report = SpecialistReport.model_validate(
        interactions_payload
    )

    compliance_result = compliance_agent(
        structure_report,
        interactions_report,
    )

    write_json(
        reports_dir / "agent-conformite.json",
        compliance_result.model_dump(),
    )

    print("\nAgents terminés.")
    print(f"Structure : {len(structure_findings)} finding(s)")
    print(f"Interactions : {len(interaction_findings)} finding(s)")
    print("JSON générés dans ./reports/")


def main():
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