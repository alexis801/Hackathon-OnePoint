import argparse
import asyncio
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

from agent.accessibility import accessibility_agent
from agent.tools import ProjectContext


async def run_audit(project_path: Path):
    print(f"\nAnalyse du projet : {project_path}")
    print("L'agent commence son exploration...\n")

    result = await accessibility_agent.run(
        f"""
        Réalise un audit complet de l'accessibilité du projet
        nommé {project_path.name}.

        Explore les fichiers avec tes outils.
        Analyse les composants pertinents et produis ton rapport.
        """,
        deps=ProjectContext(root=project_path),
    )

    report = result.output

    # Création du dossier de rapports
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    # Export JSON
    json_path = reports_dir / "accessibility-report.json"
    json_path.write_text(
        report.model_dump_json(indent=2),
        encoding="utf-8",
    )

    # Export Markdown
    markdown = [
        f"# Audit accessibilité : {report.project_name}",
        "",
        "## Résumé",
        "",
        report.summary,
        "",
        "## Problèmes détectés",
        "",
    ]

    if not report.findings:
        markdown.append("Aucun problème détecté.")
    else:
        for finding in report.findings:
            markdown.extend([
                f"### {finding.rule}",
                "",
                f"- **Gravité :** {finding.severity}",
                f"- **Fichier :** `{finding.file}`",
                f"- **Ligne :** {finding.line or 'Non déterminée'}",
                f"- **Élément :** `{finding.element}`",
                f"- **Confiance :** {finding.confidence}",
                "",
                f"**Description :** {finding.description}",
                "",
                f"**Correction proposée :** {finding.recommendation}",
                "",
            ])

    markdown_path = reports_dir / "accessibility-report.md"
    markdown_path.write_text(
        "\n".join(markdown),
        encoding="utf-8",
    )

    print("Audit terminé.")
    print(f"Problèmes détectés : {len(report.findings)}")
    print(f"Rapport Markdown : {markdown_path}")
    print(f"Rapport JSON : {json_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Agent IA d'audit d'accessibilité"
    )

    parser.add_argument(
        "project",
        help="Chemin vers le projet à analyser",
    )

    args = parser.parse_args()

    project_path = Path(args.project).expanduser().resolve()

    if not project_path.is_dir():
        parser.error("Le dossier du projet n'existe pas.")

    asyncio.run(run_audit(project_path))


if __name__ == "__main__":
    main()