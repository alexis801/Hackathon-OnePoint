from dataclasses import dataclass
from pathlib import Path

from pydantic_ai import Agent, RunContext


@dataclass
class ProjectContext:
    root: Path


def register_tools(agent: Agent):

    @agent.tool
    def list_project_files(
        ctx: RunContext[ProjectContext],
        subdirectory: str = ".",
    ) -> list[str]:
        """Liste les fichiers sources d'un dossier du projet."""

        root = ctx.deps.root.resolve()

        requested_path = Path(subdirectory)

        # Empêche les chemins absolus
        if requested_path.is_absolute():
            raise ValueError("Les chemins absolus ne sont pas autorisés.")

        directory = (root / requested_path).resolve()

        # Empêche de sortir du dossier du projet
        if not directory.is_relative_to(root):
            raise ValueError("Accès interdit en dehors du projet.")

        if not directory.is_dir():
            raise ValueError(f"Dossier introuvable : {subdirectory}")

        ignored = {
            ".git",
            "node_modules",
            ".venv",
            "__pycache__",
            "dist",
            "build",
        }

        extensions = {
            ".html",
            ".htm",
            ".jsx",
            ".tsx",
            ".vue",
            ".svelte",
            ".css",
            ".scss",
        }

        files = []

        for file in directory.rglob("*"):

            if not file.is_file():
                continue

            # Vérifie que le fichier reste dans le projet
            resolved_file = file.resolve()

            if not resolved_file.is_relative_to(root):
                continue

            # Ignore les dossiers inutiles
            if any(part in ignored for part in file.relative_to(root).parts):
                continue

            if file.suffix.lower() not in extensions:
                continue

            files.append(str(file.relative_to(root)))

            if len(files) >= 300:
                break

        return files

    @agent.tool
    def read_project_file(
        ctx: RunContext[ProjectContext],
        relative_path: str,
    ) -> str:
        """Lit un fichier source du projet avec ses numéros de ligne."""

        root = ctx.deps.root.resolve()
        file = (root / relative_path).resolve()

        if not file.is_relative_to(root):
            raise ValueError("Accès interdit en dehors du projet.")

        if not file.is_file():
            raise ValueError("Fichier introuvable.")

        if file.suffix.lower() not in {
            ".html", ".htm", ".jsx", ".tsx",
            ".vue", ".svelte", ".css", ".scss",
        }:
            raise ValueError("Type de fichier non autorisé.")

        content = file.read_text(
            encoding="utf-8",
            errors="replace",
        )

        # Limite la quantité de contenu envoyée au modèle
        lines = content.splitlines()[:500]

        return "\n".join(
            f"{number}: {line}"
            for number, line in enumerate(lines, start=1)
        )