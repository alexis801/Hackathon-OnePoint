import os
from pathlib import Path


# Dossiers ignorés pendant l'exploration.
IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "coverage",
    ".turbo",
}

# Extensions de fichiers frontend analysées.
SOURCE_EXTENSIONS = {
    ".html",
    ".htm",
    ".jsx",
    ".tsx",
    ".js",
    ".ts",
    ".vue",
    ".svelte",
    ".css",
    ".scss",
}

# Nombre de fichiers envoyés à chaque analyse.
FILES_PER_BATCH = int(os.getenv("FILES_PER_BATCH", "4"))

# Nombre maximum de lignes conservées par fichier.
MAX_LINES_PER_FILE = int(os.getenv("MAX_LINES_PER_FILE", "140"))


def collect_batches(project_root: Path) -> list[str]:
    """Explore le projet et regroupe les fichiers frontend en lots."""

    root = project_root.resolve()
    collected: list[str] = []

    for current, dirs, filenames in os.walk(root, followlinks=False):

        # Ignore les dossiers inutiles et les liens symboliques.
        dirs[:] = [
            directory
            for directory in dirs
            if directory not in IGNORED_DIRS
            and not (Path(current) / directory).is_symlink()
        ]

        for filename in sorted(filenames):

            path = Path(current) / filename

            # Ignore les fichiers non compatibles et les liens symboliques.
            if path.suffix.lower() not in SOURCE_EXTENSIONS or path.is_symlink():
                continue

            try:
                resolved = path.resolve()

                # Empêche de lire un fichier situé en dehors du projet.
                if not resolved.is_relative_to(root):
                    continue

                lines = path.read_text(
                    encoding="utf-8",
                    errors="replace"
                ).splitlines()

            except (OSError, ValueError):
                continue

            if not lines:
                continue

            # Limite la taille du fichier envoyé au modèle.
            truncated = len(lines) > MAX_LINES_PER_FILE
            displayed = lines[:MAX_LINES_PER_FILE]

            # Ajoute le numéro de ligne devant chaque ligne de code.
            numbered = "\n".join(
                f"{number}: {line}"
                for number, line in enumerate(displayed, start=1)
            )

            suffix = (
                f"\n[ Fichier tronqué : {len(lines)} lignes au total ; "
                f"seules les {MAX_LINES_PER_FILE} premières sont fournies. ]"
                if truncated
                else ""
            )

            collected.append(
                f"\n===== FICHIER: {path.relative_to(root)} =====\n"
                f"{numbered}{suffix}\n"
            )

    # Regroupe les fichiers selon FILES_PER_BATCH.
    return [
        "\n".join(collected[index:index + FILES_PER_BATCH])
        for index in range(0, len(collected), FILES_PER_BATCH)
    ]