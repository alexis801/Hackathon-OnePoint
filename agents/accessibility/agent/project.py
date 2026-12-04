import os
from pathlib import Path

IGNORED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".next", "coverage", ".turbo",
}
SOURCE_EXTENSIONS = {
    ".html", ".htm", ".jsx", ".tsx", ".js", ".ts",
    ".vue", ".svelte", ".css", ".scss",
}
FILES_PER_BATCH = int(os.getenv("FILES_PER_BATCH", "4"))
MAX_LINES_PER_FILE = int(os.getenv("MAX_LINES_PER_FILE", "140"))


def collect_batches(project_root: Path) -> list[str]:
    root = project_root.resolve()
    collected: list[str] = []

    for current, dirs, filenames in os.walk(root, followlinks=False):
        dirs[:] = [
            d for d in dirs
            if d not in IGNORED_DIRS and not (Path(current) / d).is_symlink()
        ]

        for filename in sorted(filenames):
            path = Path(current) / filename
            if path.suffix.lower() not in SOURCE_EXTENSIONS or path.is_symlink():
                continue

            try:
                resolved = path.resolve()
                if not resolved.is_relative_to(root):
                    continue
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except (OSError, ValueError):
                continue

            if not lines:
                continue

            truncated = len(lines) > MAX_LINES_PER_FILE
            displayed = lines[:MAX_LINES_PER_FILE]
            numbered = "\n".join(
                f"{number}: {line}"
                for number, line in enumerate(displayed, start=1)
            )
            suffix = (
                f"\n[ Fichier tronqué : {len(lines)} lignes au total ; "
                f"seules les {MAX_LINES_PER_FILE} premières sont fournies. ]"
                if truncated else ""
            )
            collected.append(
                f"\n===== FICHIER: {path.relative_to(root)} =====\n"
                f"{numbered}{suffix}\n"
            )

    return [
        "\n".join(collected[i:i + FILES_PER_BATCH])
        for i in range(0, len(collected), FILES_PER_BATCH)
    ]
