"""Étape 1 : explorer le dépôt audité (lecture seule, jamais exécuté).

    inv = Inventaire.depuis("../audit-finale")
    inv.par_extension(".html", ".ejs")   -> ["index.html", "views/login.ejs"]
    inv.contexte("server.js", 42)         -> lignes 35 à 49 numérotées
"""

from __future__ import annotations

import os
from pathlib import Path

# Dossiers jamais parcourus. Les dossiers générés présents sont listés dans dossiers_generes.
DOSSIERS_IGNORES = {".git", ".hg", ".svn", ".cache", "__pycache__", ".venv", "venv", ".idea", ".vscode"}
DOSSIERS_GENERES = {"node_modules", "dist", "build", ".next", ".nuxt", "out", "coverage", "vendor", "bower_components"}

TAILLE_MAX_TEXTE = 300 * 1024  # au-delà, le fichier n'est pas lu (mais sa taille est dans assets)
CONTEXTE_MAX = 1500  # caractères envoyés au juge

EXTENSIONS_BINAIRES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".bmp", ".ico", ".tif", ".tiff", ".heic",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg", ".flac", ".m4a",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".o", ".a",
    ".db", ".sqlite", ".sqlite3", ".psd", ".ai", ".sketch", ".fig",
}

NOMS_MANIFESTES = {
    "package.json", "requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg",
    "composer.json", "Gemfile", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
}


def _est_minifie(nom: str) -> bool:
    return ".min." in nom


def _semble_binaire(chemin: Path) -> bool:
    try:
        with chemin.open("rb") as f:
            debut = f.read(4096)
    except OSError:
        return True
    return b"\x00" in debut


class Inventaire:
    """Vue filtrée et en lecture seule du dépôt audité. Aucune méthode ne lève d'exception."""

    def __init__(self, racine: str | Path):
        self.racine: Path = Path(racine).resolve()
        self.nom: str = self.racine.name
        self.fichiers: list[str] = []  # fichiers texte, relatifs, filtrés
        self.assets: dict[str, int] = {}  # binaires, minifiés et textes > 300 Ko -> taille en octets
        self.dossiers_generes: list[str] = []  # "dist/", "front/node_modules/"…
        self.manifestes: dict[str, str] = {}  # "package.json" -> contenu brut
        self.illisibles: list[str] = []  # fichiers sautés (droits, lien symbolique…)
        self._cache: dict[str, str] = {}
        self._parcourir()

    @classmethod
    def depuis(cls, racine: str | Path) -> "Inventaire":
        return cls(racine)

    # --- exploration ---------------------------------------------------------

    def _parcourir(self) -> None:
        for dossier, sous_dossiers, noms in os.walk(self.racine, followlinks=False):
            base = Path(dossier)
            rel_dossier = base.relative_to(self.racine).as_posix()
            garder = []
            for d in sorted(sous_dossiers):
                rel = d if rel_dossier == "." else f"{rel_dossier}/{d}"
                if d in DOSSIERS_IGNORES or (base / d).is_symlink():
                    continue
                if d in DOSSIERS_GENERES:
                    self.dossiers_generes.append(rel + "/")
                    continue
                garder.append(d)
            sous_dossiers[:] = garder

            for nom in sorted(noms):
                chemin = base / nom
                rel = nom if rel_dossier == "." else f"{rel_dossier}/{nom}"
                if chemin.is_symlink():  # un lien peut pointer hors du dépôt : on ne le suit pas
                    self.illisibles.append(rel)
                    continue
                try:
                    taille = chemin.stat().st_size
                except OSError:
                    self.illisibles.append(rel)
                    continue
                ext = chemin.suffix.lower()
                if ext in EXTENSIONS_BINAIRES or _est_minifie(nom) or taille > TAILLE_MAX_TEXTE:
                    self.assets[rel] = taille
                    continue
                if _semble_binaire(chemin):
                    self.assets[rel] = taille
                    continue
                self.fichiers.append(rel)
                if nom in NOMS_MANIFESTES or (nom.startswith("requirements") and ext == ".txt"):
                    self.manifestes[rel] = self.lire(rel)

    # --- accès ---------------------------------------------------------------

    def par_extension(self, *ext: str) -> list[str]:
        """Fichiers texte dont l'extension (insensible à la casse) est dans ext : ".html", "ejs"…"""
        voulues = {e.lower() if e.startswith(".") else "." + e.lower() for e in ext}
        return [f for f in self.fichiers if Path(f).suffix.lower() in voulues]

    def _chemin_sur(self, fichier: str) -> Path | None:
        chemin = (self.racine / fichier).resolve()
        if chemin != self.racine and self.racine not in chemin.parents:
            return None  # tentative de sortie du dépôt
        return chemin

    def lire(self, fichier: str) -> str:
        """Contenu texte, "" si illisible. Jamais d'exception."""
        if fichier in self._cache:
            return self._cache[fichier]
        chemin = self._chemin_sur(fichier)
        texte = ""
        if chemin is not None and chemin.is_file():
            try:
                texte = chemin.read_text(encoding="utf-8", errors="replace")
            except OSError:
                texte = ""
        self._cache[fichier] = texte
        return texte

    def lignes(self, fichier: str) -> list[str]:
        return self.lire(fichier).splitlines()

    def taille(self, fichier: str) -> int:
        """Taille en octets de n'importe quel fichier du dépôt, 0 si absent."""
        if fichier in self.assets:
            return self.assets[fichier]
        chemin = self._chemin_sur(fichier)
        try:
            return chemin.stat().st_size if chemin else 0
        except OSError:
            return 0

    def contexte(self, fichier: str, ligne: int | None, rayon: int = 7) -> str:
        """Lignes numérotées autour de `ligne` (marquée par ">"), plafonné à 1 500 caractères."""
        lignes = self.lignes(fichier)
        if not lignes:
            return ""
        if not ligne:
            debut, fin, cible = 1, min(len(lignes), 2 * rayon + 1), None
        else:
            debut, fin, cible = max(1, ligne - rayon), min(len(lignes), ligne + rayon), ligne
        largeur = len(str(fin))

        def rendu(a: int, b: int) -> str:
            return "\n".join(
                f"{'>' if n == cible else ' '}{n:>{largeur}} | {lignes[n - 1][:300]}" for n in range(a, b + 1)
            )

        # On rogne le bord le plus éloigné de la ligne visée jusqu'à tenir dans le plafond.
        centre = cible or debut
        while debut < fin and len(rendu(debut, fin)) > CONTEXTE_MAX:
            if centre - debut >= fin - centre:
                debut += 1
            else:
                fin -= 1
        return rendu(debut, fin)[:CONTEXTE_MAX]

    def numeroter(self, fichier: str) -> str:
        """Fichier entier avec numéros de ligne (pour l'enquêteur)."""
        return "\n".join(f"{n:>4} | {l}" for n, l in enumerate(self.lignes(fichier), 1))

    def resume(self) -> str:
        return (
            f"{len(self.fichiers)} fichiers texte, {len(self.assets)} assets, "
            f"{len(self.dossiers_generes)} dossiers générés, {len(self.manifestes)} manifestes"
        )
