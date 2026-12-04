"""Configuration du client LLM : variables d'environnement, éventuellement chargées depuis local.env."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

RACINE_OUTIL = Path(__file__).resolve().parents[2]
BACKENDS = ("claude-cli", "codex-cli", "gemini-api", "ollama", "aucun")

MODELES_PAR_DEFAUT = {
    "claude-cli": None,  # celui du compte Claude Code
    "codex-cli": None,  # celui du compte Codex
    "gemini-api": "gemini-2.5-flash",
    "ollama": "qwen3.5:4b",
    "aucun": None,
}


def charger_local_env(chemin: Path | None = None) -> None:
    """Charge local.env (KEY=valeur) sans écraser les variables déjà exportées."""
    chemin = chemin or RACINE_OUTIL / "local.env"
    if not chemin.is_file():
        return
    for ligne in chemin.read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#") or "=" not in ligne:
            continue
        cle, valeur = ligne.split("=", 1)
        cle = cle.strip().removeprefix("export ").strip()
        valeur = valeur.strip().strip('"').strip("'")
        if cle and cle not in os.environ:
            os.environ[cle] = valeur


@dataclass(frozen=True)
class Config:
    backend: str
    modele: str | None
    gemini_api_key: str | None
    ollama_url: str
    cache: bool = True

    @property
    def description(self) -> str:
        """Nom affiché dans Constat.modele et le rapport : "ollama:qwen3.5:4b", "claude-cli"."""
        return f"{self.backend}:{self.modele}" if self.modele else self.backend

    @property
    def fort(self) -> bool:
        """Modèle assez fort pour l'enquêteur et la réécriture des constats certains."""
        return self.backend in ("claude-cli", "codex-cli", "gemini-api")


def lire_config(cache: bool = True) -> Config:
    backend = os.environ.get("AUDIT_LLM", "aucun").strip().lower() or "aucun"
    if backend not in BACKENDS:
        raise ValueError(f"AUDIT_LLM={backend!r} inconnu. Valeurs possibles : {', '.join(BACKENDS)}")
    modele = os.environ.get("AUDIT_MODELE", "").strip() or MODELES_PAR_DEFAUT[backend]
    return Config(
        backend=backend,
        modele=modele,
        gemini_api_key=os.environ.get("GEMINI_API_KEY") or None,
        ollama_url=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
        cache=cache,
    )
