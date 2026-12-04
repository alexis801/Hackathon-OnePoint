"""Construit la vue en lecture seule du dépôt audité.

Le dépôt n'est lu qu'à travers l'Inventaire du moteur (auditor/inventaire.py) : rien n'y est exécuté
ni installé, les liens symboliques ne sont pas suivis.
"""

from __future__ import annotations

from pathlib import Path

from auditor.inventaire import Inventaire


class DepotIntrouvable(ValueError):
    """Le chemin donné n'est pas un dossier existant."""


def construire_inventaire(chemin: str | Path) -> Inventaire:
    """L'Inventaire du dépôt. Lève DepotIntrouvable si le chemin n'est pas un dossier existant."""
    dossier = Path(chemin).expanduser()
    if not dossier.is_dir():
        raise DepotIntrouvable(f"Dossier introuvable : {dossier}")
    return Inventaire.depuis(dossier.resolve())
