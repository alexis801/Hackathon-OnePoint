#!/usr/bin/env python3
"""Audit agentique d'un dépôt : accessibilité, sécurité, green IT.

    python audit.py <chemin-du-depot> [--axes accessibilite,securite,greenit] [--enqueteur | --sans-enqueteur]
                                      [--paralleles 4] [--sortie rapports] [--sans-cache]

Le modèle se choisit par la variable AUDIT_LLM (claude-cli | codex-cli | gemini-api | ollama | aucun),
exportée ou écrite dans local.env (ignoré par Git).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path.insert(0, str(RACINE))

from auditor.contrat import AXES  # noqa: E402
from auditor.llm.config import charger_local_env  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit d'un dépôt de code : accessibilité, sécurité, green IT.")
    p.add_argument("depot", help="chemin du dépôt à auditer (jamais exécuté)")
    p.add_argument("--axes", default=",".join(AXES), help="axes séparés par des virgules (défaut : les trois)")
    enq = p.add_mutually_exclusive_group()
    enq.add_argument("--enqueteur", dest="enqueteur", action="store_true", default=None,
                     help="forcer la passe d'enquête (active par défaut avec claude-cli et codex-cli)")
    enq.add_argument("--sans-enqueteur", dest="enqueteur", action="store_false",
                     help="désactiver la passe d'enquête")
    p.add_argument("--paralleles", type=int, default=4, help="appels au juge en parallèle (forcé à 1 avec ollama)")
    p.add_argument("--sortie", default=str(RACINE / "rapports"), help="dossier des rapports")
    p.add_argument("--sans-cache", action="store_true", help="ignorer le cache des réponses du modèle")
    args = p.parse_args(argv)

    depot = Path(args.depot)
    if not depot.is_dir():
        p.error(f"dossier introuvable : {depot}")
    axes = [a.strip() for a in args.axes.split(",") if a.strip()]
    inconnus = [a for a in axes if a not in AXES]
    if inconnus:
        p.error(f"axes inconnus : {', '.join(inconnus)} (possibles : {', '.join(AXES)})")
    if depot.resolve() == RACINE:
        p.error("on n'audite pas l'outil lui-même")

    charger_local_env()
    from auditor.orchestrateur import auditer  # après local.env

    try:
        auditer(depot, axes, args.enqueteur, args.paralleles, args.sortie, cache=not args.sans_cache)
    except ValueError as e:  # configuration invalide (AUDIT_LLM inconnu…)
        print(f"Erreur : {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
