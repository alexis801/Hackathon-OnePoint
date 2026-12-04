"""Petite façade sur le client LLM du moteur (auditor.llm).

Tous les backends de AUDIT_LLM marchent : claude-cli, codex-cli, gemini-api, ollama, aucun.
local.env (à la racine du dépôt de l'outil) est lu par auditor.llm.charger_local_env.
"""

from __future__ import annotations

from auditor import llm
from auditor.llm import Config


def configurer() -> Config:
    """Charge local.env, lit AUDIT_LLM / AUDIT_MODELE et configure le client. Renvoie la Config."""
    llm.charger_local_env()
    return llm.configurer(llm.lire_config())


def config() -> Config:
    return llm.config()


def sans_modele() -> bool:
    """Vrai si aucun modèle n'est configuré (AUDIT_LLM=aucun) : scanners seuls."""
    return llm.config().backend == "aucun"
