from typing import Literal

from pydantic import BaseModel, Field
from pydantic_ai import Agent
from agent.tools import ProjectContext, register_tools
import os


# Structure d'un problème détecté
class AccessibilityFinding(BaseModel):
    rule: str = Field(description="Règle d'accessibilité concernée")
    severity: Literal["critical", "high", "medium", "low"]
    file: str = Field(description="Chemin du fichier concerné")
    line: int | None = Field(description="Numéro de ligne, si identifiable")
    element: str = Field(description="Élément HTML ou composant concerné")
    description: str = Field(description="Explication du problème")
    recommendation: str = Field(description="Correction proposée")
    confidence: Literal["high", "medium", "low"]


# Structure du rapport final
class AccessibilityReport(BaseModel):
    project_name: str
    summary: str
    findings: list[AccessibilityFinding]


# Connexion au modèle local Ollama

model = "openai-codex:gpt-5.6-luna"

# Création de l'agent
accessibility_agent = Agent(
    model,
    deps_type=ProjectContext,
    output_type=AccessibilityReport,
    instructions="""
    Tu es un expert en accessibilité web.

    Analyse les fichiers du projet pour détecter les problèmes
    d'accessibilité.

    Ne signale aucun problème sans preuve.
    N'invente jamais de numéro de ligne.
    Retourne un rapport structuré et concis.
    """
)

# Enregistrement des outils
register_tools(accessibility_agent)