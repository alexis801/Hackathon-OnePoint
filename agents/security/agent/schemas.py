from typing import Literal
from pydantic import BaseModel, Field


# Valeurs autorisées pour les différents champs.
Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
Verification = Literal["automated", "manual", "mixed"]

AgentType = Literal["juge", "enqueteur", "conformite"]

# Sévérités du contrat (auditor/contrat.py) -> sévérités de la template commune.
SEVERITES: dict[str, Severity] = {
    "critique": "critical",
    "majeure": "high",
    "mineure": "medium",
}


class Finding(BaseModel):
    """Représente un problème de sécurité détecté."""

    id: str = Field(description="Identifiant unique du constat.")
    category: str = Field(description="Catégorie du problème.")
    title: str = Field(description="Titre court du problème.")
    severity: Severity
    file: str = Field(description="Chemin du fichier concerné.")
    line: int | None = Field(description="Numéro de ligne, ou null.")
    code_evidence: str = Field(description="Extrait exact du code concerné.")
    explanation: str = Field(description="Explication du problème.")
    recommendation: str = Field(description="Correction recommandée.")
    confidence: Confidence
    verification: Verification


class SecurityMapping(BaseModel):
    """Représente une correspondance avec l'OWASP Top 10, une CWE et une fiche OWASP Cheat Sheet."""

    finding_id: str = Field(description="ID du finding concerné.")

    owasp_top10: str | None = Field(
        description="Catégorie OWASP Top 10 (ex. \"A03:2021 Injection\"), ou null si incertaine."
    )

    cwe: str | None = Field(
        description="Identifiant CWE (ex. \"CWE-89\"), ou null si incertain."
    )

    cheat_sheet: str | None = Field(
        description="Nom de la fiche OWASP Cheat Sheet, ou null si incertaine."
    )

    justification: str = Field(
        description="Justification de la correspondance."
    )

    mapping_confidence: Confidence


class AuditReport(BaseModel):
    """Template JSON commune à tous les agents."""

    schema_version: Literal["1.0"]
    agent: AgentType
    project: str
    summary: str

    findings: list[Finding] = Field(default_factory=list)
    mappings: list[SecurityMapping] = Field(default_factory=list)
    manual_checks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class ReponseConformite(BaseModel):
    """Réponse du modèle pour un finding hors table. Le finding_id est posé par le code, jamais par le modèle."""

    justification: str = Field(description="Pourquoi ces références, en une phrase.")
    owasp_top10: str | None = Field(description="Catégorie OWASP Top 10 2021, ex. \"A03:2021 Injection\", ou null.")
    cwe: str | None = Field(description="Identifiant CWE, ex. \"CWE-89\", ou null.")
    cheat_sheet: str | None = Field(description="Nom exact d'une fiche OWASP Cheat Sheet, ou null.")
    mapping_confidence: Confidence
