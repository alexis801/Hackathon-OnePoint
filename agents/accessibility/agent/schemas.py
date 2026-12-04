from typing import Literal
from pydantic import BaseModel, Field


# Valeurs autorisées pour les différents champs.
Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
Verification = Literal["automated", "manual", "mixed"]

AgentType = Literal["structure", "interactions", "conformite"]


class Finding(BaseModel):
    """Représente un problème d'accessibilité détecté."""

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


class ComplianceMapping(BaseModel):
    """Représente une correspondance avec un critère RGAA ou WCAG."""

    finding_id: str = Field(description="ID du finding concerné.")

    rgaa_criterion: str | None = Field(
        description="Critère RGAA associé, ou null si incertain."
    )

    rgaa_topic: str | None = Field(
        description="Thématique RGAA, ou null si inconnue."
    )

    wcag_criterion: str | None = Field(
        description="Critère WCAG associé, ou null si incertain."
    )

    wcag_level: Literal["A", "AA", "AAA"] | None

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
    mappings: list[ComplianceMapping] = Field(default_factory=list)
    manual_checks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)