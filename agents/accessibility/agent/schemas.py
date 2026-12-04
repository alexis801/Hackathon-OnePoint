from typing import Literal
from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]


class Finding(BaseModel):
    id: str = Field(description="Identifiant stable, par exemple STRUCT-001 ou INTER-001")
    title: str
    severity: Severity
    file: str
    line: int | None = None
    code_evidence: str = Field(description="Extrait exact et court du code fourni")
    explanation: str
    recommendation: str
    confidence: Confidence
    verification: Literal["automated", "manual", "mixed"]


class SpecialistReport(BaseModel):
    agent: Literal["structure", "interactions"]
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    manual_checks: list[str] = Field(default_factory=list)


class ComplianceMapping(BaseModel):
    finding_id: str
    rgaa_criterion: str | None = Field(
        description="Numéro du critère RGAA uniquement si l'association est certaine, sinon null"
    )
    rgaa_topic: str | None = None
    wcag_criterion: str | None = Field(
        description="Référence WCAG uniquement si l'association est certaine, sinon null"
    )
    wcag_level: Literal["A", "AA", "AAA"] | None = None
    justification: str
    mapping_confidence: Confidence


class ComplianceReport(BaseModel):
    agent: Literal["conformite"] = "conformite"
    summary: str
    mappings: list[ComplianceMapping] = Field(default_factory=list)
    manual_checks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
