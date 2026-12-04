"""Agents d'audit sécurité. Étape 1 : l'agent juge.

Le moteur (auditor/) est réutilisé par import, sans copie : le scanner de l'axe sécurité trouve les
candidats, le juge LLM de auditor/juge.py les tranche. Ce module ne fait que convertir les constats du
contrat (auditor/contrat.py) dans l'enveloppe JSON commune (agents/Template.json).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from auditor import juge, orchestrateur
from auditor.contrat import Constat
from auditor.inventaire import Inventaire
from auditor.masquage import masquer

from .llm import config, sans_modele
from .schemas import SEVERITES, AgentType, AuditReport, Confidence, Finding, Verification

AXE = "securite"
CATEGORIE = "securite"
LIMITE_SANS_MODELE = "aucun modèle configuré : candidats non jugés, faux positifs possibles"


@dataclass
class ResultatAgent:
    rapport: AuditReport
    constats: list[Constat] = field(default_factory=list)  # pour l'enquêteur (déjà trouvés)
    regles: dict[str, str] = field(default_factory=dict)  # finding_id -> règle sec.* (pour la conformité)


@dataclass
class ConstatQualifie:
    """Un constat du moteur et la confiance qu'on lui accorde dans l'enveloppe commune."""

    constat: Constat
    confidence: Confidence
    verification: Verification


def finding_depuis_constat(c: Constat, id_: str, confidence: Confidence, verification: Verification) -> Finding:
    """Convertit un Constat du contrat en Finding de la template. Les textes repassent par le masquage."""
    emplacement = c.emplacements[0]
    return Finding(
        id=id_,
        category=CATEGORIE,
        title=c.titre,
        severity=SEVERITES[c.severite],
        file=emplacement.fichier,
        line=emplacement.ligne,
        code_evidence=masquer(c.preuve),
        explanation=masquer(c.probleme),
        recommendation=masquer(c.correction),
        confidence=confidence,
        verification=verification,
    )


def findings_depuis_constats(
    qualifies: list[ConstatQualifie], prefixe: str
) -> tuple[list[Finding], dict[str, str]]:
    """Numérote les constats dans l'ordre (PREFIXE-001…) et renvoie aussi finding_id -> règle."""
    findings: list[Finding] = []
    regles: dict[str, str] = {}
    for numero, q in enumerate(qualifies, start=1):
        id_ = f"{prefixe}-{numero:03d}"
        findings.append(finding_depuis_constat(q.constat, id_, q.confidence, q.verification))
        regles[id_] = q.constat.regle
    return findings, regles


def build_report(
    agent: AgentType,
    project: str,
    findings: list[Finding],
    manual_checks: list[str],
    limitations: list[str] | None = None,
    mappings: list | None = None,
    backend: str = "aucun",
) -> AuditReport:
    """Construit un rapport conforme à la template commune."""
    return AuditReport(
        schema_version="1.0",
        agent=agent,
        project=project,
        summary=f"{len(findings)} problème(s) de sécurité détecté(s) par l'agent {agent} (modèle : {backend}).",
        findings=findings,
        mappings=mappings or [],
        manual_checks=sorted(set(manual_checks)),
        limitations=limitations or [],
    )


def agent_juge(inv: Inventaire, projet: str, paralleles: int = 4) -> ResultatAgent:
    """Scanner sécurité, puis juge LLM pour chaque candidat incertain. Ne lève pas sur un échec du modèle."""
    module = orchestrateur.charger_axe(AXE)
    candidats, bilan = orchestrateur.scanner(AXE, module, inv)
    limitations = list(bilan.limites)
    if inv.illisibles:
        limitations.append(f"{len(inv.illisibles)} fichier(s) non lu(s) (liens symboliques ou droits)")

    # Faits mesurables : pas besoin du juge.
    qualifies = [
        ConstatQualifie(juge.constat_depuis_candidat(c), "high", "automated") for c in candidats if c.certain
    ]

    a_juger = [c for c in candidats if not c.certain]
    if sans_modele():
        qualifies += [ConstatQualifie(juge.constat_depuis_candidat(c), "low", "automated") for c in a_juger]
        limitations.append(LIMITE_SANS_MODELE)
    elif a_juger:
        consigne = getattr(module, "CONSIGNE_JUGE", "") if module is not None else ""
        for c in juge.juger(a_juger, inv, {AXE: consigne}, paralleles):
            if c.jugement == "llm":
                qualifies.append(ConstatQualifie(c, "medium", "mixed"))
            else:  # le modèle a échoué : candidat gardé tel que l'outil l'a signalé
                qualifies.append(ConstatQualifie(c, "low", "automated"))

    findings, regles = findings_depuis_constats(qualifies, "SEC-JUGE")
    rapport = build_report(
        agent="juge",
        project=projet,
        findings=findings,
        manual_checks=bilan.verifications,
        limitations=limitations,
        backend=config().description,
    )
    return ResultatAgent(rapport=rapport, constats=[q.constat for q in qualifies], regles=regles)
