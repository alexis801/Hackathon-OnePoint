"""Agents d'audit sécurité : le juge, puis l'enquêteur.

Le moteur (auditor/) est réutilisé par import, sans copie : le scanner de l'axe sécurité trouve les
candidats, le juge LLM de auditor/juge.py les tranche, l'enquêteur de auditor/enqueteur.py cherche ce que
les regex ratent et auditor/verification.py rejette tout extrait introuvable ou en double. Ce module ne fait que convertir les constats du
contrat (auditor/contrat.py) dans l'enveloppe JSON commune (agents/Template.json).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from auditor import enqueteur, juge, orchestrateur, verification
from auditor.contrat import Constat
from auditor.inventaire import Inventaire
from auditor.masquage import masquer
from auditor.trace import trace

from .llm import config, sans_modele
from .schemas import SEVERITES, AgentType, AuditReport, Confidence, Finding, Verification

AXE = "securite"
CATEGORIE = "securite"
LIMITE_SANS_MODELE = "aucun modèle configuré : candidats non jugés, faux positifs possibles"
LIMITE_ENQUETEUR_NON_DEMANDE = "enquêteur non demandé (--enqueteur)"
LIMITE_ENQUETEUR_SANS_MODELE = "enquêteur impossible sans modèle (AUDIT_LLM=aucun)"
LIMITE_PETIT_MODELE = "petit modèle, résultats de l'enquêteur limités"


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


def _rapport_enqueteur_vide(projet: str, raison: str) -> ResultatAgent:
    """Rapport sans finding, dont summary et limitations disent pourquoi."""
    rapport = build_report(
        agent="enqueteur", project=projet, findings=[], manual_checks=[],
        limitations=[raison], backend=config().description,
    )
    rapport.summary = f"Aucun constat de l'agent enquêteur : {raison}."
    return ResultatAgent(rapport=rapport)


def agent_enqueteur(inv: Inventaire, projet: str, constats_juge: list[Constat], actif: bool) -> ResultatAgent:
    """Cherche ce que les regex ratent ; chaque constat est vérifié par le code. Ne lève jamais.

    Désactivé par défaut (actif=False), même avec un modèle fort : il envoie les fichiers source au modèle.
    """
    if not actif:
        return _rapport_enqueteur_vide(projet, LIMITE_ENQUETEUR_NON_DEMANDE)
    if sans_modele():
        return _rapport_enqueteur_vide(projet, LIMITE_ENQUETEUR_SANS_MODELE)

    cfg = config()
    print(f"Attention : l'enquêteur envoie les fichiers source du dépôt (secrets masqués) à {cfg.description}.")
    limitations: list[str] = []
    if not cfg.fort:
        limitations.append(LIMITE_PETIT_MODELE)

    findings: list[Finding] = []
    regles: dict[str, str] = {}
    gardes: list[Constat] = []
    try:
        module = orchestrateur.charger_axe(AXE)
        consigne = getattr(module, "CONSIGNE_ENQUETEUR", "") if module is not None else ""
        echecs_avant = trace().compteurs["enqueteur_echecs"]
        proposes = enqueteur.enqueter(AXE, inv, consigne, constats_juge, module)
        echecs = trace().compteurs["enqueteur_echecs"] - echecs_avant
        if echecs:
            limitations.append(f"{echecs} lot(s) de fichiers non analysé(s) : échec du modèle")

        # Anti-hallucination obligatoire : extrait réel à la ligne citée, pas de doublon avec le juge.
        rejets_avant = trace().compteurs["rejets_enqueteur"]
        doublons_avant = trace().compteurs["doublons_enqueteur"]
        gardes = verification.verifier_enqueteur(proposes, constats_juge, inv)
        introuvables = trace().compteurs["rejets_enqueteur"] - rejets_avant
        doublons = trace().compteurs["doublons_enqueteur"] - doublons_avant
        limitations.append(
            f"{len(proposes)} constat(s) proposé(s) par l'enquêteur, {len(gardes)} gardé(s), "
            f"{len(proposes) - len(gardes)} rejeté(s) ({introuvables} extrait(s) introuvable(s) "
            f"à la ligne citée, {doublons} doublon(s) du juge)"
        )
        qualifies = [ConstatQualifie(c, "medium", "manual") for c in gardes]
        findings, regles = findings_depuis_constats(qualifies, "SEC-ENQ")
    except Exception as erreur:  # filet : un échec ne doit jamais arrêter l'agent
        limitations.append(f"enquêteur interrompu : {masquer(str(erreur))[:300]}")
        findings, regles, gardes = [], {}, []

    rapport = build_report(
        agent="enqueteur", project=projet, findings=findings, manual_checks=[],
        limitations=limitations, backend=cfg.description,
    )
    return ResultatAgent(rapport=rapport, constats=gardes, regles=regles)
