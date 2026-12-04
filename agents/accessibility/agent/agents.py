from agent.codexRunner import run_codex
from agent.schemas import SpecialistReport, ComplianceReport


STRUCTURE_INSTRUCTIONS = """
Tu es un spécialiste de l'accessibilité de la structure HTML et du frontend.

Périmètre :
- Alternatives textuelles des images.
- Structure des titres et landmarks.
- Langue du document.
- Sémantique HTML et ARIA.
- Noms accessibles des boutons et liens.
- Labels et champs de formulaire.

Règles :
- Analyse uniquement le code fourni.
- Ne prétends pas avoir exécuté le site.
- Ne signale que les problèmes prouvés par un extrait précis.
- N'invente aucun fichier, ligne ou extrait.
- Les lignes sont celles préfixées dans le code.
- En cas de doute, ajoute un contrôle manuel.
- Ne traite pas la navigation clavier ni la visibilité du focus.
- Évite les doublons.
- Réponse concise.
- Si aucun problème n'est démontré, findings doit être vide.
"""

INTERACTIONS_INSTRUCTIONS = """
Tu es un spécialiste de l'accessibilité des interactions.

Périmètre :
- Navigation clavier et ordre de tabulation.
- Visibilité et gestion du focus.
- Composants interactifs personnalisés.
- Menus, dialogues, modales, onglets et accordéons.
- États accessibles.
- Changements dynamiques.
- Erreurs et retours des formulaires.

Règles :
- Analyse uniquement le code fourni.
- Un onClick seul ne prouve pas une non-conformité.
- Ne prétends pas avoir effectué un test navigateur.
- Ne signale que les problèmes appuyés par un extrait précis.
- N'invente aucun fichier, ligne ou extrait.
- En cas de doute, ajoute un contrôle manuel.
- Ne traite pas les alternatives textuelles, titres ou sémantique générale.
- Évite les doublons.
- Réponse concise.
- Si aucun problème n'est démontré, findings doit être vide.
"""

COMPLIANCE_INSTRUCTIONS = """
Tu es spécialiste des référentiels RGAA et WCAG.

Tu reçois les résultats de deux agents.

Travail :
- Examiner chaque finding.
- Proposer une correspondance RGAA si elle est certaine.
- Proposer une correspondance WCAG 2.2 si elle est certaine.
- Justifier brièvement chaque correspondance.
- Identifier les vérifications manuelles nécessaires.
- Signaler les limites de l'analyse statique.

Règles :
- N'invente jamais de numéro de critère.
- En cas de doute, utilise null pour la référence.
- Ne transforme pas une détection potentielle en non-conformité confirmée.
- RGAA 4.1.2 s'appuie sur WCAG 2.1, pas WCAG 2.2.
- Ne modifie pas les findings.
- Référence les findings avec leur identifiant exact.
- Reste concis.
"""


def structure_agent(code: str) -> SpecialistReport:
    prompt = f"""
{STRUCTURE_INSTRUCTIONS}

Analyse le code suivant.

{code}
"""
    return run_codex(prompt, SpecialistReport)


def interactions_agent(code: str) -> SpecialistReport:
    prompt = f"""
{INTERACTIONS_INSTRUCTIONS}

Analyse le code suivant.

{code}
"""
    return run_codex(prompt, SpecialistReport)


def compliance_agent(
    structure: SpecialistReport,
    interactions: SpecialistReport,
) -> ComplianceReport:

    prompt = f"""
{COMPLIANCE_INSTRUCTIONS}

Résultats de l'agent structure :
{structure.model_dump_json(indent=2)}

Résultats de l'agent interactions :
{interactions.model_dump_json(indent=2)}
"""
    return run_codex(prompt, ComplianceReport)