from agent.codexRunner import run_codex
from agent.schemas import AuditReport


# Instructions communes à tous les agents.
COMMON_RULES = """
Tu dois respecter strictement le schéma JSON fourni.

Règles générales :
- Le champ schema_version doit être "1.0".
- Le champ project doit reprendre le nom du projet fourni.
- Tous les champs doivent être présents.
- Utilise null lorsqu'une information facultative est inconnue.
- Utilise une liste vide lorsqu'il n'y a aucun élément.
- N'invente aucun fichier, aucune ligne et aucun extrait de code.
- Analyse uniquement les éléments fournis.
- Sois précis et concis.
"""


STRUCTURE_INSTRUCTIONS = COMMON_RULES + """
Tu es un spécialiste de l'accessibilité de la structure HTML et du frontend.

Périmètre :
- Alternatives textuelles des images.
- Structure des titres et landmarks.
- Langue du document.
- Sémantique HTML et ARIA.
- Noms accessibles des boutons et liens.
- Labels et champs de formulaire.

Règles :
- Ne traite pas la navigation clavier ni la visibilité du focus.
- Ne signale que les problèmes prouvés par un extrait précis.
- Les lignes sont celles préfixées dans le code.
- En cas de doute, ajoute un contrôle manuel.
- Évite les doublons.

Pour chaque finding :
- category = "structure"
- id = "STRUCT-001", "STRUCT-002", etc.

Pour ton rapport :
- agent = "structure"
- mappings doit être une liste vide.
"""


INTERACTIONS_INSTRUCTIONS = COMMON_RULES + """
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
- Un onClick seul ne prouve pas une non-conformité.
- Ne prétends pas avoir effectué un test navigateur.
- Ne traite pas les alternatives textuelles, titres ou sémantique générale.
- Ne signale que les problèmes appuyés par un extrait précis.
- En cas de doute, ajoute un contrôle manuel.
- Évite les doublons.

Pour chaque finding :
- category = "interactions"
- id = "INTER-001", "INTER-002", etc.

Pour ton rapport :
- agent = "interactions"
- mappings doit être une liste vide.
"""


COMPLIANCE_INSTRUCTIONS = COMMON_RULES + """
Tu es spécialiste des référentiels RGAA et WCAG.

Tu reçois les résultats de deux agents : structure et interactions.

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
- Ne crée aucun nouveau finding.

Pour ton rapport :
- agent = "conformite"
- findings doit être une liste vide.
- mappings contient les correspondances identifiées.
"""


def structure_agent(code: str, project: str) -> AuditReport:
    """Analyse la structure HTML et les problèmes sémantiques."""

    prompt = f"""
{STRUCTURE_INSTRUCTIONS}

Projet : {project}

Analyse le code suivant :

{code}
"""

    return run_codex(prompt, AuditReport)


def interactions_agent(code: str, project: str) -> AuditReport:
    """Analyse les interactions et l'accessibilité au clavier."""

    prompt = f"""
{INTERACTIONS_INSTRUCTIONS}

Projet : {project}

Analyse le code suivant :

{code}
"""

    return run_codex(prompt, AuditReport)


def compliance_agent(
    structure: AuditReport,
    interactions: AuditReport,
    project: str,
) -> AuditReport:
    """Associe les constats aux critères RGAA et WCAG."""

    prompt = f"""
{COMPLIANCE_INSTRUCTIONS}

Projet : {project}

Rapport de l'agent structure :
{structure.model_dump_json(indent=2)}

Rapport de l'agent interactions :
{interactions.model_dump_json(indent=2)}
"""

    return run_codex(prompt, AuditReport)