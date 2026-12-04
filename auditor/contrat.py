"""Modèles de données partagés par toute l'équipe.

Traduction fidèle de docs/CONTRAT.md (figé). En cas d'écart, le document fait foi.
Ne modifier qu'après accord des 4 (règle d'or n°2).

Import conseillé dans un module d'axe :

    from auditeur.contrat import Axe, Candidat, Inventaire, ResultatScan
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from auditeur.inventaire import Inventaire  # noqa: F401  (réexporté pour les modules d'axe)

Axe = Literal["accessibilite", "securite", "greenit"]
Severite = Literal["critique", "majeure", "mineure"]

AXES: tuple[str, ...] = ("accessibilite", "securite", "greenit")
SEVERITES: tuple[str, ...] = ("critique", "majeure", "mineure")  # ordre décroissant


# --- 1. Constat (sortie finale) ------------------------------------------------


class Emplacement(BaseModel):
    fichier: str  # chemin relatif à la racine du dépôt audité
    ligne: int | None = None  # 1-based ; None si le constat porte sur le fichier entier


class Constat(BaseModel):
    id: str = ""  # "A11Y-001", "SEC-001", "GREEN-001" : attribué par rapport.py
    axe: Axe
    regle: str  # "a11y.img-sans-alt", "sec.sql-concat"…
    titre: str
    severite: Severite
    emplacements: list[Emplacement] = Field(min_length=1)
    probleme: str
    preuve: str  # secrets masqués (4 car. + ****)
    correction: str
    reference: str = ""
    source: str  # "scanner:securite", "gitleaks", "enqueteur:claude-cli"
    jugement: Literal["llm", "outil"]
    modele: str | None = None


# --- 2 et 3. Sortie des modules d'axe ------------------------------------------


class Candidat(BaseModel):
    axe: Axe
    regle: str
    titre: str
    fichier: str  # relatif
    ligne: int | None = None
    extrait: str = ""  # la ou les lignes en cause, telles quelles (secrets masqués)
    indice: str = ""  # pourquoi l'outil l'a signalé : "ratio 2.1:1", "1,8 Mo"…
    severite_proposee: Severite
    correction_proposee: str = ""
    reference: str = ""
    certain: bool = False  # True = fait mesurable : pas besoin du juge
    source: str  # "scanner:greenit", "gitleaks"…


class ResultatScan(BaseModel):
    candidats: list[Candidat]
    verifications: list[str]  # ce qui a été contrôlé, en clair
    limites: list[str] = []


# --- Réponse du juge -----------------------------------------------------------


class Verdict(BaseModel):
    vrai_probleme: bool
    severite: Severite
    probleme: str  # 1 à 2 phrases
    correction: str  # 1 à 3 phrases, ou un court extrait de code


# --- 5. Enquêteur --------------------------------------------------------------


class ConstatEnqueteur(BaseModel):
    regle: str  # libre, préfixé par l'axe : "sec.route-sans-auth"
    titre: str
    severite: Severite
    fichier: str
    ligne: int
    extrait: str  # COPIE EXACTE de la ligne citée : sert à la vérification
    probleme: str
    correction: str


class RapportEnqueteur(BaseModel):
    constats: list[ConstatEnqueteur]
