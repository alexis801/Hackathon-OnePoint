"""Filet de sécurité : masque les secrets reconnaissables avant tout envoi à un LLM ou écriture d'un rapport.

Les modules d'axe masquent déjà leurs extraits. Ce filet couvre le contexte (±7 lignes) et les fichiers
envoyés à l'enquêteur, qui contiennent des lignes brutes du dépôt.
"""

from __future__ import annotations

import re


def masquer_valeur(valeur: str) -> str:
    """4 premiers caractères + **** (règle de la skill format-rapport)."""
    return valeur[:4] + "****" if len(valeur) > 4 else "****"


# Jetons au format reconnaissable, masqués où qu'ils soient.
_JETONS = re.compile(
    r"\b("
    r"[a-z]{2,8}_(?:live|test|prod)_[A-Za-z0-9]{8,}"  # sk_live_…, rk_test_…, hk_live_…
    r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{30,}"
    r"|sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r")"
)

# Affectations à un nom évocateur : password = "…", API_KEY: '…', SECRET=…
_AFFECTATION = re.compile(
    r"""(?ix)
    (\b[\w.\-]*(?:pass(?:word|wd)?|mdp|mot_de_passe|secret|token|jeton|api[_\-]?key|apikey|private[_\-]?key|
       access[_\-]?key|client[_\-]?secret|auth|credential|dsn|database_url|db_url|conn(?:ection)?_?string)[\w.\-]*
     ["']?\s*[:=]\s*)
    (["']?)([^\s"'`,;]{4,})(\2)
    """
)

# Valeur de repli après une variable d'environnement : process.env.JWT_SECRET || "valeur-en-dur"
_REPLI = re.compile(
    r"""(?ix)(\b[\w.]*(?:secret|token|pass(?:word|wd)?|api[_\-]?key|private[_\-]?key|credential)[\w.]*\s*
    (?:\|\||\?\?|\bor\b)\s*)(["'])([^"'\s]{4,})\2"""
)

_URL_AVEC_MDP = re.compile(r"(\b[a-z][a-z0-9+.\-]*://[^:/\s\"']+:)([^@/\s\"']{3,})(@)", re.I)
_CLE_PRIVEE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")

_DEJA_MASQUE = re.compile(r"^.{0,4}\*{4}$")
_VALEURS_ANODINES = {"true", "false", "null", "none", "undefined", "required", "string", "password", "text"}


def masquer(texte: str) -> str:
    if not texte:
        return texte
    texte = _CLE_PRIVEE.sub("-----BEGIN PRIVATE KEY----- **** (masquée)", texte)
    texte = _JETONS.sub(lambda m: masquer_valeur(m.group(1)), texte)
    texte = _REPLI.sub(lambda m: m.group(1) + m.group(2) + masquer_valeur(m.group(3)) + m.group(2), texte)
    texte = _URL_AVEC_MDP.sub(lambda m: m.group(1) + "****" + m.group(3), texte)

    def _aff(m: re.Match) -> str:
        valeur = m.group(3)
        bas = valeur.lower()
        if (
            _DEJA_MASQUE.match(valeur)
            or bas in _VALEURS_ANODINES
            or valeur.startswith(("process.env", "os.environ", "env.", "${", "req.", "this.", "<%"))
            or (not m.group(2) and not re.search(r"\d", valeur))  # identifiant de code, pas une valeur littérale
        ):
            return m.group(0)
        return m.group(1) + m.group(2) + masquer_valeur(valeur) + m.group(4)

    return _AFFECTATION.sub(_aff, texte)
