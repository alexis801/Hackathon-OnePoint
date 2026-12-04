"""Référentiels de l'agent conformité : OWASP Top 10 2021, CWE et OWASP Cheat Sheet Series.

CORRESPONDANCES reprend en code la table de docs/securite-owasp.md (un test vérifie qu'elles concordent).
Une règle de cette table est associée sans appel au modèle. Pour les autres règles (celles de l'enquêteur),
le modèle propose une correspondance, et le code ne garde que les valeurs des listes fermées ci-dessous.
"""

from __future__ import annotations

import re

# Les 10 catégories de l'OWASP Top 10 2021, libellés officiels anglais.
OWASP_TOP10_2021: tuple[str, ...] = (
    "A01:2021 Broken Access Control",
    "A02:2021 Cryptographic Failures",
    "A03:2021 Injection",
    "A04:2021 Insecure Design",
    "A05:2021 Security Misconfiguration",
    "A06:2021 Vulnerable and Outdated Components",
    "A07:2021 Identification and Authentication Failures",
    "A08:2021 Software and Data Integrity Failures",
    "A09:2021 Security Logging and Monitoring Failures",
    "A10:2021 Server-Side Request Forgery (SSRF)",
)

# Fiches de l'OWASP Cheat Sheet Series (cheatsheetseries.owasp.org) acceptées : liste fermée, noms exacts.
CHEAT_SHEETS: tuple[str, ...] = (
    "Authentication Cheat Sheet",
    "Authorization Cheat Sheet",
    "Credential Stuffing Prevention Cheat Sheet",
    "Cross Site Scripting Prevention Cheat Sheet",
    "Cross-Site Request Forgery Prevention Cheat Sheet",
    "Cryptographic Storage Cheat Sheet",
    "Deserialization Cheat Sheet",
    "Docker Security Cheat Sheet",
    "DOM based XSS Prevention Cheat Sheet",
    "Error Handling Cheat Sheet",
    "File Upload Cheat Sheet",
    "HTML5 Security Cheat Sheet",
    "HTTP Headers Cheat Sheet",
    "Injection Prevention Cheat Sheet",
    "Input Validation Cheat Sheet",
    "Insecure Direct Object Reference Prevention Cheat Sheet",
    "Logging Cheat Sheet",
    "Mass Assignment Cheat Sheet",
    "OS Command Injection Defense Cheat Sheet",
    "Password Storage Cheat Sheet",
    "Query Parameterization Cheat Sheet",
    "REST Security Cheat Sheet",
    "Secrets Management Cheat Sheet",
    "Server Side Request Forgery Prevention Cheat Sheet",
    "Session Management Cheat Sheet",
    "SQL Injection Prevention Cheat Sheet",
    "Transport Layer Security Cheat Sheet",
    "Unvalidated Redirects and Forwards Cheat Sheet",
    "Vulnerable Dependency Management Cheat Sheet",
    "XML External Entity Prevention Cheat Sheet",
)

MOTIF_CWE = re.compile(r"^CWE-\d+$")
MOTIF_CWE_TEXTE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)  # pour lire une CWE dans un texte (métadonnées semgrep)

# Règle sec.* -> correspondance certaine (mapping_confidence="high"). Même contenu que docs/securite-owasp.md :
# quand la table cite deux catégories ou deux CWE, la première est retenue, l'autre est citée dans la justification.
CORRESPONDANCES: dict[str, dict[str, str | None]] = {
    "sec.fichier-sensible": {
        "owasp_top10": "A02:2021 Cryptographic Failures",
        "cwe": "CWE-540",
        "cheat_sheet": "Secrets Management Cheat Sheet",
        "justification": "Fichier secret (clé, .env, base) commité : données sensibles exposées dans le code source. "
        "Relève aussi de A05:2021 Security Misconfiguration.",
    },
    "sec.env-hors-gitignore": {
        "owasp_top10": "A05:2021 Security Misconfiguration",
        "cwe": "CWE-538",
        "cheat_sheet": "Secrets Management Cheat Sheet",
        "justification": "Le .gitignore n'exclut pas .env : configuration qui laisse des secrets entrer dans le dépôt.",
    },
    "sec.secret-en-dur": {
        "owasp_top10": "A02:2021 Cryptographic Failures",
        "cwe": "CWE-798",
        "cheat_sheet": "Secrets Management Cheat Sheet",
        "justification": "Identifiant ou clé écrit en dur dans le code. "
        "Relève aussi de A07:2021 Identification and Authentication Failures.",
    },
    "sec.sql-concat": {
        "owasp_top10": "A03:2021 Injection",
        "cwe": "CWE-89",
        "cheat_sheet": "SQL Injection Prevention Cheat Sheet",
        "justification": "Requête SQL construite par concaténation au lieu d'être paramétrée.",
    },
    "sec.xss": {
        "owasp_top10": "A03:2021 Injection",
        "cwe": "CWE-79",
        "cheat_sheet": "Cross Site Scripting Prevention Cheat Sheet",
        "justification": "Valeur dynamique rendue en HTML sans échappement ; le Top 10 2021 classe le XSS dans A03.",
    },
    "sec.exec-commande": {
        "owasp_top10": "A03:2021 Injection",
        "cwe": "CWE-78",
        "cheat_sheet": "OS Command Injection Defense Cheat Sheet",
        "justification": "Commande ou code exécuté avec une valeur dynamique. "
        "Pour eval, new Function ou exec Python, voir aussi CWE-95.",
    },
    "sec.chemin-entree": {
        "owasp_top10": "A01:2021 Broken Access Control",
        "cwe": "CWE-22",
        "cheat_sheet": "Input Validation Cheat Sheet",
        "justification": "Chemin de fichier venu de l'entrée utilisateur : parcours de répertoire possible.",
    },
    "sec.cors-ouvert": {
        "owasp_top10": "A05:2021 Security Misconfiguration",
        "cwe": "CWE-942",
        "cheat_sheet": "HTML5 Security Cheat Sheet",
        "justification": "CORS ouvert à toutes les origines : politique cross-domain trop permissive "
        "(section Cross Origin Resource Sharing de la fiche).",
    },
    "sec.cookie-sans-httponly": {
        "owasp_top10": "A05:2021 Security Misconfiguration",
        "cwe": "CWE-1004",
        "cheat_sheet": "Session Management Cheat Sheet",
        "justification": "Cookie sans HttpOnly. Voir aussi CWE-614 (Secure désactivé) "
        "et A07:2021 Identification and Authentication Failures pour un cookie de session.",
    },
    "sec.docker-root": {
        "owasp_top10": "A05:2021 Security Misconfiguration",
        "cwe": "CWE-250",
        "cheat_sheet": "Docker Security Cheat Sheet",
        "justification": "Conteneur exécuté en root ou en mode privilégié : privilèges inutiles.",
    },
    "sec.debug-actif": {
        "owasp_top10": "A05:2021 Security Misconfiguration",
        "cwe": "CWE-489",
        "cheat_sheet": "Error Handling Cheat Sheet",
        "justification": "Mode debug actif : traces et détails internes exposés en cas d'erreur.",
    },
    "sec.hash-faible": {
        "owasp_top10": "A02:2021 Cryptographic Failures",
        "cwe": "CWE-328",
        "cheat_sheet": "Password Storage Cheat Sheet",
        "justification": "MD5 ou SHA1 appliqué à un mot de passe. Voir aussi CWE-916 (empreinte trop rapide) "
        "et CWE-256 (mot de passe comparé en clair).",
    },
    "sec.dependance-vulnerable": {
        "owasp_top10": "A06:2021 Vulnerable and Outdated Components",
        "cwe": "CWE-1395",
        "cheat_sheet": "Vulnerable Dependency Management Cheat Sheet",
        "justification": "Version de dépendance sous la version corrigée d'une vulnérabilité connue.",
    },
    "sec.dependance-abandonnee": {
        "owasp_top10": "A06:2021 Vulnerable and Outdated Components",
        "cwe": "CWE-1104",
        "cheat_sheet": "Vulnerable Dependency Management Cheat Sheet",
        "justification": "Paquet déprécié ou abandonné : plus de correctifs de sécurité.",
    },
    "sec.version-non-figee": {
        "owasp_top10": "A06:2021 Vulnerable and Outdated Components",
        "cwe": None,
        "cheat_sheet": "Vulnerable Dependency Management Cheat Sheet",
        "justification": "Version de dépendance non figée : version installée imprévisible. "
        "Relève aussi de A08:2021 Software and Data Integrity Failures ; pas de CWE dédiée.",
    },
}


def _cle(texte: str) -> str:
    return " ".join(texte.replace("-", " ").casefold().split())


_OWASP_PAR_CODE = {c.split(" ", 1)[0]: c for c in OWASP_TOP10_2021}
_OWASP_PAR_CLE = {_cle(c): c for c in OWASP_TOP10_2021}
_FICHES_PAR_CLE = {_cle(f): f for f in CHEAT_SHEETS}
_MOTIF_OWASP = re.compile(r"^(A(?:0[1-9]|10):2021)\s*[-:–]?\s*(.*)$", re.IGNORECASE)


def owasp_valide(valeur: str | None) -> str | None:
    """Le libellé officiel si `valeur` désigne une des 10 catégories 2021, sinon None.

    Accepte « A03:2021 Injection », « A03:2021-Injection » ou le code seul « A03:2021 ». Un code et un libellé
    qui ne vont pas ensemble (« A03:2021 Broken Access Control ») sont refusés.
    """
    if not valeur:
        return None
    if _cle(valeur) in _OWASP_PAR_CLE:
        return _OWASP_PAR_CLE[_cle(valeur)]
    m = _MOTIF_OWASP.match(valeur.strip())
    if not m:
        return None
    officiel = _OWASP_PAR_CODE.get(m.group(1).upper())
    if officiel is None:
        return None
    libelle = m.group(2).strip()
    if libelle and _cle(libelle) != _cle(officiel.split(" ", 1)[1]):
        return None
    return officiel


def cwe_valide(valeur: str | None) -> str | None:
    """« CWE-89 » si `valeur` respecte ^CWE-\\d+$ (casse et espaces autour tolérés), sinon None."""
    if not valeur:
        return None
    propre = valeur.strip().upper()
    return propre if MOTIF_CWE.match(propre) else None


def cheat_sheet_valide(valeur: str | None) -> str | None:
    """Le nom exact de la fiche si elle est dans CHEAT_SHEETS (casse et tirets tolérés), sinon None."""
    if not valeur:
        return None
    cle = _cle(valeur)
    return _FICHES_PAR_CLE.get(cle) or _FICHES_PAR_CLE.get(f"{cle} cheat sheet")
