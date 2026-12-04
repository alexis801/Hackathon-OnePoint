"""Client LLM unique utilisé par tout le projet (CONTRAT §4).

    from auditeur.llm import demander, ErreurLLM
    verdict = demander(CONSIGNE, message, Verdict)

Le backend se choisit par AUDIT_LLM (claude-cli | codex-cli | gemini-api | ollama | aucun).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from auditeur.llm.backends import BACKENDS, Backend, ErreurLLM, ErreurTransitoire
from auditeur.llm.config import RACINE_OUTIL, Config, charger_local_env, lire_config
from auditeur.trace import trace

__all__ = ["demander", "ErreurLLM", "configurer", "config", "Config", "charger_local_env"]

T = TypeVar("T", bound=BaseModel)

DOSSIER_CACHE = RACINE_OUTIL / ".cache" / "llm"
PAUSES_REESSAI = (5, 20)  # secondes avant la 2e et la 3e tentative

_config: Config | None = None
_backend: Backend | None = None
_verrou = threading.Lock()


def configurer(cfg: Config | None = None, backend: Backend | None = None) -> Config:
    """Fixe la configuration (et éventuellement un backend de test). Sinon lue dans l'environnement."""
    global _config, _backend
    with _verrou:
        _config = cfg or lire_config()
        _backend = backend or BACKENDS[_config.backend](_config)
    return _config


def config() -> Config:
    if _config is None:
        configurer()
    return _config  # type: ignore[return-value]


def _backend_courant() -> Backend:
    if _backend is None:
        configurer()
    return _backend  # type: ignore[return-value]


def extraire_json(texte: str) -> str:
    """Le JSON entre la première `{` et la dernière `}` (les modèles l'entourent souvent de texte)."""
    debut, fin = texte.find("{"), texte.rfind("}")
    if debut == -1 or fin <= debut:
        raise ValueError("aucun objet JSON dans la réponse")
    return texte[debut : fin + 1]


def _consigne_complete(consigne: str, schema: dict) -> str:
    return (
        f"{consigne.strip()}\n\n"
        "Réponds UNIQUEMENT avec un objet JSON valide, sans texte autour, conforme à ce schéma :\n"
        f"{json.dumps(schema, ensure_ascii=False)}"
    )


def _cle_cache(cfg: Config, consigne: str, message: str) -> str:
    brut = "\x00".join([cfg.backend, cfg.modele or "", consigne, message])
    return hashlib.sha256(brut.encode("utf-8")).hexdigest()


def _completer_avec_reessais(backend: Backend, consigne: str, message: str, schema: dict) -> str:
    pauses = list(PAUSES_REESSAI)
    while True:
        try:
            return backend.completer(consigne, message, schema)
        except ErreurTransitoire:
            if not pauses:
                raise
            time.sleep(pauses.pop(0))


def _reordonner(schema: dict, ordre: list[str] | None) -> dict:
    """Change l'ordre des champs demandés (les petits modèles décident mieux après avoir expliqué)."""
    if not ordre or "properties" not in schema:
        return schema
    props = schema["properties"]
    nouvelles = {k: props[k] for k in ordre if k in props} | {k: v for k, v in props.items() if k not in ordre}
    return {**schema, "properties": nouvelles, "required": [k for k in nouvelles if k in schema.get("required", [])]}


def demander(
    consigne: str, message: str, modele: type[T], regle: str = "", etape: str = "",
    ordre_champs: list[str] | None = None,
) -> T:
    """Envoie la consigne (rôle système) et le message, extrait le JSON et le valide avec pydantic.

    Relance une fois en renvoyant l'erreur de validation exacte. Lève ErreurLLM si c'est impossible.
    `regle` et `etape` servent seulement à la trace. `ordre_champs` change l'ordre des champs du schéma
    envoyé au modèle (la validation pydantic, elle, ne dépend pas de l'ordre).
    """
    cfg = config()
    backend = _backend_courant()
    schema = _reordonner(modele.model_json_schema(), ordre_champs)
    consigne_finale = _consigne_complete(consigne, schema)
    cle = _cle_cache(cfg, consigne_finale, message)
    fichier_cache = DOSSIER_CACHE / f"{cle}.json"

    if cfg.cache and fichier_cache.is_file():
        try:
            resultat = modele.model_validate_json(fichier_cache.read_text(encoding="utf-8"))
            trace().compter("llm_cache")
            trace().evenement("llm", backend=cfg.description, etape=etape, regle=regle, cache=True, succes=True)
            return resultat
        except (ValidationError, OSError):
            pass  # cache corrompu ou schéma changé : on redemande

    debut = time.monotonic()
    message_courant = message
    derniere_erreur = ""
    for tentative in (1, 2):
        try:
            brut = _completer_avec_reessais(backend, consigne_finale, message_courant, schema)
        except ErreurLLM as e:
            trace().compter("llm_erreurs")
            trace().evenement(
                "llm", backend=cfg.description, etape=etape, regle=regle, succes=False,
                duree=round(time.monotonic() - debut, 2), erreur=str(e)[:300],
            )
            raise
        trace().compter("llm_appels")
        try:
            resultat = modele.model_validate_json(extraire_json(brut))
        except (ValueError, ValidationError) as e:
            derniere_erreur = str(e)[:800]
            message_courant = (
                f"{message}\n\nTa réponse précédente était invalide :\n{derniere_erreur}\n"
                "Corrige-la et renvoie seulement l'objet JSON."
            )
            continue
        if cfg.cache:
            DOSSIER_CACHE.mkdir(parents=True, exist_ok=True)
            fichier_cache.write_text(resultat.model_dump_json(), encoding="utf-8")
        trace().evenement(
            "llm", backend=cfg.description, etape=etape, regle=regle, succes=True,
            tentatives=tentative, duree=round(time.monotonic() - debut, 2),
        )
        return resultat

    trace().compter("llm_erreurs")
    trace().evenement(
        "llm", backend=cfg.description, etape=etape, regle=regle, succes=False,
        duree=round(time.monotonic() - debut, 2), erreur=f"JSON invalide : {derniere_erreur[:300]}",
    )
    raise ErreurLLM(f"réponse invalide après relance : {derniere_erreur[:300]}")
