"""Enchaîne les étapes : inventaire → scanners → juge → enquêteur → vérification → rapport.

Un module d'axe absent, ou qui plante, n'arrête jamais l'audit : l'axe est marqué indisponible.
"""

from __future__ import annotations

import importlib
import time
import traceback
from pathlib import Path

from pydantic import ValidationError

from auditor import enqueteur, juge, llm, rapport, redacteur, verification
from auditor.contrat import AXES, Candidat, Constat, ResultatScan
from auditor.inventaire import Inventaire
from auditor.rapport import Bilan, BilanAxe
from auditor.trace import Trace, definir_trace, trace


def charger_axe(axe: str):
    """Le module auditor.axes.<axe>, ou None s'il n'existe pas encore ou ne s'importe pas."""
    try:
        return importlib.import_module(f"auditor.axes.{axe}")
    except ModuleNotFoundError as e:
        if e.name == f"auditor.axes.{axe}":
            trace().evenement("axe_absent", axe=axe)
            return None
        trace().evenement("axe_erreur_import", axe=axe, erreur=traceback.format_exc()[-1500:])
        return None
    except Exception:
        trace().evenement("axe_erreur_import", axe=axe, erreur=traceback.format_exc()[-1500:])
        return None


def scanner(axe: str, module, inv: Inventaire) -> tuple[list[Candidat], BilanAxe]:
    bilan = BilanAxe()
    if module is None or not hasattr(module, "trouver_candidats"):
        bilan.disponible = False
        bilan.limites.append(f"module `auditor/axes/{axe}.py` indisponible : axe non analysé")
        return [], bilan
    debut = time.monotonic()
    try:
        brut = module.trouver_candidats(inv)
        resultat = brut if isinstance(brut, ResultatScan) else ResultatScan.model_validate(brut)
    except ValidationError as e:
        bilan.limites.append(f"scanner {axe} : sortie non conforme au contrat ({e.error_count()} erreurs)")
        trace().evenement("scanner_erreur", axe=axe, erreur=str(e)[:1500])
        return [], bilan
    except Exception as e:
        bilan.limites.append(f"scanner {axe} : erreur interne ({type(e).__name__}), résultats partiels ou absents")
        trace().evenement("scanner_erreur", axe=axe, erreur=traceback.format_exc()[-1500:])
        return [], bilan

    candidats: list[Candidat] = []
    for c in resultat.candidats:
        if c.axe != axe:
            c = c.model_copy(update={"axe": axe})
        if c.fichier not in inv.fichiers and c.fichier not in inv.assets and not _est_dossier(c.fichier, inv):
            # Le code ne cite que des fichiers réels (règle d'or n°8).
            trace().evenement("candidat_ignore", axe=axe, regle=c.regle, fichier=c.fichier, raison="fichier inconnu")
            continue
        candidats.append(c)
    bilan.verifications = list(resultat.verifications)
    bilan.limites += list(resultat.limites)
    bilan.candidats = len(candidats)
    bilan.certains = sum(1 for c in candidats if c.certain)
    trace().evenement(
        "scanner", axe=axe, candidats=len(candidats), certains=bilan.certains,
        duree=round(time.monotonic() - debut, 2),
    )
    return candidats, bilan


def _est_dossier(chemin: str, inv: Inventaire) -> bool:
    c = chemin.rstrip("/") + "/"
    return c in inv.dossiers_generes or any(f.startswith(c) for f in inv.fichiers) or (inv.racine / chemin).is_dir()


def auditer(
    chemin_depot: str | Path,
    axes: list[str] | None = None,
    avec_enqueteur: bool | None = None,
    paralleles: int = 4,
    sortie: str | Path = "rapports",
    cache: bool = True,
) -> Path:
    debut = time.monotonic()
    axes = [a for a in (axes or list(AXES)) if a in AXES]
    inv = Inventaire.depuis(chemin_depot)
    dossier = Path(sortie) / inv.nom
    definir_trace(Trace(dossier / "trace.jsonl"))
    cfg = llm.configurer(llm.lire_config(cache=cache))
    limites_generales: list[str] = []
    auto = avec_enqueteur is None
    if auto:  # par défaut : l'enquêteur tourne avec un modèle fort, pas avec un petit modèle local
        avec_enqueteur = cfg.fort
        if avec_enqueteur:
            print(f"Attention : l'enquêteur envoie les fichiers source du dépôt (secrets masqués) à {cfg.description}. "
                  "--sans-enqueteur pour ne pas le faire.")
    trace().evenement("debut", depot=inv.nom, axes=axes, backend=cfg.description, enqueteur=avec_enqueteur)

    # 1. Inventaire
    print(f"[1/6] Inventaire de {inv.nom} : {inv.resume()}")
    trace().evenement("inventaire", fichiers=len(inv.fichiers), assets=len(inv.assets),
                      generes=inv.dossiers_generes, manifestes=list(inv.manifestes), illisibles=inv.illisibles)
    if inv.illisibles:
        limites_generales.append(f"{len(inv.illisibles)} fichiers non lus (liens symboliques ou droits)")

    # 2. Scanners
    modules = {axe: charger_axe(axe) for axe in axes}
    bilans: dict[str, BilanAxe] = {}
    candidats: list[Candidat] = []
    for axe in axes:
        c, b = scanner(axe, modules[axe], inv)
        bilans[axe] = b
        candidats += c
        etat = f"{len(c)} candidats" if b.disponible else "module indisponible"
        print(f"[2/6] Scanner {axe} : {etat}")

    # 3. Juge
    certains = [c for c in candidats if c.certain]
    a_juger = [c for c in candidats if not c.certain]
    constats: list[Constat] = [juge.constat_depuis_candidat(c) for c in certains]
    if cfg.backend == "aucun":
        print(f"[3/6] Juge : désactivé (AUDIT_LLM=aucun), {len(a_juger)} candidats rapportés tels quels")
        constats += [juge.constat_depuis_candidat(c) for c in a_juger]
        limites_generales.append("aucun modèle configuré : les candidats n'ont pas été jugés (faux positifs possibles)")
    else:
        print(f"[3/6] Juge ({cfg.description}) : {len(a_juger)} candidats à juger")
        consignes = {axe: getattr(m, "CONSIGNE_JUGE", "") for axe, m in modules.items() if m is not None}
        constats += juge.juger(a_juger, inv, consignes, paralleles)

    # 4. Enquêteur
    if avec_enqueteur:
        if cfg.backend == "aucun":
            print("[4/6] Enquêteur : impossible sans modèle (AUDIT_LLM=aucun)")
            limites_generales.append("enquêteur demandé mais aucun modèle configuré")
        else:
            if not cfg.fort:
                print(f"[4/6] Enquêteur : attention, {cfg.description} est un petit modèle, résultats limités")
            proposes: list[Constat] = []
            for axe in axes:
                # Un enquêteur par axe, ou un par sous-agent si le module déclare ENQUETEURS.
                for nom, consigne, cible in enqueteur.sous_enqueteurs(modules[axe]):
                    proposes += enqueteur.enqueter(axe, inv, consigne, constats + proposes, cible, sous_agent=nom)
            # 5a. Vérification anti-hallucination
            gardes = verification.verifier_enqueteur(proposes, constats, inv)
            print(f"[4/6] Enquêteur : {len(proposes)} constats proposés, {len(gardes)} vérifiés et gardés")
            constats += gardes
    elif auto:
        print(f"[4/6] Enquêteur : désactivé avec {cfg.description} (petit modèle ou aucun) ; --enqueteur pour le forcer")
    else:
        print("[4/6] Enquêteur : désactivé (--sans-enqueteur)")

    # 5. Regroupement
    constats = verification.regrouper(constats)
    print(f"[5/6] Vérification et regroupement : {len(constats)} constats")

    # 6. Rapport : l'agent rédacteur écrit la synthèse et l'ordre des priorités, le code le reste
    constats = rapport.numeroter(constats)
    redaction = redacteur.rediger(constats)
    if cfg.backend != "aucun":
        etat = "synthèse et priorités rédigées" if redaction else "échec, synthèse calculée par le code"
        print(f"[6/6] Rédacteur ({cfg.description}) : {etat}")
    bilan = Bilan(
        depot=inv.nom, modele=cfg.description, axes=bilans, compteurs=dict(trace().compteurs),
        inventaire=inv.resume(), enqueteur=avec_enqueteur, duree=time.monotonic() - debut,
        limites_generales=limites_generales, redaction=redaction,
    )
    chemin = rapport.ecrire(constats, bilan, dossier)
    trace().evenement("fin", constats=len(constats), duree=round(bilan.duree, 1), compteurs=bilan.compteurs)
    print(f"[6/6] Rapport : {chemin}")
    return chemin
