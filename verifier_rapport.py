#!/usr/bin/env python3
"""Vérifie qu'un rapport ne cite que des fichiers et des lignes qui existent vraiment.

    python verifier_rapport.py <chemin-du-depot-audite>             # 3 constats au hasard, affichés en détail
    python verifier_rapport.py <chemin-du-depot-audite> -n 5 --graine 1
    python verifier_rapport.py <chemin-du-depot-audite> --tous      # contrôle automatique de tous les constats

Pour chaque constat tiré : la ligne réelle du dépôt (±2 lignes) à côté de la preuve du rapport.
Il reste à lire et à juger si le problème est réel (check-list /rendu-hackathon). Les secrets sont masqués.
Code de sortie 1 si un emplacement est introuvable.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path.insert(0, str(RACINE))

from auditeur.inventaire import Inventaire  # noqa: E402
from auditeur.masquage import masquer  # noqa: E402
from auditeur.verification import normaliser  # noqa: E402

OK, KO, ATTENTION = "✅", "❌", "⚠️ "


def _chemin_valide(fichier: str, inv: Inventaire) -> bool:
    """Chemin relatif qui reste dans le dépôt audité (pas de chemin absolu ni de "..")."""
    if not fichier or Path(fichier).is_absolute() or ".." in Path(fichier).parts:
        return False
    chemin = inv._chemin_sur(fichier)
    return chemin is not None and chemin.exists()


def _extrait_pour(lieu: str, preuve: str, nb_emplacements: int) -> str | None:
    """L'extrait de la preuve qui concerne cet emplacement, ou None s'il n'y en a pas."""
    lignes = [l for l in preuve.splitlines() if l.strip()]
    for l in lignes:
        if l.startswith(f"{lieu} : "):
            return l.split(" : ", 1)[1]
    if nb_emplacements == 1 and lignes:
        return lignes[0]
    return None


def _correspond(extrait: str, reelle: str) -> bool:
    """Mêmes garde-fous que verification.localiser() : pas de correspondance sur un texte trivial."""
    ext, vraie = normaliser(extrait), normaliser(reelle)
    if len(ext) < 4 or not vraie:
        return False
    return ext in vraie or (len(vraie) >= 8 and vraie in ext)


def controler(constat: dict, inv: Inventaire) -> list[tuple[str, str, dict]]:
    """Un (statut, message, emplacement) par emplacement du constat."""
    resultats = []
    preuve = constat.get("preuve", "") or ""
    nb = len(constat["emplacements"])
    for e in constat["emplacements"]:
        fichier, ligne = e["fichier"], e.get("ligne")
        if not (fichier in inv.fichiers or fichier in inv.assets or _chemin_valide(fichier, inv)):
            resultats.append((KO, "fichier introuvable (ou hors du dépôt)", e))
            continue
        if ligne is None:
            resultats.append((OK, "fichier entier", e))
            continue
        lignes = inv.lignes(fichier)
        if not 1 <= ligne <= len(lignes):
            resultats.append((KO, f"ligne {ligne} hors du fichier ({len(lignes)} lignes)", e))
            continue
        lieu = f"{fichier}:{ligne}"
        extrait = _extrait_pour(lieu, preuve, nb)
        if extrait is None:
            resultats.append((ATTENTION, "ligne présente, mais aucune preuve propre à cet emplacement (à relire)", e))
        elif _correspond(extrait, masquer(lignes[ligne - 1])):
            resultats.append((OK, "ligne présente, preuve conforme", e))
        else:
            resultats.append((ATTENTION, "la preuve ne correspond pas à la ligne : mesure ou extrait à relire", e))
    return resultats


def afficher(constat: dict, inv: Inventaire) -> None:
    print("=" * 78)
    print(f"{constat['id']} · {masquer(constat['titre'])} · {constat['severite']}  "
          f"[{constat['jugement']}, {constat['source']}]")
    print(f"Problème   : {masquer(constat['probleme'])}")
    print(f"Correction : {masquer(constat['correction'])}")
    print("Preuve du rapport :")
    for l in masquer(constat["preuve"]).splitlines()[:6]:
        print(f"    {l}")
    for statut, message, e in controler(constat, inv)[:3]:
        lieu = f"{e['fichier']}:{e['ligne']}" if e.get("ligne") else e["fichier"]
        print(f"\n{statut} {lieu} : {message}")
        if e.get("ligne") and statut != KO and e["fichier"] in inv.fichiers:
            print(masquer(inv.contexte(e["fichier"], e["ligne"], rayon=2)))
    if len(constat["emplacements"]) > 3:
        print(f"\n… + {len(constat['emplacements']) - 3} autres emplacements")
    print()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Vérifie les emplacements cités par un rapport d'audit.")
    p.add_argument("depot", help="chemin du dépôt audité")
    p.add_argument("--rapport", help="dossier du rapport (défaut : rapports/<nom-du-depot>)")
    p.add_argument("-n", type=int, default=3, help="nombre de constats tirés au hasard (défaut : 3)")
    p.add_argument("--graine", type=int, help="graine du tirage, pour le refaire à l'identique")
    p.add_argument("--tous", action="store_true", help="contrôle automatique de tous les constats, sans détail")
    args = p.parse_args(argv)

    inv = Inventaire.depuis(args.depot)
    dossier = Path(args.rapport) if args.rapport else RACINE / "rapports" / inv.nom
    fichier = dossier / "constats.json"
    if not fichier.is_file():
        p.error(f"introuvable : {fichier} (lancer d'abord audit.py)")
    constats = json.loads(fichier.read_text(encoding="utf-8"))
    if not constats:
        print("Aucun constat dans ce rapport.")
        return 0

    if args.tous:
        bilan = {OK: 0, ATTENTION: 0, KO: 0}
        for c in constats:
            for statut, message, e in controler(c, inv):
                bilan[statut] += 1
                if statut != OK:
                    lieu = f"{e['fichier']}:{e['ligne']}" if e.get("ligne") else e["fichier"]
                    print(f"{statut} {c['id']} {lieu} : {message}")
        print(f"\n{len(constats)} constats, emplacements : {bilan[OK]} {OK}  {bilan[ATTENTION]} {ATTENTION} {bilan[KO]} {KO}")
        return 1 if bilan[KO] else 0

    tirage = random.Random(args.graine).sample(constats, min(args.n, len(constats)))
    for c in tirage:
        afficher(c, inv)
    ko = sum(1 for c in tirage for s, _, _ in controler(c, inv) if s == KO)
    print(f"{len(tirage)} constats tirés sur {len(constats)}. Emplacements introuvables : {ko}.")
    print("À toi de juger : le problème est-il réel, la sévérité juste, la correction utile ?")
    return 1 if ko else 0


if __name__ == "__main__":
    sys.exit(main())
