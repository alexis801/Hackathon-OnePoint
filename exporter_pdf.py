#!/usr/bin/env python3
"""Exporte les rapports d'audit en PDF mis en page (A4), à côté de chaque RAPPORT.md.

    python exporter_pdf.py                       # tous les rapports de rapports/
    python exporter_pdf.py rapports/audit-finale # un seul

Le Markdown du rapport (format fixe produit par auditor/rapport.py) est converti en HTML par un petit
convertisseur intégré, mis en forme en CSS, puis imprimé en PDF par un Chromium sans interface
(Chrome, Chromium ou le Chromium de Playwright, détecté automatiquement ; CHROME=/chemin pour forcer).
Bibliothèque standard uniquement.
"""

from __future__ import annotations

import glob
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent

CSS = """
@page { size: A4; margin: 16mm 15mm 18mm 15mm; }
* { box-sizing: border-box; }
body { font: 10pt/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: #1f2933; margin: 0; }
.couverture { background: linear-gradient(135deg, #102a43 0%, #243b53 60%, #334e68 100%); color: #fff;
  border-radius: 10px; padding: 26px 28px 22px; margin-bottom: 18px; }
.couverture .sur { text-transform: uppercase; letter-spacing: .14em; font-size: 8pt; color: #9fb3c8; }
.couverture h1 { font-size: 24pt; margin: 4px 0 6px; font-weight: 700; color: #fff; border: 0; }
.couverture .meta { font-size: 8.5pt; color: #d9e2ec; }
.tuiles { display: flex; gap: 10px; margin-top: 16px; }
.tuile { flex: 1; border-radius: 8px; padding: 10px 12px; background: rgba(255,255,255,.08); }
.tuile b { display: block; font-size: 20pt; line-height: 1.1; }
.tuile span { font-size: 8pt; text-transform: uppercase; letter-spacing: .08em; color: #d9e2ec; }
.tuile.critique b { color: #ff8a80; } .tuile.majeure b { color: #ffcc80; } .tuile.mineure b { color: #b3d4fc; }
h1 { font-size: 17pt; } h2 { font-size: 14pt; color: #102a43; margin: 22px 0 8px; padding-bottom: 4px;
  border-bottom: 2px solid #d9e2ec; break-after: avoid; }
h2.axe { break-before: page; border-bottom-width: 3px; }
h2.axe-accessibilite { border-color: #7c5cff; } h2.axe-securite { border-color: #e12d39; }
h2.axe-greenit { border-color: #2f9e44; }
h3 { font-size: 10.5pt; margin: 0 0 6px; color: #102a43; }
.constat { border: 1px solid #e4e7eb; border-left: 5px solid #9aa5b1; border-radius: 6px; padding: 10px 12px;
  margin: 0 0 10px; break-inside: avoid; background: #fff; }
.constat.critique { border-left-color: #e12d39; } .constat.majeure { border-left-color: #f0b429; }
.constat.mineure { border-left-color: #62b0e8; }
.badge { display: inline-block; font-size: 7.5pt; font-weight: 700; text-transform: uppercase; letter-spacing: .06em;
  border-radius: 10px; padding: 1px 8px; margin-left: 6px; vertical-align: 1px; }
.badge.critique { background: #ffe3e3; color: #a61b1b; } .badge.majeure { background: #fff3c4; color: #8d6708; }
.badge.mineure { background: #dceefb; color: #0b4f8a; }
.id { font-family: "SF Mono", Menlo, Consolas, monospace; color: #627d98; font-weight: 600; margin-right: 4px; }
p { margin: 4px 0 6px; }
code { font: 8.5pt "SF Mono", Menlo, Consolas, monospace; background: #f0f4f8; padding: 0 3px; border-radius: 3px; }
pre { background: #102a43; color: #f0f4f8; border-radius: 6px; padding: 8px 10px; font: 8pt/1.45 "SF Mono", Menlo,
  Consolas, monospace; white-space: pre-wrap; word-break: break-all; margin: 4px 0 6px; }
pre code { background: none; color: inherit; padding: 0; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 12px; font-size: 9pt; break-inside: avoid; }
th { background: #f0f4f8; text-align: left; } th, td { border: 1px solid #d9e2ec; padding: 4px 8px; }
td:not(:first-child), th:not(:first-child) { text-align: right; }
table.large td, table.large th { text-align: left; }
blockquote { margin: 8px 0; padding: 10px 14px; background: #f0f4f8; border-left: 4px solid #334e68;
  border-radius: 0 6px 6px 0; }
ol, ul { padding-left: 20px; margin: 4px 0 8px; } li { margin: 2px 0; }
sub { font-size: 7.5pt; color: #627d98; vertical-align: baseline; }
a { color: #0b69a3; text-decoration: none; }
"""

SEVERITES = ("critique", "majeure", "mineure")


# --- Markdown (sous-ensemble produit par auditor/rapport.py) → HTML ----------------


def _en_ligne(texte: str) -> str:
    """Gras, code, liens et <sub> ; tout le reste est échappé."""
    m = re.fullmatch(r"<sub>(.*)</sub>", texte.strip())
    if m:
        return f"<sub>{_en_ligne(m.group(1))}</sub>"
    morceaux = re.split(r"(`[^`]+`)", texte)
    sortie = []
    for m in morceaux:
        if m.startswith("`") and m.endswith("`") and len(m) > 1:
            sortie.append(f"<code>{html.escape(m[1:-1])}</code>")
            continue
        t = html.escape(m, quote=False)
        t = re.sub(r"&lt;sub&gt;(.*?)&lt;/sub&gt;", r"<sub>\1</sub>", t)
        t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"\[([^\]]+)\]\((#[^)\s]*)\)", r'<a href="\2">\1</a>', t)
        t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", r"\1", t)  # liens externes : texte seul
        sortie.append(t)
    return "".join(sortie)


def _ancre(titre: str) -> str:
    garde = "".join(ch for ch in titre.lower() if ch.isalnum() or ch in " -_")
    return garde.replace(" ", "-")


def markdown_en_html(md: str) -> str:
    lignes = md.splitlines()
    out: list[str] = []
    i = 0
    dans_constat = False
    axes = {"Accessibilité": "accessibilite", "Sécurité": "securite", "Green IT": "greenit"}

    def fermer_constat():
        nonlocal dans_constat
        if dans_constat:
            out.append("</div>")
            dans_constat = False

    while i < len(lignes):
        l = lignes[i]
        if l.startswith("```"):
            barriere = re.match(r"`+", l).group(0)
            bloc = []
            i += 1
            while i < len(lignes) and not lignes[i].startswith(barriere):
                bloc.append(lignes[i])
                i += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(bloc))}</code></pre>")
        elif l.startswith("### "):
            fermer_constat()
            titre = l[4:]
            m = re.match(r"((?:A11Y|SEC|GREEN)-\d+) · (.+) · (critique|majeure|mineure)$", titre)
            if m:
                ident, nom, sev = m.groups()
                out.append(f'<div class="constat {sev}" id="{_ancre(titre)}"><h3><span class="id">{ident}</span>'
                           f'{_en_ligne(nom)}<span class="badge {sev}">{sev}</span></h3>')
                dans_constat = True
            else:
                out.append(f"<h3>{_en_ligne(titre)}</h3>")
        elif l.startswith("## "):
            fermer_constat()
            titre = l[3:]
            classe = f' class="axe axe-{axes[titre]}"' if titre in axes else ""
            out.append(f"<h2{classe}>{_en_ligne(titre)}</h2>")
        elif l.startswith("# "):
            pass  # remplacé par la couverture
        elif l.startswith("|"):
            tableau = []
            while i < len(lignes) and lignes[i].startswith("|"):
                tableau.append([c.strip() for c in lignes[i].strip().strip("|").split("|")])
                i += 1
            i -= 1
            entete, corps = tableau[0], [r for r in tableau[2:]]
            large = ' class="large"' if len(entete) == 3 and entete[0] == "Sévérité" else ""
            out.append(f"<table{large}><tr>" + "".join(f"<th>{_en_ligne(c)}</th>" for c in entete) + "</tr>")
            out += ["<tr>" + "".join(f"<td>{_en_ligne(c)}</td>" for c in r) + "</tr>" for r in corps]
            out.append("</table>")
        elif l.startswith(">"):
            bloc = []
            while i < len(lignes) and lignes[i].startswith(">"):
                bloc.append(lignes[i].lstrip(">").strip())
                i += 1
            i -= 1
            out.append("<blockquote>" + "<br>".join(_en_ligne(b) for b in bloc if b) + "</blockquote>")
        elif re.match(r"^(\d+\.|-) ", l):
            ordonnee = l[0].isdigit()
            items = []
            while i < len(lignes) and re.match(r"^(\d+\.|-) ", lignes[i]):
                items.append(re.sub(r"^(\d+\.|-) ", "", lignes[i]))
                i += 1
            i -= 1
            balise = "ol" if ordonnee else "ul"
            out.append(f"<{balise}>" + "".join(f"<li>{_en_ligne(x)}</li>" for x in items) + f"</{balise}>")
        elif l.strip():
            out.append(f"<p>{_en_ligne(l)}</p>")
        i += 1
    fermer_constat()
    return "\n".join(out)


def couverture(dossier: Path, md: str) -> str:
    constats = json.loads((dossier / "constats.json").read_text(encoding="utf-8")) if (dossier / "constats.json").is_file() else []
    nb = {s: sum(1 for c in constats if c["severite"] == s) for s in SEVERITES}
    date = re.search(r"\*\*Date\*\* : (.+)", md)
    modele = re.search(r"\*\*Modèle\*\* : `([^`]+)`", md)
    tuiles = f'<div class="tuile"><b>{len(constats)}</b><span>constats</span></div>' + "".join(
        f'<div class="tuile {s}"><b>{nb[s]}</b><span>{s}{"s" if nb[s] > 1 else ""}</span></div>' for s in SEVERITES)
    return (
        '<div class="couverture"><div class="sur">Rapport d\'audit · accessibilité · sécurité · green IT</div>'
        f"<h1>{html.escape(dossier.name)}</h1>"
        f'<div class="meta">{html.escape(date.group(1) if date else "")} · modèle '
        f'{html.escape(modele.group(1) if modele else "?")} · scanners déterministes, agents juges, enquêteurs et rédacteur'
        f'</div><div class="tuiles">{tuiles}</div></div>'
    )


def navigateur() -> str | None:
    candidats = [
        os.environ.get("CHROME", ""),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        shutil.which("google-chrome") or "", shutil.which("chromium") or "", shutil.which("chromium-browser") or "",
    ]
    candidats += sorted(glob.glob(os.path.expanduser(
        "~/Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell")))
    candidats += sorted(glob.glob(os.path.expanduser(
        "~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell")))
    return next((c for c in candidats if c and os.path.isfile(c) and os.access(c, os.X_OK)), None)


def exporter(dossier: Path, chrome: str) -> Path:
    md = (dossier / "RAPPORT.md").read_text(encoding="utf-8")
    page = (f'<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Audit · {html.escape(dossier.name)}'
            f"</title><style>{CSS}</style></head><body>{couverture(dossier, md)}{markdown_en_html(md)}</body></html>")
    sortie = dossier / "RAPPORT.pdf"
    with tempfile.TemporaryDirectory() as tmp:
        fichier = Path(tmp) / "rapport.html"
        fichier.write_text(page, encoding="utf-8")
        subprocess.run(
            [chrome, "--headless", "--disable-gpu", "--no-pdf-header-footer", "--no-sandbox",
             f"--print-to-pdf={sortie}", fichier.as_uri()],
            check=True, capture_output=True, timeout=120,
        )
    return sortie


def main(argv: list[str]) -> int:
    chrome = navigateur()
    if not chrome:
        print("Aucun Chrome/Chromium trouvé (CHROME=/chemin/vers/chrome pour l'indiquer).", file=sys.stderr)
        return 1
    dossiers = [Path(a) for a in argv] or sorted(p.parent for p in (RACINE / "rapports").glob("*/RAPPORT.md"))
    for d in dossiers:
        print(f"{exporter(d, chrome)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
