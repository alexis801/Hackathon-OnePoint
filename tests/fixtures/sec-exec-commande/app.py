"""Outils système (fixture sec.exec-commande). Ne pas faire : eval(entree) ni os.system(cmd)."""
import ast
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


def aide():
    """
    Exemple à ne pas suivre : os.system(commande)
    """


def nettoyer_ecran():
    os.system("clear")  # SAIN : littéral


def compresser(dossier):
    os.system("tar czf /tmp/a.tgz " + dossier)  # POSITIF majeure


def lister(dossier):
    return subprocess.run(["ls", "-la", dossier], check=True)  # SAIN : liste sans shell


def lister_shell(dossier):
    return subprocess.run(f"ls -la {dossier}", shell=True)  # POSITIF majeure


def date():
    return subprocess.check_output("date", shell=True)  # SAIN : littéral


def evaluer(modele):
    modele.eval()  # SAIN : PyTorch
    return ast.literal_eval("[1, 2]")  # SAIN : literal_eval


@app.route("/calcul")
def calcul():
    expression = request.args.get("expr")
    return str(eval(expression))  # POSITIF critique


@app.route("/fichier")
def fichier():
    nom = request.args["nom"]
    return os.popen("cat " + nom).read()  # POSITIF critique
