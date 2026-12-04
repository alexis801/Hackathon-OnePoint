"""Mini-application Flask piégée pour sec.sql-concat (jamais exécutée).

Select the rows from the table where the id is given (docstring : cas sain).
"""
import sqlite3

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("app.db")


def archiver(table, jours):
    db.execute("DELETE FROM {} WHERE age > {}".format(table, jours))
    db.execute("UPDATE " + table + " SET archive = 1")


@app.route("/user")
def user():
    uid = request.args.get("id")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return cur.fetchall()


@app.route("/user/nom")
def par_nom():
    nom = request.args["nom"]
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE nom = '%s'" % nom)
    cur.execute("SELECT * FROM users WHERE nom = %s", (nom,))
    cur.execute("SELECT * FROM users WHERE nom = :nom", {"nom": nom})
    # cur.execute(f"SELECT * FROM users WHERE nom = '{nom}'")
    return cur.fetchall()
