from flask import Flask, request, send_file, send_from_directory
app = Flask(__name__)

@app.route("/lire")
def lire():
    nom = request.args.get("nom")
    with open("/srv/data/" + nom) as f:
        return f.read()

@app.route("/telecharger")
def telecharger():
    return send_file(request.args["chemin"])

@app.route("/sain")
def sain():
    return send_from_directory("uploads", request.args.get("nom"))

def config():
    with open("config.json") as f:
        return f.read()
