import hashlib


def enregistrer(form):
    pwd = form["pwd"]
    return hashlib.sha1(pwd.encode()).hexdigest()


def verifier(row, request):
    return row["password"] == request.form["password"]
