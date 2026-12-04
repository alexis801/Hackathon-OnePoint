import hashlib


def somme_fichier(donnees):
    return hashlib.md5(donnees).hexdigest()
