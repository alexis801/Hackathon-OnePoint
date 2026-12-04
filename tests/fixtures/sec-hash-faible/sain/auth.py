from argon2 import PasswordHasher
from werkzeug.security import check_password_hash


def verifier(user, request):
    return check_password_hash(user.password_hash, request.form["password"])


def hacher(password):
    return PasswordHasher().hash(password)
