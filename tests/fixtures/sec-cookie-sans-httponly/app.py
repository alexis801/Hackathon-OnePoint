from flask import Flask, make_response
app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = False

@app.route("/")
def index():
    rep = make_response("ok")
    rep.set_cookie("token", jeton)
    rep.set_cookie("token", jeton, httponly=True, secure=True)
    return rep
