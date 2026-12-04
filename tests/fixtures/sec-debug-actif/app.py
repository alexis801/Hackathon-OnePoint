from flask import Flask
app = Flask(__name__)
app.debug = True

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
    app.run(debug=False)
DEBUG = True
