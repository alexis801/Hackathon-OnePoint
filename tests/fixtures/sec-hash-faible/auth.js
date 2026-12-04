const crypto = require("crypto");

function inscrire(req, res) {
  const empreinte = crypto.createHash("md5").update(req.body.password).digest("hex");
  db.save({ login: req.body.login, password: empreinte });
}

function connecter(req, res) {
  const user = db.find(req.body.login);
  if (user.password === req.body.password) {
    res.send("ok");
  }
}
