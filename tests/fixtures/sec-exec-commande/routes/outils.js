// Outils d'administration (fixture sec.exec-commande) : POSITIF doit être signalé, SAIN jamais.
const { exec, execSync, spawn, execFile } = require("child_process");
const cp = require("child_process");

function archiver(dossier) {
  return execSync(`tar czf /tmp/archive.tgz ${dossier}`); // POSITIF majeure : template
}

function lister(dossier) {
  return spawn("ls " + dossier, { shell: true }); // POSITIF majeure : shell: true
}

function lancer(programme) {
  return execFile(programme, ["--version"]); // POSITIF majeure : programme variable
}

function sansShell(dossier) {
  return spawn("ls", ["-la", dossier]); // SAIN : tableau d'arguments, sans shell
}

function version() {
  return execSync("git rev-parse HEAD").toString(); // SAIN : littéral
}

function extraire(texte) {
  const motif = /id=(\d+)/;
  const a = motif.exec(texte); // SAIN : méthode de RegExp
  return a || /nom=(\w+)/.exec(texte); // SAIN : RegExp littérale
}

function calculer(expression) {
  return eval(expression); // POSITIF majeure : eval
}

function fabriquer(corps) {
  return new Function("a", corps); // POSITIF majeure : new Function
}

const constante = new Function("return 42"); // SAIN : corps littéral
const message = "ne jamais appeler exec(cmd) ni eval(code)"; // SAIN : dans une chaîne
// exec(commande) : SAIN, commentaire

module.exports = function routes(router, db) {
  router.get("/ping", (req, res) => {
    const hote = req.query.hote;
    cp.exec("ping -c 1 " + hote, (err, sortie) => res.send(sortie)); // POSITIF critique
  });
  router.get("/journal", (req, res) => {
    db.exec("DELETE FROM journal WHERE ancien = 1"); // SAIN : base de données
    exec(`tail -n ${req.query.n} app.log`, (e, s) => res.send(s)); // POSITIF critique
  });
};
