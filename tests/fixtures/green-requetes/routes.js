const db = require("./db");

function listerUtilisateurs() {
  return db.query("SELECT * FROM utilisateurs");
}

function dernierTrajets() {
  return db.query("SELECT * FROM trajets ORDER BY date DESC LIMIT 10");
}

function reservations(trajets) {
  trajets.forEach((t) => {
    db.query("SELECT id, place FROM reservations WHERE trajet_id = ?", [t.id]);
  });
}

module.exports = { listerUtilisateurs, dernierTrajets, reservations };
