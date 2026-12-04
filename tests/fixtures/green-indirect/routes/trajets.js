const axios = require("axios");
const db = require("../db");

async function geocoder(adresse) {
  const { data } = await axios.get("https://geo.example/api", { params: { q: adresse } });
  return data;
}

async function lister(req, res) {
  db.all("SELECT t.*, m.prenom FROM trajets t JOIN membres m ON m.id = t.conducteur_id ORDER BY t.date", async function (err, trajets) {
    for (const trajet of trajets) {
      trajet.position = await geocoder(trajet.depart);
    }
    res.json(trajets);
  });
}

function connexion(email, cb) {
  db.get("SELECT * FROM membres WHERE email = ?", [email], cb);
}

module.exports = { lister, connexion };
