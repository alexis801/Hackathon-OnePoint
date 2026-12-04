// Mini-dépôt piégé pour sec.sql-concat (valeurs factices, jamais exécuté).
const express = require("express");
const db = require("../db");
const router = express.Router();

// Positif majeure : aucune entrée utilisateur dans les 10 lignes précédentes.
function supprimerUtilisateur(id) {
  return db.query("DELETE FROM users WHERE id = " + id);
}

function rapportParStatut(statut) {
  return db.query(`
    SELECT * FROM commandes
    WHERE statut = '${statut}'
  `);
}

// Positif critique : concaténation avec req.params.id.
router.get("/users/:id", (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.params.id, (err, rows) => res.json(rows));
});

// Positif critique : template literal, variable lue dans req.query.
router.get("/search", (req, res) => {
  const nom = req.query.nom;
  db.query(`SELECT id, nom FROM users WHERE nom LIKE '%${nom}%'`, (err, rows) => res.json(rows));
});

// Positif critique : concaténation sur deux lignes.
router.post("/login", (req, res) => {
  const q = "SELECT * FROM users WHERE email = '" +
    req.body.email + "'";
  db.query(q, (err, rows) => res.json(rows));
});

// Sain : requêtes paramétrées (?, $1).
router.get("/users/:id/orders", (req, res) => {
  db.query("SELECT * FROM orders WHERE user_id = ?", [req.params.id], (err, rows) => res.json(rows));
  pool.query("SELECT * FROM orders WHERE user_id = $1", [req.params.id]);
});

// Sain : concaténation de deux littéraux, template literal sans ${}.
const ACTIFS = "SELECT id, nom FROM users " + "WHERE actif = 1";
const TOUS = `SELECT * FROM users`;

// Sain : template tagué sql, paramétré par la bibliothèque.
router.delete("/users/:id", async (req, res) => {
  await pool.query(sql`DELETE FROM users WHERE id = ${req.params.id}`);
  res.sendStatus(204);
});

// Sain : requête dans un commentaire.
// db.query("SELECT * FROM users WHERE id = " + req.params.id);
/* db.query(`SELECT * FROM users WHERE id = ${req.params.id}`); */

// Sain : la variable reçoit un littéral (construction progressive).
let filtre = "SELECT * FROM users";
filtre = filtre + " WHERE actif = 1";
filtre += " AND role = 'admin'";

module.exports = router;
