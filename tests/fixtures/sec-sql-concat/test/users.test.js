// Fichier de test du dépôt audité : sévérité plafonnée à majeure.
const req = { query: { id: "1" } };
db.query("SELECT * FROM users WHERE id = " + req.query.id);
