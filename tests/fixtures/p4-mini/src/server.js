const express = require("express");
const app = express();
const API_KEY = "hk_live_0123456789abcdef";

app.get("/user", (req, res) => {
  const sql = "SELECT * FROM users WHERE id = " + req.query.id;
  db.query(sql, (err, rows) => res.json(rows));
});

app.listen(3000);
