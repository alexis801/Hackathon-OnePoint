const fs = require("fs");
const path = require("path");
const express = require("express");
const app = express();

app.get("/fichier", (req, res) => {
  fs.readFile(req.query.nom, "utf8", (err, data) => res.send(data));
});

app.get("/telecharger", (req, res) => {
  const nom = req.params.nom;
  res.download(path.join(__dirname, "uploads", nom));
});

app.get("/flux", (req, res) => {
  fs.createReadStream("./uploads/" + req.query.f).pipe(res);
});

// Cas sains
app.get("/sain1", (req, res) => {
  res.sendFile(path.basename(req.query.nom), { root: "public" });
});
app.get("/sain2", (req, res) => {
  res.sendFile(req.params.nom, { root: path.join(__dirname, "public") });
});
app.get("/sain3", (req, res) => {
  fs.readFile("./data/config.json", "utf8", () => {});
});
app.get("/sain4", (req, res) => {
  const nom = path.basename(req.query.nom);
  fs.readFileSync(path.join("uploads", nom));
});
