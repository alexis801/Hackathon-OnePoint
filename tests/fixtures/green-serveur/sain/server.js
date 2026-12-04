const express = require("express");
const compression = require("compression");

const app = express();
app.use(compression());
app.use(express.static("public", { maxAge: "7d" }));

app.get("/compte", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({ ok: true });
});

app.listen(3000);
