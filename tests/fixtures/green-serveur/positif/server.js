const express = require("express");

const app = express();

app.use(express.static("public"));

app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

app.listen(3000);
