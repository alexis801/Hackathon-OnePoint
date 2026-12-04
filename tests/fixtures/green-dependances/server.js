const express = require("express");
const moment = require("moment");

const app = express();

app.get("/date", (req, res) => {
  res.send(moment().format("DD/MM/YYYY"));
});

app.listen(3000);
