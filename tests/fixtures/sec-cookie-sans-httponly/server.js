const express = require("express");
const session = require("express-session");
const app = express();

app.post("/login", (req, res) => {
  res.cookie("sid", creerSession(req.body.login));
  res.cookie("theme", req.body.theme, { maxAge: 3600 });
  res.cookie("auth_token", jeton, {
    secure: true,
    sameSite: "lax",
  });
  res.cookie("sid", jeton, { httpOnly: true, secure: true, sameSite: "lax" });
  res.cookie("langue", "fr", {
    httpOnly: true,
    maxAge: 3600,
  });
});

app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: { httpOnly: false, secure: false },
}));
