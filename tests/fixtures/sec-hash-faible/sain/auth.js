const bcrypt = require("bcrypt");

async function connecter(user, req) {
  const ok = await bcrypt.compare(req.body.password, user.password);
  if (req.body.password !== req.body.confirmPassword) {
    throw new Error("Les mots de passe diffèrent");
  }
  if (password === "") return false;
  return ok;
}
