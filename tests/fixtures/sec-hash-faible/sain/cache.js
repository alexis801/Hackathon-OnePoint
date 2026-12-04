const crypto = require("crypto");
const fs = require("fs");

// Empreinte d'un fichier pour l'en-tête ETag : pas un mot de passe.
function etag(chemin) {
  const contenu = fs.readFileSync(chemin);
  return crypto.createHash("md5").update(contenu).digest("hex");
}

function cleCache(url) {
  return crypto.createHash("sha1").update(url).digest("hex");
}
