// Polling : rafraîchit les trajets toutes les 5 secondes.
const INTERVALLE = 5000;

function chargerTrajets() {
  return fetch("/api/trajets").then((r) => r.json());
}

setInterval(chargerTrajets, INTERVALLE);

// Faux positif : horloge sans requête réseau.
setInterval(() => {
  document.getElementById("heure").textContent = new Date().toLocaleTimeString();
}, 1000);

// Requête à chaque frappe, sans debounce.
const recherche = document.getElementById("recherche");
recherche.addEventListener("input", (e) => {
  fetch("/api/villes?q=" + e.target.value);
});

// Faux positif : saisie temporisée.
let minuteur;
const filtre = document.getElementById("filtre");
filtre.addEventListener("keyup", (e) => {
  clearTimeout(minuteur);
  minuteur = setTimeout(() => fetch("/api/filtre?q=" + e.target.value), 300);
});

// N+1 : une requête par conducteur.
async function chargerConducteurs(ids) {
  const conducteurs = [];
  for (const id of ids) {
    const r = await fetch("/api/conducteurs/" + id);
    conducteurs.push(await r.json());
  }
  return conducteurs;
}

// Faux positif : boucle sans requête.
const doubles = [1, 2, 3].map((n) => n * 2);
