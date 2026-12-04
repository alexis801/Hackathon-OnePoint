var carte = L.map("carte").setView([48.11, -1.63], 15);

function reserver(id) {
  fetch("/api/reserver/" + id, { method: "POST" });
}

// Faux positif : la requête part au clic, pas pendant la boucle.
for (const bouton of document.querySelectorAll(".reserver")) {
  bouton.addEventListener("click", function () { reserver(bouton.dataset.id); });
}
