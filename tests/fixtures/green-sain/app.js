let minuteur;
document.getElementById("recherche").addEventListener("input", (e) => {
  clearTimeout(minuteur);
  minuteur = setTimeout(() => fetch("/api/recherche?q=" + e.target.value), 300);
});

document.getElementById("rafraichir").addEventListener("click", () => {
  fetch("/api/donnees").then((r) => r.json());
});
