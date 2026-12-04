// Défilement infini : charge la page suivante quand on atteint le bas.
let page = 1;
const sentinelle = document.getElementById("fin");
const observateur = new IntersectionObserver((entrees) => {
  if (entrees[0].isIntersecting) {
    page++;
    fetch("/api/fil?page=" + page).then((r) => r.json()).then(afficher);
  }
});
observateur.observe(sentinelle);

// Faux positif : lazy loading d'images, sans requête.
const images = new IntersectionObserver((entrees) => {
  entrees.forEach((e) => { e.target.src = e.target.dataset.src; });
});

// Écouteur coûteux sans throttle.
window.addEventListener("scroll", () => {
  const hauteur = document.documentElement.scrollHeight;
  document.querySelectorAll(".carte").forEach((c) => c.classList.toggle("visible", c.offsetTop < window.scrollY + hauteur));
});

// Suivi de position continu dès le chargement.
navigator.geolocation.watchPosition((p) => console.log(p.coords));

// Faux positif : notification demandée sur clic.
document.getElementById("alertes").addEventListener("click", () => {
  Notification.requestPermission();
});

// Carrousel lu automatiquement.
new Swiper(".carrousel", { autoplay: true });
