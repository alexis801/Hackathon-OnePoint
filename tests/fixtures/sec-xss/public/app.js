// Page de recherche (fixture sec.xss) : chaque ligne marquée POSITIF doit être signalée, SAIN jamais.
const params = new URLSearchParams(location.search);
const terme = params.get("q");
const titre = document.getElementById("titre");
titre.innerHTML = "<h1>Résultats pour " + terme + "</h1>"; // POSITIF : concaténation
document.getElementById("vide").innerHTML = ""; // SAIN : chaîne vide
document.getElementById("aide").innerHTML = '<b>ok</b>'; // SAIN : littéral constant
document.getElementById("nom").textContent = terme; // SAIN : textContent
document.getElementById("nom2").innerText = terme; // SAIN : innerText
liste.innerHTML += `<li>${terme}</li>`; // POSITIF : template literal
carte.outerHTML = construireCarte(terme); // POSITIF : outerHTML
document.write("<p>" + terme + "</p>"); // POSITIF
document.write("<p>Chargement…</p>"); // SAIN : littéral
liste.insertAdjacentHTML("beforeend", "<li>" + terme + "</li>"); // POSITIF
liste.insertAdjacentHTML("beforeend", "<li>fixe</li>"); // SAIN : littéral
zone.innerHTML = DOMPurify.sanitize(html); // SAIN : assaini
zone.innerHTML = escape(terme); // SAIN : échappé
// zone.innerHTML = terme;
if (zone.innerHTML === "") zone.classList.add("vide"); // SAIN : comparaison
zone.innerHTML = `
  <p>Bonjour ${terme}</p>
`; // POSITIF ci-dessus : template sur plusieurs lignes
zone.innerHTML = `
  <p>Texte fixe</p>
`; // SAIN ci-dessus : template constant sur plusieurs lignes
