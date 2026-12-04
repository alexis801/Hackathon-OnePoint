// Fixture de test : code envoyé au navigateur, valeur factice.
const STRIPE_SECRET_KEY = "factice-front-cle-31";
fetch("/api/paiement", { headers: { Authorization: STRIPE_SECRET_KEY } });
