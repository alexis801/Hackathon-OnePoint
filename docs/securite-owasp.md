# Axe sécurité · correspondance OWASP et CWE

Pour chaque règle de `auditeur/axes/securite.py`, la catégorie de l'[OWASP Top 10 2021](https://owasp.org/Top10/) et la faiblesse [CWE](https://cwe.mitre.org/) visées. Le champ `reference` des candidats reprend ces codes. Le détail de chaque règle (motifs, sévérité, faux positifs, limites) est dans [`securite.md`](securite.md) §6 et §7.

| Règle | OWASP Top 10 2021 | CWE |
| --- | --- | --- |
| `sec.fichier-sensible` | A02 Défaillances cryptographiques, A05 Mauvaise configuration de sécurité | CWE-540 Informations sensibles dans le code source |
| `sec.env-hors-gitignore` | A05 Mauvaise configuration de sécurité | CWE-538 Informations sensibles dans un fichier accessible |
| `sec.secret-en-dur` | A02 Défaillances cryptographiques, A07 Identification et authentification de mauvaise qualité | CWE-798 Identifiants en dur |
| `sec.sql-concat` | A03 Injection | CWE-89 Injection SQL |
| `sec.xss` | A03 Injection | CWE-79 Cross-site scripting |
| `sec.exec-commande` | A03 Injection | CWE-78 Injection de commande système ; CWE-95 Injection de code évalué (`eval`, `new Function`, `exec` Python) |
| `sec.chemin-entree` | A01 Contrôle d'accès défaillant | CWE-22 Parcours de chemin (path traversal) |
| `sec.cors-ouvert` | A05 Mauvaise configuration de sécurité | CWE-942 Politique cross-domain permissive |
| `sec.cookie-sans-httponly` | A05 Mauvaise configuration de sécurité, A07 Identification et authentification de mauvaise qualité | CWE-1004 Cookie sensible sans HttpOnly ; CWE-614 Cookie sensible sans Secure |
| `sec.docker-root` | A05 Mauvaise configuration de sécurité | CWE-250 Exécution avec des privilèges inutiles |
| `sec.debug-actif` | A05 Mauvaise configuration de sécurité | CWE-489 Code de débogage actif |

Remarques :

- Le Top 10 2021 classe le XSS dans A03 Injection (ce n'est plus une catégorie à part comme en 2017).
- Les CWE de `sec.fichier-sensible` et `sec.env-hors-gitignore` ne figurent pas dans le champ `reference` des candidats (seulement la catégorie OWASP) ; ils sont donnés ici pour orienter la correction.
- Une nouvelle règle ajoute ici sa ligne en même temps que sa fiche dans `securite.md`.
