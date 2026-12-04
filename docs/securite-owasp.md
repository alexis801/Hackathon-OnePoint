# Axe sécurité · correspondance OWASP et CWE

Pour chaque règle de `auditor/axes/securite.py`, la catégorie de l'[OWASP Top 10 2021](https://owasp.org/Top10/), la faiblesse [CWE](https://cwe.mitre.org/) visées et la fiche de l'[OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) qui décrit la correction. Le champ `reference` des candidats reprend ces codes. Le détail de chaque règle (motifs, sévérité, faux positifs, limites) est dans [`securite.md`](securite.md) §6 et §7.

| Règle | OWASP Top 10 2021 | CWE | OWASP Cheat Sheet |
| --- | --- | --- | --- |
| `sec.fichier-sensible` | A02 Défaillances cryptographiques, A05 Mauvaise configuration de sécurité | CWE-540 Informations sensibles dans le code source | Secrets Management Cheat Sheet |
| `sec.env-hors-gitignore` | A05 Mauvaise configuration de sécurité | CWE-538 Informations sensibles dans un fichier accessible | Secrets Management Cheat Sheet |
| `sec.secret-en-dur` | A02 Défaillances cryptographiques, A07 Identification et authentification de mauvaise qualité | CWE-798 Identifiants en dur | Secrets Management Cheat Sheet |
| `sec.sql-concat` | A03 Injection | CWE-89 Injection SQL | SQL Injection Prevention Cheat Sheet |
| `sec.xss` | A03 Injection | CWE-79 Cross-site scripting | Cross Site Scripting Prevention Cheat Sheet |
| `sec.exec-commande` | A03 Injection | CWE-78 Injection de commande système ; CWE-95 Injection de code évalué (`eval`, `new Function`, `exec` Python) | OS Command Injection Defense Cheat Sheet |
| `sec.chemin-entree` | A01 Contrôle d'accès défaillant | CWE-22 Parcours de chemin (path traversal) | Input Validation Cheat Sheet |
| `sec.cors-ouvert` | A05 Mauvaise configuration de sécurité | CWE-942 Politique cross-domain permissive | HTML5 Security Cheat Sheet |
| `sec.cookie-sans-httponly` | A05 Mauvaise configuration de sécurité, A07 Identification et authentification de mauvaise qualité | CWE-1004 Cookie sensible sans HttpOnly ; CWE-614 Cookie sensible sans Secure | Session Management Cheat Sheet |
| `sec.docker-root` | A05 Mauvaise configuration de sécurité | CWE-250 Exécution avec des privilèges inutiles | Docker Security Cheat Sheet |
| `sec.debug-actif` | A05 Mauvaise configuration de sécurité | CWE-489 Code de débogage actif | Error Handling Cheat Sheet |
| `sec.hash-faible` | A02 Défaillances cryptographiques | CWE-328 Empreinte faible ; CWE-916 Empreinte de mot de passe trop rapide ; CWE-256 Mot de passe stocké en clair (comparaison en clair) | Password Storage Cheat Sheet |
| `sec.dependance-vulnerable` | A06 Composants vulnérables et obsolètes | CWE-1395 Dépendance à un composant tiers vulnérable | Vulnerable Dependency Management Cheat Sheet |
| `sec.dependance-abandonnee` | A06 Composants vulnérables et obsolètes | CWE-1104 Composant tiers non maintenu | Vulnerable Dependency Management Cheat Sheet |
| `sec.version-non-figee` | A06 Composants vulnérables et obsolètes, A08 Manque d'intégrité des données et du logiciel | — (pas de CWE dédié) | Vulnerable Dependency Management Cheat Sheet |

Remarques :

- Le Top 10 2021 classe le XSS dans A03 Injection (ce n'est plus une catégorie à part comme en 2017).
- Les CWE de `sec.fichier-sensible`, `sec.env-hors-gitignore`, `sec.dependance-abandonnee` et `sec.version-non-figee` ne figurent pas dans le champ `reference` des candidats (seulement la catégorie OWASP) ; ils sont donnés ici pour orienter la correction. `sec.dependance-vulnerable` cite dans `reference` la CVE de sa table ou l'identifiant GHSA donné par `npm audit`.
- L'agent conformité (`agents/security/`) reprend cette table dans `agents/security/agent/referentiels.py` (`CORRESPONDANCES`), avec les libellés officiels anglais (`"A02:2021 Cryptographic Failures"`) : quand une ligne cite deux catégories ou deux CWE, il retient la première et cite l'autre dans `justification`. `tests/test_agent_security.py` vérifie que le code et ce tableau listent les mêmes règles, avec la même première catégorie, la même première CWE et la même fiche.
- `sec.cors-ouvert` renvoie à la section *Cross Origin Resource Sharing* de la HTML5 Security Cheat Sheet (pas de fiche CORS dédiée) ; `sec.chemin-entree` à l'Input Validation Cheat Sheet (pas de fiche path traversal dédiée).
- Une nouvelle règle ajoute ici sa ligne en même temps que sa fiche dans `securite.md`, et son entrée dans `CORRESPONDANCES`.
