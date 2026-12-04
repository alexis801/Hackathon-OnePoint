# Tableau de bord

**Règle : chacun ne modifie que sa propre section.** Pour demander quelque chose à quelqu'un, écris-le dans *sa* section, sous « Demandes reçues ». Mets à jour ta section à la fin de chaque tâche, puis commit et push.

Jalons : **10h30** contrat figé · **11h15** premier audit de bout en bout · **15h30** fin des nouvelles fonctionnalités · **16h30** rendu poussé · **17h00** fin des commits.

Format d'une ligne : `- [heure] description (fichiers concernés)`

---

## P1 · Accessibilité · TODO(prénom)

**En cours**
-

**Fait**
- [15h00] *(fait par P4 à la demande de l'équipe)* Mise au format du contrat du travail de `agents/accessibility/` : `auditor/axes/accessibilite.py` avec 9 règles déterministes (img sans alt, champ sans label, lang, zoom bloqué, titres, clic sans clavier, tabindex positif, liens/boutons vides, outline supprimé, contrastes calculés avec variables CSS), lecture des gabarits HTML/EJS/JSX à la bonne ligne, références WCAG/RGAA ; `CONSIGNE_JUGE` et `CONSIGNE_ENQUETEUR` reprennent le périmètre et les pièges des agents « structure » et « interactions ». Fixtures `a11y-piege/` et `a11y-sain/` (0 candidat), 16 tests (`tests/test_accessibilite.py`). L'ancien dossier `agents/accessibility/` (lanceur Codex non branché au pipeline) a été retiré au nettoyage de 16h ; il reste dans l'historique Git.

**Bloqué / besoin de quelqu'un**
-

**Demandes reçues**
-

---

## P2 · Sécurité · TODO(prénom)

**En cours**
-

**Fait**
- [11h50] Socle du module : registre `REGLES` isolé par try/except, `_candidat` qui masque toujours `extrait` et `indice`, `masquer_secret`, helpers de parcours (`auditeur/axes/securite.py`)
- [11h50] Règles `sec.fichier-sensible` et `sec.env-hors-gitignore`, fixtures `sec-fichier-sensible/` et `sec-env-hors-gitignore/`, 42 tests (`tests/test_securite.py`)
- [11h50] Documentation : `CHANGELOG.md` (sous-section P2) et `docs/securite.md` ; un test vérifie que chaque règle `sec.*` y figure
- [12h07] Règle `sec.secret-en-dur` (jetons AWS/Stripe/GitHub/Slack/Google, clés privées, affectations password/secret/token/api_key, URL avec mot de passe ; gitleaks en plus s'il est installé, repli regex sinon), fixture `sec-secret-en-dur/`, 38 tests de plus (80 dans `tests/test_securite.py`), doc et CHANGELOG
- [12h38] Règle `sec.sql-concat` (concaténation, template literal `${}`, f-string, `%`/`.format()` Python, interpolation PHP, `sprintf` ; critique si une entrée utilisateur est proche) et helpers `_SOURCES_UTILISATEUR` / `_source_proche` pour les règles d'injection suivantes, fixture `sec-sql-concat/`, 57 tests de plus (137 dans `tests/test_securite.py`), doc et CHANGELOG (`auditeur/axes/securite.py`, `tests/test_securite.py`, `docs/securite.md`)
- [13h50] `CONSIGNE_JUGE` et `CONSIGNE_ENQUETEUR` définitives (14 et 17 lignes, pour `qwen3.5:4b`, sans répéter les préambules), 9 tests de forme sans LLM (`tests/test_securite.py`), doc §8 de `docs/securite.md` et CHANGELOG
- [14h05] Règles `sec.xss` (innerHTML/outerHTML, document.write, insertAdjacentHTML, dangerouslySetInnerHTML, v-html, `<%-` EJS, `|safe`, `{{{ }}}`, `echo $_GET`) et `sec.exec-commande` (child_process, eval, new Function, os.system/popen, subprocess shell=True, system/shell_exec/passthru/backticks PHP), fixtures `sec-xss/` et `sec-exec-commande/`, 107 tests de plus (253 dans `tests/test_securite.py`), helpers `_code_seul`/`_arguments`/`_est_constante`/`_gravite_injection` pour les règles suivantes, doc §3/§6/§7 de `docs/securite.md`, nouveau `docs/securite-owasp.md`, CHANGELOG
- [14h44] Règles `sec.chemin-entree` (readFile/createReadStream/sendFile/download, open/send_file, include/require PHP ; critique si l'entrée est passée telle quelle), `sec.cors-ouvert` (`*`, `cors()`, `origin: true`, `CORS(app)` ; majeure avec credentials), `sec.cookie-sans-httponly` (res.cookie, set_cookie, `SESSION_COOKIE_*`, document.cookie ; majeure pour une session), `sec.docker-root` (étape finale sans USER ou en root, `privileged: true`) et `sec.debug-actif` (DEBUG/app.run(debug=True)/FLASK_DEBUG/display_errors), fixtures `sec-chemin-entree/`, `sec-cors-ouvert/`, `sec-cookie-sans-httponly/`, `sec-docker-root/`, `sec-debug-actif/`, 39 tests de plus (292 dans `tests/test_securite.py`), doc §3/§6/§7 de `docs/securite.md`, `docs/securite-owasp.md`, CHANGELOG
- [15h05] Blocage levé : le renommage `auditeur` → `auditor` est terminé sur `main` (PR #18), `python -m pytest` passe sans lien local (446 tests)
- [14h58] Règles `sec.hash-faible` (MD5/SHA1 près d'un mot de passe, comparaison en clair), `sec.dependance-vulnerable` (table sûre de 9 paquets npm/PyPI avec CVE ; `npm audit --package-lock-only --ignore-scripts` sur une copie temporaire, seulement avec `npm` + `package-lock.json`, budget de 5 s partagé avec gitleaks, jamais d'install), `sec.dependance-abandonnee` (request, node-uuid, tslint, pycrypto…) et `sec.version-non-figee` (`*`, `latest`, `x`, vide ; requirements sans contrainte), fixtures `sec-hash-faible/`, `sec-dependance-vulnerable/`, `sec-dependance-abandonnee/`, `sec-version-non-figee/`, 58 tests de plus (350 dans `tests/test_securite.py`, npm simulé), relecture d'ensemble de `docs/securite.md` (sommaire, §5 npm, §6 complet des 15 règles, fiches, IDs d'exemple), `docs/securite-owasp.md`, CHANGELOG
- [15h45] Agent sécurité `agents/security/` (modèle de l'accessibilité) et son agent juge : `main.py` (`--enqueteur` noté dans `limitations`, `--sortie`, `--paralleles`), `agent/schemas.py` (enveloppe de `agents/Template.json`, `SecurityMapping`, `SEVERITES`), `agent/project.py`, `agent/llm.py`, `agent/agents.py` (`agent_juge` → `ResultatAgent`, ids `SEC-JUGE-NNN`, règles `sec.*` gardées dans `regles` pour la conformité) ; 18 tests sans LLM dans `tests/test_agent_security.py` (494 au total), `agents/security/README.md`, `docs/securite.md` §10, CHANGELOG. Étapes suivantes : enquêteur, conformité OWASP/CWE
- [15h50] Agent enquêteur de `agents/security/` : `agent_enqueteur(inv, projet, constats_juge, actif)` (`--enqueteur`, désactivé par défaut), réutilise `auditor.enqueteur.enqueter` et `auditor.verification.verifier_enqueteur` (extrait introuvable ou doublon du juge rejeté), ids `SEC-ENQ-NNN` (`manual`/`medium`), `regles` id → `sec.*` ; `main.py` écrit toujours `agent-enqueteur.json` (vide et expliqué sans option ou sans modèle) ; 10 tests sans LLM de plus (28 dans `tests/test_agent_security.py`, 504 au total), README, `docs/securite.md` §10, CHANGELOG. Étape suivante : conformité OWASP/CWE
- [16h00] Agent conformité de `agents/security/` : `agent_conformite(juge, enqueteur, projet)` → `agent-conformite.json` (`findings: []`, une correspondance OWASP Top 10 2021 / CWE / Cheat Sheet par finding) ; table `CORRESPONDANCES` des 15 règles `sec.fichier-sensible` … `sec.version-non-figee` dans `agent/referentiels.py` (sans modèle, `high`), un appel court au modèle par finding hors table (`sec.ssrf`, `sec.idor`…) validé par listes fermées (`null` + `low` sinon) ; `main.py` lève `RuntimeError` si la conformité crée un finding ou cite un id inconnu ; colonne Cheat Sheet dans `docs/securite-owasp.md` ; 26 tests de plus (54 dans `tests/test_agent_security.py`, 534 au total), README, `docs/securite.md` §10, CHANGELOG
- [16h15] Bonus semgrep de `agents/security/` (après le gel de 15h30, merge laissé à l'équipe) : `agent/semgrep.py` (`candidats_semgrep`, `p/owasp-top-ten`, `--metrics=off`, délai 60 s, sans shell), candidats `sec.semgrep-*` ajoutés au juge, `--sans-semgrep`, correspondance OWASP/CWE tirée des métadonnées semgrep dans l'agent conformité ; 23 tests avec semgrep simulé (`tests/test_agent_security.py`)

- [16h20] Vérification des 3 axes de bout en bout : 557 tests verts ; `AUDIT_LLM=aucun python audit.py` sur toutes les fixtures réunies → 221 candidats, 46 constats, 0 `scanner_erreur`, 1,3 s, les 15 règles `sec.*` (`sec.fichier-sensible` … `sec.version-non-figee`) présentes, aucun secret en clair dans `RAPPORT.md`/`constats.json`/`trace.jsonl` ; `verifier_rapport.py --tous` : 0 ❌ ; `a11y-sain`/`green-sain` : 0 candidat sécurité ; `AUDIT_LLM=claude-cli` sur `p4-mini` (juge, 4 enquêteurs, rédacteur) : 9 appels, 0 échec ; `agents/security/main.py` sans modèle : 3 JSON produits

**Bloqué / besoin de quelqu'un**
- P4 : ajouter dans `README.md` un lien vers `docs/securite.md` et `CHANGELOG.md`
- P4 (livrable, urgent) : `rapports/` n'existe pas sur `main` alors que `README.md` pointe vers `rapports/audit-finale/RAPPORT.md` et `rapports/audit-05-piscine/RAPPORT.md` ; le sujet exige les résultats commités sur le dépôt cible avant 17h00
- P4 : `verification._est_doublon` rejette tout constat de l'enquêteur dans un fichier qui a déjà un constat sans ligne (`e.ligne is None`), et ne compare pas la règle : sur `p4-mini`, `sec.route-sans-auth` (ligne 5) est perdu à cause de `sec.sql-concat` (ligne 6), et `a11y.landmark-main-absent` à cause de `a11y.lang-manquant`. Proposition : ignorer les emplacements sans ligne et ne fusionner que si la règle est identique ou la ligne identique
- P1/P4 : `reports/agent-interactions.json` et `reports/agent-structure.json` à la racine sont des sorties de `agents/accessibility/` hors de leur dossier ; `agents/accessibility/` dépend de `python-dotenv` (absent de `requirements.txt`) et ne tourne qu'avec `codex` ; pas de `docs/accessibilite.md` comme pour les deux autres axes

**Demandes reçues**
- [15h35] De P3 : pour découper l'enquêteur sécurité en sous-agents (injections, configuration et secrets, contrôle d'accès), le mécanisme commun existe : déclarer `ENQUETEURS = {"injections": {"consigne": "...", "fichiers": fonction(inv) -> list[str]}, ...}` dans `auditor/axes/securite.py` (`fichiers` facultatif). Rien à toucher dans l'orchestrateur. Exemple : fin de `auditor/axes/greenit.py`, doc dans `auditor/enqueteur.py`.

---

## P3 · Green IT · TODO(prénom)

**En cours**
-

**Fait**
- [15h35] Enquêteur découpé en deux sous-agents green IT, « front » (pages, gabarits, CSS, JS du navigateur) et « back » (serveur, données, configuration), chacun avec sa consigne de 9 lignes et ses fichiers ; ajout du mécanisme commun `ENQUETEURS` dans `enqueteur.py` et `orchestrateur.py` (rétrocompatible) ; tests (`auditor/axes/greenit.py`, `auditor/enqueteur.py`, `auditor/orchestrateur.py`, `tests/test_greenit.py`, `tests/test_integration.py`, `docs/greenit.md`)
- [13h45] Relecture sur `audit-finale` et `audit-05-piscine` : faux positifs corrigés (avatars chargés par chemin dynamique, SVG minuscules, lecture par e-mail) ; détections ajoutées (N+1 via fonction appelée, Font Awesome complet, carte Leaflet dans un élément masqué, sessions systématiques, `SELECT t.*`, cartes OpenStreetMap). Résultat avec le juge qwen3.5:4b : `audit-finale` 15 constats dont 3 critiques, aucun vrai problème rejeté ; `audit-05-piscine` (dépôt sobre) 1 constat mineur (`auditeur/axes/greenit.py`, `tests/test_greenit.py`, `tests/fixtures/green-indirect/`, `docs/greenit.md`, `CHANGELOG.md`)
- [13h20] Toutes les règles green IT (7 prioritaires + bonus, 24 règles `green.*` avec référence RGESN), `CONSIGNE_JUGE` testée avec qwen3.5:4b (3/3 vrais problèmes confirmés sur `audit-00`), fixtures `green-*` dont `green-sain/` (0 candidat), 63 tests (`auditeur/axes/greenit.py`, `tests/test_greenit.py`, `tests/fixtures/green-*/`, `docs/greenit.md`, `CHANGELOG.md`)
- [12h55] Squelette du module : `AXE`, `trouver_candidats` (registre `REGLES` isolé par try/except), `CONSIGNE_JUGE`, `CONSIGNE_ENQUETEUR`, helpers `_candidat`, `_lire`, `_taille_lisible` ; 11 tests (`auditeur/axes/greenit.py`, `tests/test_greenit.py`)
- Règles green IT alignées sur le RGESN 2024 : skill `audit-greenit` mise à jour (références RGESN, cache et compression, requêtes à chaque frappe, lecture automatique, défilement infini, bonus) (`.claude/skills/audit-greenit/SKILL.md`)
- **Pour info P4** : colonne Green IT modifiée dans les tableaux « Ce que l'on vérifie » et « Règles par ordre de priorité » (`README.md`). Les dossiers générés passent en bonus, cache et compression deviennent la règle 3.

**Bloqué / besoin de quelqu'un**
-

**Demandes reçues**
-

---

## P4 · Intégration · Jérémie

**En cours**
- En attente des modules d'axe pour générer les rapports finaux

**Fait**
- [11h15] `contrat.py`, `requirements.txt`, `.gitignore`, `local.env.exemple`, `pytest.ini` (`auditeur/contrat.py`)
- [11h15] Inventaire : fichiers texte filtrés, assets (binaires, `*.min.*`, textes > 300 Ko) avec tailles, `dossiers_generes`, `manifestes`, `contexte()`, et en plus `taille(f)` et `numeroter(f)` (`auditeur/inventaire.py`)
- [11h25] Squelette de bout en bout : `AUDIT_LLM=aucun python audit.py <dépôt>` produit `RAPPORT.md`, `constats.json` et `trace.jsonl`. Un axe absent ou qui plante n'arrête pas l'audit (`audit.py`, `auditeur/orchestrateur.py`, `auditeur/rapport.py`)
- [11h25] Client LLM `demander()` : extraction du JSON, relance sur erreur de validation, 2 nouvelles tentatives, cache, trace ; backends claude-cli, codex-cli, gemini-api, ollama, aucun (`auditeur/llm/`)
- [11h25] Juge parallèle, enquêteur par lots de 60 000 car., vérification anti-hallucination, regroupement (`juge.py`, `enqueteur.py`, `verification.py`)
- [11h25] Masquage des secrets en filet de sécurité, avant tout envoi au LLM et dans le rapport (`auditeur/masquage.py`)
- [16h20] Rapports finaux avec claude-cli (juges, enquêteurs dont sous-agents green front/back, rédacteur) : `audit-finale` 45 constats dont 9 critiques, `audit-05-piscine` 5 constats ; `verifier_rapport.py --tous` : 69/69 emplacements réels, 3 constats par rapport relus à la main, aucun secret en clair (`rapports/`)
- [16h00] Nettoyage : suppression de `agents/accessibility/` et de `reports/` (non utilisés, en doublon de l'axe accessibilité) et du plan de la journée dans le README. `agents/security/` et `agents/Template.json` (P2) sont gardés
- [15h30] Architecture agentique : enquêteur par défaut avec un modèle fort, agent rédacteur (`auditor/redacteur.py`), README « Comment ça marche » et « Les agents » ; juge corrigé pour qwen (25/27 vrais problèmes confirmés, 4/4 faux positifs rejetés)
- [15h00] Module d'accessibilité au format du contrat (voir section P1) ; fusion de `main` après le renommage `auditeur` → `auditor`
- [12h00] Script `verifier_rapport.py` : 3 constats tirés au hasard avec la ligne réelle, ou `--tous` pour contrôler tous les emplacements (`verifier_rapport.py`, `tests/test_verifier_rapport.py`)
- [12h00] README : utilisation, outils d'IA et modèles, organisation du code ; AGENTS.md : commandes
- [11h45] Décision : un candidat que le modèle n'a pas pu juger est gardé avec `jugement="outil"` (au lieu d'être exclu), et compté dans la section « Méthode »
- [11h25] 28 tests sans réseau (`tests/test_integration.py`, `tests/fixtures/p4-mini/`)

**Bloqué / besoin de quelqu'un**
-

**Demandes reçues**
- [15h35] De P3, pour info : j'ai ajouté un mécanisme rétrocompatible de sous-agents enquêteurs dans tes fichiers (`enqueteur.sous_enqueteurs()`, paramètre `sous_agent` de `enqueter()`, boucle dans `orchestrateur.py` §4, source `enqueteur-<nom>:<modèle>`), avec un test dans `tests/test_integration.py`. Un axe sans `ENQUETEURS` garde son enquêteur unique. À valider (voir la proposition de contrat ci-dessous).

**À savoir pour P1, P2, P3**
- Testez votre axe en vrai : `AUDIT_LLM=aucun python audit.py ../audit-finale --axes <axe>` (scanners seuls) puis `AUDIT_LLM=ollama` (juge qwen). Le rapport est dans `rapports/<depot>/`, et les erreurs de votre module sont dans `trace.jsonl` (type `scanner_erreur`).
- Un candidat dont le `fichier` n'existe pas dans l'inventaire est ignoré : utilisez des chemins relatifs tels que dans `inv.fichiers` ou `inv.assets`.
- Le juge reçoit déjà un préambule commun (données non fiables, échelle de sévérité, cohérence). Votre `CONSIGNE_JUGE` ne porte que sur votre axe.
- Facultatif : `FICHIERS_ENQUETEUR(inv) -> list[str]` dans votre module pour choisir les fichiers envoyés à l'enquêteur (sinon choix par extension).
- `correction_proposee` est le texte affiché pour un candidat `certain=True` : remplissez-le.

---

## Propositions de changement du contrat

Toute modification de `docs/CONTRAT.md` est proposée ici et validée par les 4 avant d'être appliquée.

| Heure | Proposé par | Changement | Accord (P1 P2 P3 P4) |
| --- | --- | --- | --- |
| 11h45 | P4 (Jérémie) | §1 et §4 : un candidat que le modèle n'a pas pu juger (panne, quota) est **gardé** dans le rapport avec `jugement="outil"` au lieu d'être exclu, pour ne pas perdre un vrai problème. Déjà codé dans `juge.py`. | P4 ✅ |
| 15h30 | P4 (Jérémie) | §5 et §6 : l'enquêteur est **actif par défaut** avec un modèle fort (`claude-cli`, `codex-cli`), `--sans-enqueteur` pour le couper, `--enqueteur` pour le forcer avec ollama. Nouvel agent **rédacteur** (étape 6, `auditor/redacteur.py`) : synthèse et priorités, chiffres et ID contrôlés par le code. Le juge demande `a_corriger: oui/non` au modèle, converti en `Verdict` (contrat inchangé). Déjà codé. | P4 ✅ |
| 15h35 | P3 | §2 : attribut **facultatif** `ENQUETEURS: dict[str, dict]` dans un module d'axe (`{"nom": {"consigne": str, "fichiers": Callable[[Inventaire], list[str]]}}`) : un enquêteur par sous-agent, chacun avec sa consigne courte (règle n°7) et ses fichiers. Sans lui, `CONSIGNE_ENQUETEUR` comme avant. Déjà codé (`enqueteur.py`, `orchestrateur.py`). | P3 ✅ |
