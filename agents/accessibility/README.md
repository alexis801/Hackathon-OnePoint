# Agents d'audit d'accessibilité

Trois agents PydanticAI produisent trois JSON séparés :
- `reports/agent-structure.json`
- `reports/agent-interactions.json`
- `reports/agent-conformite.json`

L'orchestrateur Python collecte les fichiers frontend, les découpe en lots et appelle les deux agents d'analyse. Le troisième agent associe les constats aux référentiels RGAA/WCAG sans inventer de correspondance.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Adapte `AI_MODEL` dans `.env` à ton fournisseur PydanticAI. Pour l'installation Ollama existante :

```env
AI_MODEL=ollama:qwen3.5:4b
```

## Lancement

```bash
python main.py /chemin/vers/le/depot
```

Les JSON sont écrits dans le dossier `reports/`.

## Réglage de la consommation

Dans `.env` :
- `FILES_PER_BATCH=4` : nombre de fichiers par appel.
- `MAX_LINES_PER_FILE=140` : nombre maximal de lignes envoyées par fichier.
- `AI_MAX_TOKENS=4096` : limite de génération par appel.

Diminuer ces valeurs réduit le contexte envoyé, mais peut masquer des problèmes situés après les lignes tronquées ou dépendant de plusieurs fichiers.

## Limites

- L'analyse statique ne prouve pas le comportement réel au clavier ou avec un lecteur d'écran.
- Les références RGAA/WCAG sont proposées seulement lorsque l'agent est suffisamment certain.
- Un résultat vide ne signifie pas que le site est conforme.
- Les agents ne modifient jamais le dépôt audité.
- L'auditeur final peut consommer directement les trois fichiers JSON.
