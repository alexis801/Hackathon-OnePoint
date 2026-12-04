import json
import subprocess
import tempfile

from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel


T = TypeVar("T", bound=BaseModel)


def make_strict(schema: dict) -> dict:
    """Adapte le schéma Pydantic au format JSON strict attendu par Codex."""

    if isinstance(schema, dict):

        # Supprime les valeurs par défaut et traite récursivement le schéma.
        schema = {
            key: make_strict(value)
            for key, value in schema.items()
            if key != "default"
        }

        if schema.get("type") == "object":

            properties = schema.get("properties", {})

            # Interdit les propriétés qui ne sont pas déclarées.
            schema["additionalProperties"] = False

            # Rend toutes les propriétés obligatoires.
            schema["required"] = list(properties.keys())

    elif isinstance(schema, list):
        schema = [make_strict(item) for item in schema]

    return schema


def run_codex(prompt: str, output_model: type[T]) -> T:
    """Envoie un prompt à Codex et valide sa réponse avec Pydantic."""

    with tempfile.TemporaryDirectory(prefix="accessibility-") as temp:

        temp_dir = Path(temp)
        schema_file = temp_dir / "schema.json"
        output_file = temp_dir / "answer.json"

        # Génère le schéma JSON à partir du modèle Pydantic.
        schema = make_strict(output_model.model_json_schema())

        schema_file.write_text(
            json.dumps(schema, ensure_ascii=False),
            encoding="utf-8",
        )

        # Prépare la commande Codex.
        command = [
            "codex",
            "exec",
            "--ephemeral",
            "--sandbox",
            "read-only",
            "--output-schema",
            str(schema_file.resolve()),
            "--output-last-message",
            str(output_file.resolve()),
            "-",
        ]

        print("  -> Exécution Codex...")

        # Lance Codex en lui transmettant le prompt.
        process = subprocess.run(
            command,
            input=prompt,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

        if process.returncode != 0:
            raise RuntimeError(
                f"Erreur Codex :\n{process.stderr}"
            )

        if not output_file.exists():
            raise RuntimeError(
                f"Codex n'a produit aucun fichier JSON.\n{process.stderr}"
            )

        try:
            # Vérifie que le JSON respecte le modèle Pydantic.
            return output_model.model_validate_json(
                output_file.read_text(encoding="utf-8")
            )

        except Exception as error:
            raise RuntimeError(
                f"Impossible de valider la réponse Codex : {error}"
            ) from error