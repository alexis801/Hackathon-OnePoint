"""Backends : chacun implémente seulement completer(consigne, message, schema) -> str.

Les CLI tournent dans un dossier temporaire vide, sans outils : même s'ils tentaient
d'explorer, il n'y a rien à lire (CONTRAT §4 et §5).
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from auditor.llm.config import Config

DELAI_CLI = 180
DELAI_API = 180
DELAI_OLLAMA = 600


class ErreurLLM(Exception):
    """Le modèle n'a pas pu fournir de réponse valide. Ne doit jamais arrêter l'audit."""


class ErreurTransitoire(ErreurLLM):
    """Erreur réseau, délai dépassé, limite de débit, réponse vide : on peut réessayer."""


class Backend:
    def __init__(self, config: Config):
        self.config = config

    def completer(self, consigne: str, message: str, schema: dict) -> str:
        raise NotImplementedError


def _lancer(cmd: list[str], entree: str, delai: int, dossier: str) -> str:
    try:
        res = subprocess.run(
            cmd, input=entree, capture_output=True, text=True, timeout=delai, cwd=dossier
        )
    except FileNotFoundError as e:
        raise ErreurLLM(f"commande introuvable : {cmd[0]}") from e
    except subprocess.TimeoutExpired as e:
        raise ErreurTransitoire(f"délai de {delai} s dépassé ({cmd[0]})") from e
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()[-500:]
        raise ErreurTransitoire(f"{cmd[0]} a échoué (code {res.returncode}) : {detail}")
    if not res.stdout.strip():
        raise ErreurTransitoire(f"{cmd[0]} : réponse vide")
    return res.stdout


class ClaudeCli(Backend):
    """`claude -p` avec l'abonnement Claude Code, outils désactivés, dans un dossier vide."""

    def completer(self, consigne: str, message: str, schema: dict) -> str:
        if not shutil.which("claude"):
            raise ErreurLLM("claude-cli : la commande `claude` est introuvable")
        cmd = [
            "claude", "-p",
            "--output-format", "text",
            "--system-prompt", consigne,
            "--tools", "",
            "--disallowedTools", "Bash", "Edit", "Write", "WebFetch", "WebSearch",
            "--strict-mcp-config",
            "--setting-sources", "",
            "--no-session-persistence",
        ]
        if self.config.modele:
            cmd += ["--model", self.config.modele]
        with tempfile.TemporaryDirectory(prefix="audit-llm-") as vide:
            return _lancer(cmd, message, DELAI_CLI, vide)


def schema_strict(schema: dict) -> dict:
    """Le mode structuré d'OpenAI exige additionalProperties=false et tous les champs requis."""
    s = copy.deepcopy(schema)

    def visiter(noeud):
        if isinstance(noeud, dict):
            if noeud.get("type") == "object" and "properties" in noeud:
                noeud["additionalProperties"] = False
                noeud["required"] = list(noeud["properties"])
                for p in noeud["properties"].values():
                    p.pop("default", None)
            for v in noeud.values():
                visiter(v)
        elif isinstance(noeud, list):
            for v in noeud:
                visiter(v)

    visiter(s)
    return s


class CodexCli(Backend):
    """`codex exec` en lecture seule avec l'abonnement ChatGPT, sortie contrainte par --output-schema."""

    def completer(self, consigne: str, message: str, schema: dict) -> str:
        if not shutil.which("codex"):
            raise ErreurLLM("codex-cli : la commande `codex` est introuvable")
        with tempfile.TemporaryDirectory(prefix="audit-llm-") as vide, \
                tempfile.TemporaryDirectory(prefix="audit-llm-io-") as io:
            fichier_schema = Path(io) / "schema.json"
            fichier_sortie = Path(io) / "sortie.txt"
            fichier_schema.write_text(json.dumps(schema_strict(schema)), encoding="utf-8")
            cmd = [
                "codex", "exec",
                "-s", "read-only",
                "--skip-git-repo-check",
                "--ephemeral",
                "-C", vide,
                "-o", str(fichier_sortie),
                "--output-schema", str(fichier_schema),
            ]
            if self.config.modele:
                cmd += ["-m", self.config.modele]
            cmd.append("-")  # consigne lue sur l'entrée standard
            sortie = _lancer(cmd, f"{consigne}\n\n---\n\n{message}", DELAI_CLI, vide)
            if fichier_sortie.is_file() and fichier_sortie.read_text(encoding="utf-8").strip():
                return fichier_sortie.read_text(encoding="utf-8")
            return sortie


def _post_json(url: str, corps: dict, delai: int, entetes: dict | None = None) -> dict:
    requete = urllib.request.Request(
        url,
        data=json.dumps(corps).encode("utf-8"),
        headers={"Content-Type": "application/json", **(entetes or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(requete, timeout=delai) as rep:
            return json.loads(rep.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:500]
        if e.code in (429, 500, 502, 503, 504):
            raise ErreurTransitoire(f"HTTP {e.code} : {detail}") from e
        raise ErreurLLM(f"HTTP {e.code} : {detail}") from e
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise ErreurTransitoire(f"réseau : {e}") from e
    except json.JSONDecodeError as e:
        raise ErreurTransitoire("réponse HTTP qui n'est pas du JSON") from e


class GeminiApi(Backend):
    """Endpoint compatible OpenAI de Google AI Studio (clé gratuite)."""

    URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"

    def completer(self, consigne: str, message: str, schema: dict) -> str:
        if not self.config.gemini_api_key:
            raise ErreurLLM("gemini-api : GEMINI_API_KEY absente (local.env ou variable d'environnement)")
        corps = {
            "model": self.config.modele,
            "messages": [
                {"role": "system", "content": consigne},
                {"role": "user", "content": message},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0,
        }
        rep = _post_json(self.URL, corps, DELAI_API, {"Authorization": f"Bearer {self.config.gemini_api_key}"})
        try:
            contenu = rep["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise ErreurTransitoire(f"gemini-api : réponse inattendue {str(rep)[:300]}") from e
        if not contenu:
            raise ErreurTransitoire("gemini-api : réponse vide")
        return contenu


class Ollama(Backend):
    """POST /api/chat, sortie contrainte par le schéma JSON, sans streaming."""

    def completer(self, consigne: str, message: str, schema: dict) -> str:
        corps = {
            "model": self.config.modele,
            "messages": [
                {"role": "system", "content": consigne},
                {"role": "user", "content": message},
            ],
            "format": schema,
            "stream": False,
            "think": False,
            # num_predict borne la réponse : un petit modèle contraint par un schéma peut boucler sans fin.
            "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 2048},
        }
        rep = _post_json(f"{self.config.ollama_url}/api/chat", corps, DELAI_OLLAMA)
        contenu = (rep.get("message") or {}).get("content", "")
        if not contenu.strip():
            raise ErreurTransitoire("ollama : réponse vide")
        return contenu


class Aucun(Backend):
    def completer(self, consigne: str, message: str, schema: dict) -> str:
        raise ErreurLLM("backend `aucun` : pas d'appel au modèle")


BACKENDS: dict[str, type[Backend]] = {
    "claude-cli": ClaudeCli,
    "codex-cli": CodexCli,
    "gemini-api": GeminiApi,
    "ollama": Ollama,
    "aucun": Aucun,
}
