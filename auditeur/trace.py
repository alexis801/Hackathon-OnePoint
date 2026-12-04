"""Trace de l'audit : un événement JSON par ligne dans rapports/<depot>/trace.jsonl, et des compteurs."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from pathlib import Path


class Trace:
    def __init__(self, chemin: Path | None = None):
        self.chemin = chemin
        self.compteurs: Counter[str] = Counter()
        self._verrou = threading.Lock()
        if chemin is not None:
            chemin.parent.mkdir(parents=True, exist_ok=True)
            chemin.write_text("", encoding="utf-8")  # une trace par audit

    def evenement(self, type_: str, **donnees) -> None:
        ligne = {"t": round(time.time(), 3), "type": type_, **donnees}
        with self._verrou:
            if self.chemin is not None:
                with self.chemin.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(ligne, ensure_ascii=False, default=str) + "\n")

    def compter(self, cle: str, n: int = 1) -> None:
        with self._verrou:
            self.compteurs[cle] += n


_trace_courante = Trace()


def trace() -> Trace:
    return _trace_courante


def definir_trace(t: Trace) -> None:
    global _trace_courante
    _trace_courante = t
