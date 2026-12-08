"""Formato della quarantena delle proposte, in comune fra il sito e l'analizzatore.

Cartelle (ognuna montata nel container con i permessi minimi che servono):
  arrivi/<id>.pdf + <id>.json      file così come caricato + dati del modulo   (scrive: sito)
  esiti/<id>.pdf + <id>.json       versione ripulita + esito dei controlli    (scrive: analizzatore)
  decisioni/<id>.json              approva / rifiuta / ritira                 (scrive: sito, /admin)
  aggiunti/<pubblico>.pdf + catalogo.json   documenti approvati e pubblicati  (scrive: analizzatore)

Regole:
- Il nome sul disco è SEMPRE un id casuale generato dal server (mai il nome del file del client).
- Ogni scrittura passa da un file temporaneo e una rinomina atomica.
- Nessun dato personale: niente IP, niente nome del file originale.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import unicodedata
from pathlib import Path

ID = re.compile(r"^[0-9a-f]{32}$")
ID_PUBBLICO = re.compile(r"^agg-[0-9a-f]{16}$")
GRUPPO_ALTRO = "Altri apparecchi"
TITOLO_MIN, TITOLO_MAX, NOTA_MAX, GRUPPO_MAX = 3, 150, 500, 80
MAX_JSON = 64 * 1024


def nuovo_id() -> str:
    return secrets.token_hex(16)


def id_pubblico(id_: str) -> str:
    return "agg-" + id_[:16]


def testo_pulito(v: str, massimo: int, righe: bool = False) -> str:
    """Normalizza (NFC), toglie caratteri di controllo e invisibili, comprime gli spazi."""
    v = unicodedata.normalize("NFC", v)
    tenuti = []
    for ch in v:
        cat = unicodedata.category(ch)
        if ch == "\n" and righe:
            tenuti.append(ch)
        elif cat.startswith("C") or cat in ("Zl", "Zp"):
            tenuti.append(" ")
        else:
            tenuti.append(ch)
    v = "".join(tenuti)
    if righe:
        v = "\n".join(" ".join(r.split()) for r in v.split("\n"))
        v = re.sub(r"\n{3,}", "\n\n", v).strip()
    else:
        v = " ".join(v.split())
    return v[:massimo]


def scrivi_json(percorso: Path, dati: dict) -> None:
    tmp = percorso.with_name(f".{percorso.name}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "x", encoding="utf-8") as f:
        json.dump(dati, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o640)
    tmp.replace(percorso)


def leggi_json(percorso: Path) -> dict | None:
    try:
        with open(percorso, "rb") as f:
            dati = f.read(MAX_JSON + 1)
        if len(dati) > MAX_JSON:
            return None
        v = json.loads(dati)
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


def occupazione(*cartelle: Path) -> tuple[int, int]:
    """(numero di proposte, byte totali) nelle cartelle indicate (solo i PDF contano come proposte)."""
    n = byte = 0
    for c in cartelle:
        try:
            for voce in os.scandir(c):
                if voce.is_file(follow_symlinks=False):
                    byte += voce.stat(follow_symlinks=False).st_size
                    if voce.name.endswith(".pdf"):
                        n += 1
        except FileNotFoundError:
            continue
    return n, byte
