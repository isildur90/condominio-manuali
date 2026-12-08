#!/usr/bin/env python3
"""Costruisce l'indice di ricerca per pagina (SQLite FTS5) dai PDF ripuliti in ./manuali.

Gira in locale (serve `pdftotext` di poppler): il container pubblico NON analizza PDF, legge
solo l'indice già pronto, in sola lettura. Così il parser PDF non è esposto a Internet.

Per ogni pagina salva: documento, numero di pagina del PDF, etichetta stampata (es. «IT-37»),
lingua stimata, testo. Uso:  python3 strumenti/indicizza.py  [--uscita indice/indice.sqlite]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

RADICE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RADICE))
from app.ricerca import SCHEMA, VERSIONE_INDICE  # noqa: E402

MANUALI = RADICE / "manuali"

# Etichetta stampata a piè di pagina: «IT - 37», «GB-12», «DE 5»...
ETICHETTA = re.compile(r"\b(IT|GB|EN|FR|DE|ES)\s*-\s*(\d{1,3})\b")
PAROLE_LINGUA = {
    "it": "il lo la gli le di che per della delle dei degli non una sono nel nella alla questo può deve essere viene".split(),
    "en": "the and of to is with for this that are be from on by must can should".split(),
    "fr": "le les des et est pour du une dans sur pas être sont avec cette doit".split(),
    "de": "der die und das ist mit nicht den von zu für ein eine werden auf sich".split(),
    "es": "el los las y por para es una con del se debe como este esta sus".split(),
}
PAROLE_LINGUA_SET = {k: set(v) for k, v in PAROLE_LINGUA.items()}
ETICHETTA_LINGUA = {"IT": "it", "GB": "en", "EN": "en", "FR": "fr", "DE": "de", "ES": "es"}


def lingua(testo: str, etichetta_prefisso: str | None) -> str:
    if etichetta_prefisso:
        return ETICHETTA_LINGUA[etichetta_prefisso]
    parole = re.findall(r"[a-zà-ÿ]+", testo.lower())
    conta = Counter()
    for p in parole:
        for lng, insieme in PAROLE_LINGUA_SET.items():
            if p in insieme:
                conta[lng] += 1
    if not conta:
        return "xx"
    (prima, n1), *resto = conta.most_common(2)
    n2 = resto[0][1] if resto else 0
    return prima if n1 >= 5 and n1 >= 1.5 * n2 else "xx"


def leviga(lingue: list[str]) -> list[str]:
    """Pagina incerta («xx») fra due pagine della stessa lingua → quella lingua (tabelle, figure)."""
    out = list(lingue)
    for i, l in enumerate(lingue):
        if l != "xx":
            continue
        prima = next((x for x in reversed(lingue[max(0, i - 3):i]) if x != "xx"), None)
        dopo = next((x for x in lingue[i + 1:i + 4] if x != "xx"), None)
        if prima and prima == dopo:
            out[i] = prima
    return out


def pagine_di(pdf: Path) -> list[str]:
    r = subprocess.run(["pdftotext", "-q", "-layout", "-enc", "UTF-8", "--", str(pdf), "-"],
                       capture_output=True, check=True)
    testo = r.stdout.decode("utf-8", errors="replace")
    pagine = testo.split("\f")
    if pagine and not pagine[-1].strip():
        pagine.pop()
    return pagine


def compatta(t: str) -> str:
    # Mantiene l'impaginazione delle tabelle ma toglie spazi e righe vuote in eccesso.
    righe = [re.sub(r"[ \t]{3,}", "   ", r.rstrip()) for r in t.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(righe)).strip()


def costruisci(voci: list[dict], uscita: Path, firma: str = "") -> int:
    """Scrive l'indice in `uscita` (via file temporaneo + rinomina atomica). Ogni voce ha
    id, titolo, gruppo, ai, pagine, byte, sha256 e `percorso` (il PDF ripulito). Restituisce le pagine."""
    uscita.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = uscita.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    db.execute("INSERT INTO meta(chiave, valore) VALUES ('versione', ?)", (str(VERSIONE_INDICE),))
    db.execute("INSERT INTO meta(chiave, valore) VALUES ('firma', ?)", (firma,))
    totale = 0
    for d in voci:
        db.execute("INSERT INTO documenti(id, titolo, gruppo, pagine, byte, sha256, ai) VALUES (?,?,?,?,?,?,?)",
                   (d["id"], d["titolo"], d["gruppo"], d["pagine"], d["byte"], d["sha256"], int(d["ai"])))
        if not d["ai"]:
            continue
        testi = pagine_di(Path(d["percorso"]))
        if len(testi) != d["pagine"]:
            raise SystemExit(f"{d['id']}: {len(testi)} pagine estratte, attese {d['pagine']}")
        etichette, lingue = [], []
        for t in testi:
            trovate = ETICHETTA.findall(t)
            pref, num = trovate[-1] if trovate else (None, None)
            etichette.append(f"{pref}-{num}" if pref else None)
            lingue.append(lingua(t, pref))
        lingue = leviga(lingue)
        for n, (t, et, lg) in enumerate(zip(testi, etichette, lingue), start=1):
            t = compatta(t)
            if len(t) < 20:
                continue
            db.execute("INSERT INTO pagine(doc_id, pagina, etichetta, lingua, testo) VALUES (?,?,?,?,?)",
                       (d["id"], n, et, lg, t))
            totale += 1
        print(f"{d['id']}: {Counter(lingue).most_common()}")
    db.execute("INSERT INTO pagine_fts(pagine_fts) VALUES ('rebuild')")
    db.execute("INSERT INTO pagine_fts(pagine_fts) VALUES ('optimize')")
    db.commit()
    db.execute("VACUUM")
    db.close()
    os.chmod(tmp, 0o644)
    tmp.replace(uscita)
    return totale


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uscita", default=str(RADICE / "indice" / "indice.sqlite"))
    args = ap.parse_args()
    catalogo = json.loads((MANUALI / "catalogo.json").read_text(encoding="utf-8"))
    voci = [dict(d, percorso=MANUALI / f"{d['id']}.pdf") for d in catalogo]
    totale = costruisci(voci, Path(args.uscita))
    print(f"indice: {totale} pagine → {args.uscita}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
