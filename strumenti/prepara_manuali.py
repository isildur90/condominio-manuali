#!/usr/bin/env python3
"""Copia i manuali dell'allowlist (catalogo.toml) in ./manuali/<id>.pdf, ripuliti.

- Gli originali non vengono mai toccati: si legge e basta.
- Riscrittura completa con qpdf: via il dizionario Info e l'XMP del documento, ID deterministico.
- Verifica dopo la pulizia: niente Author/Creator/Producer/Title, niente XMP residuo con dati
  personali, niente contenuto attivo (JavaScript, azioni automatiche, file allegati, form XFA).
  Se una verifica fallisce il file NON viene pubblicato e lo script esce con errore.
- Scrive manuali/catalogo.json (id, titolo, gruppo, ai, pagine, byte, sha256).

Uso:  MANUALI_SORGENTE=/percorso/originali python3 strumenti/prepara_manuali.py
      (richiede qpdf e pdfinfo nel PATH)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pulizia import carica_vietate, pagine, pulisci, sha256  # noqa: E402

RADICE = Path(__file__).resolve().parent.parent
CATALOGO = RADICE / "catalogo.toml"
USCITA = RADICE / "manuali"

ID_VALIDO = re.compile(r"^[a-z0-9][a-z0-9-]{0,59}$")
# Parole che non devono comparire in nessun PDF pubblicato (dati dell'utente / della casa).
# Elenco nel file locale segreti/parole_vietate.txt (una per riga, NON nel repo); se manca, errore.
FILE_VIETATE = RADICE / "segreti" / "parole_vietate.txt"


def sorgente_sicura(base: Path, relativo: str) -> Path:
    if relativo.startswith("/") or ".." in Path(relativo).parts or not relativo.lower().endswith(".pdf"):
        raise ValueError(f"percorso non ammesso: {relativo}")
    p = base / relativo
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"non è un file regolare: {relativo}")
    if base.resolve() not in p.resolve().parents:
        raise ValueError(f"fuori dalla cartella sorgente: {relativo}")
    return p



def main() -> int:
    vietate = carica_vietate(FILE_VIETATE)
    conf = tomllib.loads(CATALOGO.read_text(encoding="utf-8"))
    if not os.environ.get("MANUALI_SORGENTE"):
        raise SystemExit("imposta MANUALI_SORGENTE alla cartella dei manuali originali")
    base = Path(os.environ["MANUALI_SORGENTE"])
    voci = conf["manuale"]
    visti: set[str] = set()
    USCITA.mkdir(mode=0o755, exist_ok=True)
    catalogo = []
    errori = 0
    with tempfile.TemporaryDirectory() as tmp:
        for v in voci:
            mid = v["id"]
            if not ID_VALIDO.match(mid) or mid in visti:
                raise SystemExit(f"id non valido o duplicato: {mid}")
            visti.add(mid)
            src = sorgente_sicura(base, v["file"])
            out_tmp = Path(tmp) / f"{mid}.pdf"
            problemi = pulisci(src, out_tmp, Path(tmp), vietate)
            if problemi:
                errori += 1
                print(f"SCARTATO {mid}: " + "; ".join(problemi), file=sys.stderr)
                (USCITA / f"{mid}.pdf").unlink(missing_ok=True)  # mai lasciare una versione vecchia
                continue
            n_pagine = pagine(out_tmp)
            dest = USCITA / f"{mid}.pdf"
            shutil.copyfile(out_tmp, dest)
            os.chmod(dest, 0o644)
            catalogo.append({
                "id": mid, "titolo": v["titolo"], "gruppo": v["gruppo"], "ai": bool(v["ai"]),
                "pagine": n_pagine, "byte": dest.stat().st_size, "sha256": sha256(dest),
            })
            print(f"ok {mid}: {n_pagine} pag, {dest.stat().st_size // 1024} KB")
    # Rimuove PDF pubblicati in passato ma non più nell'allowlist.
    for vecchio in USCITA.glob("*.pdf"):
        if vecchio.stem not in visti:
            vecchio.unlink()
            print(f"rimosso (non più in catalogo): {vecchio.name}")
    (USCITA / "catalogo.json").write_text(json.dumps(catalogo, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if errori else 0


if __name__ == "__main__":
    sys.exit(main())
