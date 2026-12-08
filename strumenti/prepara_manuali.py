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

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

RADICE = Path(__file__).resolve().parent.parent
CATALOGO = RADICE / "catalogo.toml"
USCITA = RADICE / "manuali"

ID_VALIDO = re.compile(r"^[a-z0-9][a-z0-9-]{0,59}$")
# Parole che non devono comparire in nessun PDF pubblicato (dati dell'utente / della casa).
# Elenco nel file locale segreti/parole_vietate.txt (una per riga, NON nel repo); se manca, errore.
FILE_VIETATE = RADICE / "segreti" / "parole_vietate.txt"
# Contenuto attivo che un archivio di manuali non deve avere.
ATTIVO = re.compile(rb"/(JavaScript|JS|OpenAction|AA|Launch|Metadata|PieceInfo|EmbeddedFiles?|RichMedia|XFA|SubmitForm|ImportData)\b")
CAMPI_INFO = ("Author", "Creator", "Producer", "Title", "Subject", "Keywords")


def esegui(*argomenti: str) -> bytes:
    r = subprocess.run(argomenti, capture_output=True, check=False)
    # qpdf: 0 = ok, 3 = ok con avvisi (PDF un po' storti ma riparati)
    if r.returncode not in (0, 3):
        raise RuntimeError(f"{argomenti[0]} ha fallito ({r.returncode}): {r.stderr.decode(errors='replace')[:400]}")
    return r.stdout


def sha256(percorso: Path) -> str:
    h = hashlib.sha256()
    with percorso.open("rb") as f:
        for blocco in iter(lambda: f.read(1 << 20), b""):
            h.update(blocco)
    return h.hexdigest()


def sorgente_sicura(base: Path, relativo: str) -> Path:
    if relativo.startswith("/") or ".." in Path(relativo).parts or not relativo.lower().endswith(".pdf"):
        raise ValueError(f"percorso non ammesso: {relativo}")
    p = base / relativo
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"non è un file regolare: {relativo}")
    if base.resolve() not in p.resolve().parents:
        raise ValueError(f"fuori dalla cartella sorgente: {relativo}")
    return p


# Chiavi tolte da OGNI oggetto: XMP annidato (immagini, pagine: contiene nomi di chi ha
# impaginato), dati privati delle applicazioni, azioni automatiche. Sul catalogo anche /OpenAction.
CHIAVI_DA_TOGLIERE = {"/Metadata", "/PieceInfo", "/AA"}


def ripulisci_oggetti(pdf: Path, tmp: Path) -> Path:
    """Toglie XMP annidati, /PieceInfo, /AA ovunque e /OpenAction dal catalogo (deny by default)."""
    d = json.loads(esegui("qpdf", "--json=2", "--json-key=qpdf", "--", str(pdf)))["qpdf"][1]
    radice_rif = d["trailer"]["value"]["/Root"]
    def pulisci(v, togli):
        """Copia ricorsiva senza le chiavi vietate; (nuovo valore, cambiato?)."""
        if isinstance(v, dict):
            nuovo, cambiato = {}, False
            for k, x in v.items():
                if k in togli:
                    cambiato = True
                    continue
                nuovo[k], c = pulisci(x, CHIAVI_DA_TOGLIERE)
                cambiato |= c
            return nuovo, cambiato
        if isinstance(v, list):
            coppie = [pulisci(x, CHIAVI_DA_TOGLIERE) for x in v]
            return [n for n, _ in coppie], any(c for _, c in coppie)
        return v, False

    modifiche = {}
    for chiave, ogg in d.items():
        if not chiave.startswith("obj:"):
            continue
        togli = CHIAVI_DA_TOGLIERE | ({"/OpenAction"} if chiave == "obj:" + radice_rif else set())
        if "value" in ogg:
            nuovo, cambiato = pulisci(ogg["value"], togli)
            if cambiato:
                modifiche[chiave] = {"value": nuovo}
        elif "stream" in ogg:
            nuovo, cambiato = pulisci(ogg["stream"]["dict"], togli)
            if cambiato:  # senza "data" qpdf lascia intatti i dati dello stream
                modifiche[chiave] = {"stream": {"dict": nuovo}}
    if not modifiche:
        return pdf
    agg = tmp / (pdf.stem + ".agg.json")
    agg.write_text(json.dumps({"qpdf": [{"jsonversion": 2, "pushedinheritedpageresources": False,
                                         "calledgetallpages": False, "maxobjectid": 0},
                                        modifiche]}))
    out = tmp / (pdf.stem + ".noaz.pdf")
    esegui("qpdf", "--update-from-json=" + str(agg), "--deterministic-id",
           "--object-streams=generate", "--compress-streams=y", "--", str(pdf), str(out))
    return out


def verifica(pulito: Path) -> list[str]:
    problemi = []
    info = esegui("pdfinfo", str(pulito)).decode(errors="replace")
    for campo in CAMPI_INFO:
        m = re.search(rf"^{campo}:\s*(.*)$", info, re.M)
        if m and m.group(1).strip():
            problemi.append(f"metadato {campo} ancora presente")
    if esegui("pdfinfo", "-meta", str(pulito)).strip():
        problemi.append("XMP del documento ancora presente")
    espanso = esegui("qpdf", "--qdf", "--object-streams=disable", str(pulito), "-")
    if VIETATE.search(espanso):
        problemi.append("contiene parole vietate (dati personali)")
    attivi = sorted({m.group(1).decode() for m in ATTIVO.finditer(espanso)})
    if attivi:
        problemi.append("contenuto attivo: " + ", ".join(attivi))
    return problemi


def carica_vietate() -> re.Pattern[bytes]:
    parole = [r.strip() for r in FILE_VIETATE.read_text(encoding="utf-8").splitlines()
              if r.strip() and not r.startswith("#")]
    if not parole:
        raise SystemExit(f"{FILE_VIETATE} è vuoto")
    return re.compile(b"|".join(re.escape(w.encode()) for w in parole), re.I)


def main() -> int:
    global VIETATE
    VIETATE = carica_vietate()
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
            # Prima passata SENZA object stream: --update-from-json non aggiorna in modo
            # affidabile gli oggetti dentro gli object stream (verificato con qpdf 12.4).
            esegui("qpdf", "--remove-info", "--remove-metadata", "--deterministic-id",
                   "--object-streams=disable", "--compress-streams=y", "--",
                   str(src), str(out_tmp))
            out_tmp = ripulisci_oggetti(out_tmp, Path(tmp))
            problemi = verifica(out_tmp)
            if problemi:
                errori += 1
                print(f"SCARTATO {mid}: " + "; ".join(problemi), file=sys.stderr)
                (USCITA / f"{mid}.pdf").unlink(missing_ok=True)  # mai lasciare una versione vecchia
                continue
            pagine = int(re.search(r"^Pages:\s*(\d+)", esegui("pdfinfo", str(out_tmp)).decode(), re.M).group(1))
            dest = USCITA / f"{mid}.pdf"
            shutil.copyfile(out_tmp, dest)
            os.chmod(dest, 0o644)
            catalogo.append({
                "id": mid, "titolo": v["titolo"], "gruppo": v["gruppo"], "ai": bool(v["ai"]),
                "pagine": pagine, "byte": dest.stat().st_size, "sha256": sha256(dest),
            })
            print(f"ok {mid}: {pagine} pag, {dest.stat().st_size // 1024} KB")
    # Rimuove PDF pubblicati in passato ma non più nell'allowlist.
    for vecchio in USCITA.glob("*.pdf"):
        if vecchio.stem not in visti:
            vecchio.unlink()
            print(f"rimosso (non più in catalogo): {vecchio.name}")
    (USCITA / "catalogo.json").write_text(json.dumps(catalogo, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if errori else 0


if __name__ == "__main__":
    sys.exit(main())
