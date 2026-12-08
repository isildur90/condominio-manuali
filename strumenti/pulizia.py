"""Pulizia e verifica dei PDF, in comune fra lo strumento locale (prepara_manuali.py) e
l'analizzatore delle proposte sul server (analisi/lavoratore.py).

- Riscrittura completa con qpdf: via il dizionario Info e l'XMP, ID deterministico.
- Via ovunque XMP annidati, /PieceInfo, /AA e /OpenAction dal catalogo (deny by default).
- Verifica finale: niente metadati, niente contenuto attivo, niente parole vietate.
Richiede qpdf e pdfinfo nel PATH.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Contenuto attivo che un archivio di manuali non deve avere.
ATTIVO = re.compile(rb"/(JavaScript|JS|OpenAction|AA|Launch|Metadata|PieceInfo|EmbeddedFiles?|RichMedia|XFA|SubmitForm|ImportData)\b")
CAMPI_INFO = ("Author", "Creator", "Producer", "Title", "Subject", "Keywords")
SOVRAPPOSIZIONE = 1024      # byte ripetuti fra un blocco e il successivo (parole a cavallo)
FILE_MAX = 450 << 20        # nessun file scritto da qpdf oltre 450 MB (solo Linux): bombe di decompressione


TEMPO_MAX = 300            # secondi per ogni comando (qpdf/pdfinfo) su un PDF
MEMORIA_MAX = 1 << 30      # 1 GB di memoria virtuale per comando (solo Linux)


def _limiti() -> None:
    """Nel processo figlio, prima di eseguire qpdf/pdfinfo: tetti a CPU e memoria, così un PDF
    costruito apposta non può bloccare o esaurire il server."""
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (TEMPO_MAX, TEMPO_MAX))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (MEMORIA_MAX, MEMORIA_MAX))
        resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_MAX, FILE_MAX))


def esegui(*argomenti: str) -> bytes:
    r = subprocess.run(argomenti, capture_output=True, check=False, timeout=TEMPO_MAX,
                       preexec_fn=_limiti if os.name == "posix" else None)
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


def verifica(pulito: Path, vietate: re.Pattern[bytes] | None = None) -> list[str]:
    problemi = []
    info = esegui("pdfinfo", str(pulito)).decode(errors="replace")
    for campo in CAMPI_INFO:
        m = re.search(rf"^{campo}:\s*(.*)$", info, re.M)
        if m and m.group(1).strip():
            problemi.append(f"metadato {campo} ancora presente")
    if esegui("pdfinfo", "-meta", str(pulito)).strip():
        problemi.append("XMP del documento ancora presente")
    # Versione espansa (flussi decompressi) scritta su file e letta a blocchi: un PDF grande o
    # costruito apposta non deve finire tutto in memoria.
    espanso = pulito.with_name(pulito.stem + ".qdf")
    try:
        esegui("qpdf", "--qdf", "--object-streams=disable", "--", str(pulito), str(espanso))
        attivi, vietata, coda = set(), False, b""
        with espanso.open("rb") as f:
            while blocco := f.read(8 << 20):
                dati = coda + blocco
                attivi.update(m.group(1).decode() for m in ATTIVO.finditer(dati))
                if vietate is not None and not vietata and vietate.search(dati):
                    vietata = True
                coda = dati[-SOVRAPPOSIZIONE:]
    finally:
        espanso.unlink(missing_ok=True)
    if vietata:
        problemi.append("contiene parole vietate (dati personali)")
    if attivi:
        problemi.append("contenuto attivo: " + ", ".join(sorted(attivi)))
    return problemi


def pulisci(sorgente: Path, uscita: Path, tmp: Path, vietate: re.Pattern[bytes] | None) -> list[str]:
    """Scrive in `uscita` la versione ripulita di `sorgente`; restituisce i problemi (vuoto = ok).
    Se ci sono problemi `uscita` non viene creato."""
    passo1 = tmp / (uscita.stem + ".p1.pdf")
    # Prima passata SENZA object stream: --update-from-json non aggiorna in modo
    # affidabile gli oggetti dentro gli object stream (verificato con qpdf 12.4).
    esegui("qpdf", "--remove-info", "--remove-metadata", "--deterministic-id",
           "--object-streams=disable", "--compress-streams=y", "--", str(sorgente), str(passo1))
    finale = ripulisci_oggetti(passo1, tmp)
    problemi = verifica(finale, vietate)
    if not problemi:
        finale.replace(uscita)
    return problemi


def pagine(pdf: Path) -> int:
    return int(re.search(r"^Pages:\s*(\d+)", esegui("pdfinfo", str(pdf)).decode(), re.M).group(1))


def carica_vietate(percorso: Path) -> re.Pattern[bytes]:
    parole = [r.strip() for r in percorso.read_text(encoding="utf-8").splitlines()
              if r.strip() and not r.startswith("#")]
    if not parole:
        raise SystemExit(f"{percorso} è vuoto")
    return re.compile(b"|".join(re.escape(w.encode()) for w in parole), re.I)
