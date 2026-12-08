#!/usr/bin/env python3
"""Analizzatore delle proposte (container separato, SENZA accesso a Internet: parla solo con clamd).

Ciclo continuo:
1. Ogni file arrivato in quarantena:
   antivirus (clamd) → è un PDF? cifrato? troppe pagine? → pulizia e verifica (strumenti/pulizia.py)
   → antivirus anche sulla versione ripulita → esito «pronto» (in attesa dell'amministratore)
   oppure «scartato» con il motivo. L'ORIGINALE viene sempre cancellato: si tiene solo la copia
   ripulita, ed è l'unica che può essere pubblicata.
   Se l'antivirus non risponde o ha firme vecchie, il file resta in attesa (fail closed).
2. Ogni decisione dell'amministratore (da /admin): approva → pubblica in aggiunti/ e ricostruisce
   l'indice; rifiuta → cancella; ritira → toglie un documento già pubblicato.
3. Pulizia: proposte non decise dopo SCADENZA_GIORNI, esiti scartati dopo SCARTATI_GIORNI.

Nei log: solo un prefisso dell'id e l'esito (mai titoli, note o contenuti).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RADICE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RADICE))
sys.path.insert(0, str(RADICE / "strumenti"))
from app.quarantena import (GRUPPO_ALTRO, GRUPPO_MAX, ID, ID_PUBBLICO, TITOLO_MAX, TITOLO_MIN,  # noqa: E402
                            id_pubblico, leggi_json, scrivi_json, testo_pulito)
from indicizza import costruisci, pagine_di  # noqa: E402
from pulizia import carica_vietate, pagine, pulisci, sha256  # noqa: E402

log = logging.getLogger("analisi")

Q = Path(os.environ.get("QUARANTENA", "/quarantena"))
ARRIVI, ESITI, DECISIONI = Q / "arrivi", Q / "esiti", Q / "decisioni"
MANUALI = Path(os.environ.get("CARTELLA_MANUALI", "/manuali"))
AGGIUNTI = Path(os.environ.get("CARTELLA_AGGIUNTI", "/aggiunti"))
INDICE = Path(os.environ.get("INDICE", "/indice/indice.sqlite"))
CLAMD = (os.environ.get("CLAMD_HOST", "clamd"), int(os.environ.get("CLAMD_PORTA", "3310")))
FILE_VIETATE = Path(os.environ.get("VIETATE_FILE", "/run/secrets/parole_vietate"))
MAX_PAGINE = int(os.environ.get("MAX_PAGINE", "1500"))
FIRME_MAX_GIORNI = int(os.environ.get("FIRME_MAX_GIORNI", "4"))
SCADENZA_GIORNI = int(os.environ.get("SCADENZA_GIORNI", "30"))
SCARTATI_GIORNI = int(os.environ.get("SCARTATI_GIORNI", "7"))
ARRIVI_ORFANI_S = 3600          # .pdf senza .json (caricamento interrotto) dopo un'ora: via
PAUSA = 5
VIVO = Path("/tmp/vivo")


class AntivirusNonDisponibile(Exception):
    """clamd non raggiungibile o firme vecchie: tutta la coda resta in attesa (fail closed)."""


class FileNonAnalizzabile(Exception):
    """clamd risponde ma non riesce ad analizzare QUESTO file: solo questo viene scartato."""


# ───────────── antivirus ─────────────
def _clamd(comando: bytes, corpo=None, timeout: float = 180) -> bytes:
    try:
        with socket.create_connection(CLAMD, timeout=timeout) as s:
            s.sendall(b"z" + comando + b"\0")
            if corpo is not None:
                for blocco in corpo:
                    s.sendall(struct.pack(">I", len(blocco)) + blocco)
                s.sendall(struct.pack(">I", 0))
            risposta = b""
            while not risposta.endswith(b"\0") and len(risposta) < 4096:
                pezzo = s.recv(4096)
                if not pezzo:
                    break
                risposta += pezzo
    except OSError as e:
        raise AntivirusNonDisponibile(type(e).__name__) from e
    return risposta.rstrip(b"\0")


def controlla_firme() -> None:
    """Fail closed se clamd non risponde o se le firme sono più vecchie di FIRME_MAX_GIORNI."""
    v = _clamd(b"VERSION", timeout=10).decode(errors="replace")   # «ClamAV 1.5.5/27850/Mon Dec  8 08:24:01 2026»
    parti = v.split("/")
    if len(parti) < 3:
        raise AntivirusNonDisponibile("risposta VERSION inattesa")
    try:
        data = dt.datetime.strptime(" ".join(parti[2].split()), "%a %b %d %H:%M:%S %Y")
    except ValueError as e:
        raise AntivirusNonDisponibile("data delle firme illeggibile") from e
    if dt.datetime.now() - data > dt.timedelta(days=FIRME_MAX_GIORNI):
        raise AntivirusNonDisponibile("firme antivirus troppo vecchie")


def scansiona(pdf: Path) -> str | None:
    """None se pulito, altrimenti il nome della minaccia. Eccezione se l'antivirus non risponde."""
    def blocchi():
        with pdf.open("rb") as f:
            while b := f.read(1 << 16):
                yield b
    r = _clamd(b"INSTREAM", blocchi()).decode(errors="replace")
    if r.endswith(" OK"):
        return None
    m = re.match(r"^stream: (.{1,120}) FOUND$", r)
    if m:
        return m.group(1)
    if r.endswith("ERROR"):
        raise FileNonAnalizzabile(r[:80])
    raise AntivirusNonDisponibile("risposta inattesa: " + r[:80])


# ───────────── analisi di una proposta ─────────────
def adesso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def sha_pubblicati() -> tuple[set[str], set[str]]:
    """(sha256 dei documenti pubblicati, sha256 delle proposte già pronte)."""
    pub = {d.get("sha256") for d in catalogo(MANUALI) + catalogo(AGGIUNTI)}
    pronti = set()
    for j in ESITI.glob("*.json"):
        e = leggi_json(j) or {}
        if e.get("stato") == "pronto":
            pronti.add(e.get("sha256"))
    return pub, pronti


def analizza(id_: str, vietate) -> None:
    originale, modulo = ARRIVI / f"{id_}.pdf", ARRIVI / f"{id_}.json"
    meta = leggi_json(modulo)
    if meta is None or not originale.is_file():
        modulo.unlink(missing_ok=True)   # proposta incompleta: niente da analizzare
        originale.unlink(missing_ok=True)
        return
    esito = {k: meta.get(k) for k in ("id", "ricevuto", "titolo", "gruppo", "nota")}
    esito["id"] = id_

    def scarta(motivo: str) -> None:
        esito.update(stato="scartato", motivo=motivo, analizzato=adesso())
        log.info("proposta %s scartata", id_[:8])

    # Segnalino: se l'analisi di questo file fa cadere il processo (memoria, crash di qpdf…),
    # al riavvio il file viene scartato invece di ripetere all'infinito.
    segnalino = ARRIVI / f"{id_}.tentativo"
    if segnalino.exists():
        scarta("Il file ha bloccato l'analisi.")
        scrivi_json(ESITI / f"{id_}.json", esito)
        for f in (originale, modulo, segnalino):
            f.unlink(missing_ok=True)
        return
    segnalino.touch()
    try:
        minaccia = scansiona(originale)
        with originale.open("rb") as f:
            inizio = f.read(1024)
        if minaccia:
            scarta(f"L'antivirus ha trovato una minaccia ({minaccia}).")
        elif b"%PDF-" not in inizio:
            scarta("Il file non è un PDF.")
        elif subprocess.run(["qpdf", "--is-encrypted", "--", str(originale)], capture_output=True,
                            timeout=60).returncode == 0:
            scarta("Il PDF è protetto da password o cifrato.")
        else:
            n = pagine(originale)
            if n > MAX_PAGINE:
                scarta(f"Il PDF ha troppe pagine ({n}, massimo {MAX_PAGINE}).")
            else:
                with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
                    pulito = Path(tmp) / f"{id_}.pdf"
                    problemi = pulisci(originale, pulito, Path(tmp), vietate)
                    if problemi:
                        scarta("La pulizia non è riuscita: " + "; ".join(problemi) + ".")
                    elif minaccia := scansiona(pulito):
                        scarta(f"L'antivirus ha trovato una minaccia nella versione ripulita ({minaccia}).")
                    else:
                        impronta = sha256(pulito)
                        pubblicati, pronti = sha_pubblicati()
                        n_pulito = pagine(pulito)
                        if len(pagine_di(pulito)) != n_pulito:
                            scarta("Non è possibile leggere il testo di tutte le pagine.")
                        elif impronta in pubblicati:
                            scarta("Questo documento è già pubblicato.")
                        elif impronta in pronti:
                            scarta("Lo stesso documento è già in attesa di approvazione.")
                        else:
                            dest_tmp = ESITI / f".{id_}.pdf.tmp"
                            shutil.copyfile(pulito, dest_tmp)
                            os.chmod(dest_tmp, 0o640)
                            dest_tmp.replace(ESITI / f"{id_}.pdf")
                            esito.update(stato="pronto", pagine=n_pulito,
                                         byte=(ESITI / f"{id_}.pdf").stat().st_size, sha256=impronta,
                                         analizzato=adesso())
                            log.info("proposta %s pronta per l'approvazione", id_[:8])
    except AntivirusNonDisponibile:
        segnalino.unlink(missing_ok=True)   # non è colpa del file: si riprova più tardi
        raise
    except FileNonAnalizzabile:
        scarta("L'antivirus non è riuscito ad analizzare il file.")
    except (RuntimeError, subprocess.SubprocessError, OSError, ValueError, AttributeError):
        scarta("Il PDF è danneggiato o non leggibile.")
    scrivi_json(ESITI / f"{id_}.json", esito)
    for f in (originale, modulo, segnalino):   # l'originale non resta mai: solo la copia ripulita
        f.unlink(missing_ok=True)


# ───────────── pubblicazione ─────────────
def catalogo(cartella: Path) -> list[dict]:
    try:
        dati = json.loads((cartella / "catalogo.json").read_text(encoding="utf-8"))
        return dati if isinstance(dati, list) else []
    except (OSError, ValueError):
        return []


def _leggi(p: Path) -> bytes:
    try:
        return p.read_bytes()
    except FileNotFoundError:
        return b""


def testo_catalogo(voci: list[dict]) -> bytes:
    return json.dumps(voci, ensure_ascii=False, indent=1).encode("utf-8")


def firma_cataloghi(aggiunti: bytes | None = None) -> str:
    h = hashlib.sha256()
    h.update(_leggi(MANUALI / "catalogo.json") + b"\0")
    h.update((_leggi(AGGIUNTI / "catalogo.json") if aggiunti is None else aggiunti) + b"\0")
    return h.hexdigest()


def ricostruisci_indice(aggiunti: list[dict] | None = None) -> None:
    """Costruisce l'indice; con `aggiunti`, usa quel catalogo (non ancora salvato) per gli aggiunti.
    Errori (anche SystemExit dello strumento) diventano RuntimeError: l'indice vecchio resta."""
    agg = catalogo(AGGIUNTI) if aggiunti is None else aggiunti
    voci = [dict(d, percorso=MANUALI / f"{d['id']}.pdf") for d in catalogo(MANUALI)]
    voci += [dict(d, percorso=AGGIUNTI / f"{d['id']}.pdf") for d in agg]
    t0 = time.monotonic()
    try:
        n = costruisci(voci, INDICE, firma_cataloghi(None if aggiunti is None else testo_catalogo(agg)))
    except (Exception, SystemExit) as e:
        raise RuntimeError(f"indice non ricostruito: {e}") from None
    log.info("indice ricostruito: %d documenti, %d pagine, %.0f s", len(voci), n, time.monotonic() - t0)


def pubblica_catalogo(voci: list[dict]) -> None:
    """Prima l'indice nuovo (se fallisce non cambia nulla), poi il catalogo che lo descrive."""
    ricostruisci_indice(voci)
    salva_catalogo_aggiunti(voci)


def indice_aggiornato() -> bool:
    import sqlite3
    try:
        db = sqlite3.connect(f"file:{INDICE}?mode=ro", uri=True)
        try:
            r = db.execute("SELECT valore FROM meta WHERE chiave='firma'").fetchone()
        finally:
            db.close()
        return bool(r) and r[0] == firma_cataloghi()
    except sqlite3.Error:
        return False


def salva_catalogo_aggiunti(voci: list[dict]) -> None:
    tmp = AGGIUNTI / ".catalogo.json.tmp"
    tmp.write_bytes(testo_catalogo(voci))
    os.chmod(tmp, 0o644)
    tmp.replace(AGGIUNTI / "catalogo.json")


def applica(decisione: Path) -> None:
    d = leggi_json(decisione) or {}
    nome = decisione.stem
    azione = d.get("azione")
    try:
        if azione in ("approva", "rifiuta") and ID.match(nome):
            esito = leggi_json(ESITI / f"{nome}.json") or {}
            pdf = ESITI / f"{nome}.pdf"
            if azione == "approva" and esito.get("stato") == "pronto" and pdf.is_file():
                titolo = testo_pulito(str(d.get("titolo", "")), TITOLO_MAX)
                gruppo = testo_pulito(str(d.get("gruppo", "")), GRUPPO_MAX) or GRUPPO_ALTRO
                if len(titolo) < TITOLO_MIN:
                    raise ValueError("titolo troppo corto")
                pub = id_pubblico(nome)
                voci = [v for v in catalogo(AGGIUNTI) if v.get("id") != pub]
                tmp = AGGIUNTI / f".{pub}.pdf.tmp"
                shutil.copyfile(pdf, tmp)
                os.chmod(tmp, 0o644)
                tmp.replace(AGGIUNTI / f"{pub}.pdf")
                voci.append({"id": pub, "titolo": titolo, "gruppo": gruppo, "ai": d.get("ai") is True,
                             "pagine": esito["pagine"], "byte": esito["byte"], "sha256": esito["sha256"],
                             "approvato": adesso()})
                try:
                    pubblica_catalogo(voci)
                except RuntimeError:
                    (AGGIUNTI / f"{pub}.pdf").unlink(missing_ok=True)
                    raise
                log.info("proposta %s approvata come %s", nome[:8], pub)
            elif azione == "rifiuta":
                log.info("proposta %s rifiutata", nome[:8])
            pdf.unlink(missing_ok=True)
            (ESITI / f"{nome}.json").unlink(missing_ok=True)
        elif azione == "ritira" and ID_PUBBLICO.match(nome):
            voci = catalogo(AGGIUNTI)
            resto = [v for v in voci if v.get("id") != nome]
            if len(resto) != len(voci):
                pubblica_catalogo(resto)
                log.info("documento %s ritirato", nome)
            (AGGIUNTI / f"{nome}.pdf").unlink(missing_ok=True)
    except (Exception, SystemExit):
        log.exception("decisione %s non applicata", nome[:8])
    decisione.unlink(missing_ok=True)


# ───────────── pulizie periodiche ─────────────
def scadenze() -> None:
    ora = time.time()
    for j in ESITI.glob("*.json"):
        e = leggi_json(j) or {}
        giorni = SCARTATI_GIORNI if e.get("stato") == "scartato" else SCADENZA_GIORNI
        if ora - j.stat().st_mtime > giorni * 86400:
            (ESITI / f"{j.stem}.pdf").unlink(missing_ok=True)
            j.unlink(missing_ok=True)
            log.info("proposta %s scaduta", j.stem[:8])
    for f in list(ARRIVI.iterdir()) + list(ESITI.glob(".*.tmp")):
        if f.is_file() and ora - f.stat().st_mtime > ARRIVI_ORFANI_S:
            if f.suffix == ".pdf" and (ARRIVI / f"{f.stem}.json").exists():
                continue   # proposta completa in attesa dell'antivirus: resta
            if f.suffix == ".json" and (ARRIVI / f"{f.stem}.pdf").exists():
                continue
            f.unlink(missing_ok=True)


# ───────────── ciclo ─────────────
fermati = False


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: globals().__setitem__("fermati", True))
    # Elenco delle parole da non pubblicare mai: obbligatorio (fail closed). Se il file manca,
    # Docker monterebbe al suo posto una cartella vuota: qui ce ne accorgiamo e ci fermiamo.
    if not FILE_VIETATE.is_file():
        raise SystemExit(f"manca il file delle parole vietate: {FILE_VIETATE}")
    vietate = carica_vietate(FILE_VIETATE)
    for c in (ARRIVI, ESITI, DECISIONI, AGGIUNTI):
        if not c.is_dir():
            raise SystemExit(f"cartella mancante: {c}")

    def allinea_indice() -> None:
        # Anche dopo una nuova sincronizzazione di manuali/ o indice/ dal Mac: gli aggiunti non si perdono.
        if not indice_aggiornato():
            try:
                ricostruisci_indice()
            except RuntimeError as e:
                log.error("%s: resta l'indice precedente", e)
    allinea_indice()
    ultima_pulizia = 0.0
    avviso_av = 0.0
    while not fermati:
        VIVO.touch()
        for d in sorted(DECISIONI.glob("*.json")):
            applica(d)
        in_coda = sorted((p.stem for p in ARRIVI.glob("*.json") if ID.match(p.stem)),
                         key=lambda i: (ARRIVI / f"{i}.json").stat().st_mtime)
        if in_coda:
            try:
                controlla_firme()
                for id_ in in_coda:
                    if fermati:
                        break
                    analizza(id_, vietate)
                    VIVO.touch()
            except AntivirusNonDisponibile as e:
                if time.monotonic() - avviso_av > 600:
                    log.warning("antivirus non disponibile (%s): le proposte restano in attesa", e)
                    avviso_av = time.monotonic()
        if time.monotonic() - ultima_pulizia > 600:
            scadenze()
            allinea_indice()
            ultima_pulizia = time.monotonic()
        time.sleep(PAUSA)
    return 0


if __name__ == "__main__":
    sys.exit(main())
