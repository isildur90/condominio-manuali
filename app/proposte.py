"""Proposte di nuovi manuali (pubblico) e approvazione (/admin dietro Cloudflare Access).

Il sito NON apre né analizza i PDF: controlla solo che la richiesta sia lecita (Origin, Turnstile,
limiti, dimensione, firma «%PDF-») e salva il file in quarantena con un nome casuale. Antivirus,
pulizia e pubblicazione li fa l'analizzatore (analisi/lavoratore.py), in un container senza rete.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import re
import threading
import time
import urllib.parse

from .quarantena import (GRUPPO_ALTRO, GRUPPO_MAX, ID, ID_PUBBLICO, NOTA_MAX, TITOLO_MAX, TITOLO_MIN,
                         leggi_json, nuovo_id, occupazione, scrivi_json, testo_pulito)

log = logging.getLogger("condominio.proposte")
ANTEPRIMA = re.compile(r"^/admin/anteprima/([0-9a-f]{32})\.pdf$")
MAX_INTESTAZIONE = 2048
TEMPO_CARICAMENTO = 300
CARICAMENTI_INSIEME = 2
CHIUDI = [("Connection", "close")]   # risposta prima di leggere il corpo: la connessione si chiude


class Proposte:
    """Mixin di App: usa self.c, self._json, self._rispondi, self.ip_client, self._turnstile_ok."""

    def _init_proposte(self, limitatore_cls):
        self.posti_proposte = threading.BoundedSemaphore(CARICAMENTI_INSIEME)
        self.limiti_proposte = limitatore_cls(per_10min=2, per_giorno=self.c.proposte_ip_giorno)
        self._oggi_lock = threading.Lock()
        self._oggi = ("", 0)

    # ───────────── cartelle ─────────────
    @property
    def q_arrivi(self):
        return self.c.quarantena / "arrivi"

    @property
    def q_esiti(self):
        return self.c.quarantena / "esiti"

    @property
    def q_decisioni(self):
        return self.c.quarantena / "decisioni"

    def gruppi_proposta(self) -> list[str]:
        gruppi = list(dict.fromkeys(d[2] for d in self.documenti))
        return [g for g in gruppi if g != GRUPPO_ALTRO] + [GRUPPO_ALTRO]

    def _conta_oggi(self) -> bool:
        oggi = dt.date.today().isoformat()
        with self._oggi_lock:
            giorno, n = self._oggi
            if giorno != oggi:
                n = 0
            if n >= self.c.proposte_giorno:
                return False
            self._oggi = (oggi, n + 1)
            return True

    @staticmethod
    def _intestazione(environ, nome: str) -> str | None:
        grezzo = environ.get(nome, "")
        if len(grezzo) > MAX_INTESTAZIONE:
            return None
        try:
            return urllib.parse.unquote(grezzo, errors="strict")
        except UnicodeDecodeError:
            return None

    # ───────────── caricamento pubblico ─────────────
    def _proposta(self, environ, start):
        t0 = time.monotonic()

        def no(stato: str, messaggio: str, evento: str | None = None):
            if evento:
                self._evento_proposta(evento, t0)
            return self._rispondi(start, stato, json.dumps({"errore": messaggio}, ensure_ascii=False).encode(),
                                  "application/json; charset=utf-8", extra=CHIUDI)

        if environ.get("HTTP_ORIGIN") != self.c.origine:
            return no("403 Forbidden", "Origine non consentita.")
        if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/pdf":
            return no("415 Unsupported Media Type", "Si possono proporre solo file PDF.")
        try:
            lung = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            lung = 0
        mb = self.c.max_pdf_byte // (1024 * 1024)
        if lung <= 0:
            return no("411 Length Required", "Richiesta non valida.")
        if lung > self.c.max_pdf_byte:
            return no("413 Content Too Large", f"Il file è troppo grande: il massimo è {mb} MB.")
        ip = self.ip_client(environ)
        if ip is None:
            return no("403 Forbidden", "Richiesta non consentita.")
        titolo, gruppo, nota = (self._intestazione(environ, k) for k in ("HTTP_X_TITOLO", "HTTP_X_GRUPPO", "HTTP_X_NOTA"))
        token = environ.get("HTTP_X_TURNSTILE", "")
        if titolo is None or gruppo is None or nota is None or len(token) > 4096:
            return no("400 Bad Request", "Richiesta non valida.")
        titolo = testo_pulito(titolo, TITOLO_MAX)
        nota = testo_pulito(nota, NOTA_MAX, righe=True)
        gruppo = testo_pulito(gruppo, GRUPPO_MAX)
        if gruppo not in self.gruppi_proposta():
            gruppo = GRUPPO_ALTRO
        if len(titolo) < TITOLO_MIN:
            return no("400 Bad Request", "Scriva in poche parole di che documento si tratta.")
        if not self.posti_proposte.acquire(blocking=False):
            return no("503 Service Unavailable", "Ci sono altri caricamenti in corso. Riprovi fra qualche minuto.",
                      "occupato")
        try:
            n, byte = occupazione(self.q_arrivi, self.q_esiti)
            if n >= self.c.proposte_in_attesa or byte + lung > self.c.quarantena_max_byte:
                return no("503 Service Unavailable", "Ci sono già molte proposte da controllare. "
                          "Riprovi fra qualche giorno.", "quarantena_piena")
            if self.c.turnstile_segreto and not self._turnstile_ok(token, ip, "proposta"):
                return no("403 Forbidden", "Qualcosa non ha funzionato. Ricarichi la pagina e riprovi.", "turnstile_ko")
            if not self.limiti_proposte.consenti(ip):
                return no("429 Too Many Requests", "Ha già proposto diversi file. Riprovi domani.", "limite_ip")
            if not self._conta_oggi():
                return no("503 Service Unavailable", "Per oggi sono arrivate molte proposte. Riprovi domani.",
                          "limite_giorno")
            id_ = nuovo_id()
            parziale = self.q_arrivi / f".{id_}.part"
            ok = False
            try:
                ok = self._ricevi(environ["wsgi.input"], parziale, lung)
                if ok:
                    parziale.replace(self.q_arrivi / f"{id_}.pdf")
                    scrivi_json(self.q_arrivi / f"{id_}.json", {
                        "id": id_, "ricevuto": dt.date.today().isoformat(),
                        "titolo": titolo, "gruppo": gruppo, "nota": nota})
            finally:
                if not ok:
                    parziale.unlink(missing_ok=True)
            if not ok:
                return no("400 Bad Request", "Il file non è un PDF valido oppure il caricamento si è interrotto.",
                          "non_pdf")
            self._evento_proposta("ricevuta", t0, lung)
            return self._json(start, "200 OK", {"ok": True})
        finally:
            self.posti_proposte.release()

    @staticmethod
    def _ricevi(entrata, dest, lung: int) -> bool:
        """Copia esattamente `lung` byte in `dest`; False se non è un PDF o se il flusso si interrompe."""
        scadenza = time.monotonic() + TEMPO_CARICAMENTO
        letti = 0
        with open(dest, "xb") as f:
            while letti < lung:
                if time.monotonic() > scadenza:
                    return False
                blocco = entrata.read(min(1 << 16, lung - letti))
                if not blocco:
                    return False
                if letti == 0 and b"%PDF-" not in blocco[:1024]:
                    return False
                f.write(blocco)
                letti += len(blocco)
        dest.chmod(0o640)
        return True

    @staticmethod
    def _evento_proposta(esito: str, t0: float, byte: int = 0):
        log.info(json.dumps({"evento": "proposta", "esito": esito, "ms": int((time.monotonic() - t0) * 1000),
                             "kb": byte // 1024}))

    # ───────────── /admin ─────────────
    def _admin(self, environ, start, metodo: str, percorso: str):
        if self.access.email(environ.get("HTTP_CF_ACCESS_JWT_ASSERTION", "")) is None:
            log.warning("accesso a /admin negato")
            return self._rispondi(start, "403 Forbidden", b"Accesso negato.", "text/plain; charset=utf-8")
        if percorso in ("/admin", "/admin/"):
            if metodo not in ("GET", "HEAD"):
                return self._405(start, "GET, HEAD")
            return self._rispondi(start, "200 OK", self.pagina_admin, "text/html; charset=utf-8")
        if percorso == "/admin/api/stato":
            if metodo != "GET":
                return self._405(start, "GET")
            return self._json(start, "200 OK", self._stato_admin())
        if percorso == "/admin/api/decisione":
            if metodo != "POST":
                return self._405(start, "POST")
            return self._decisione(environ, start)
        m = ANTEPRIMA.match(percorso)
        if m and metodo in ("GET", "HEAD"):
            p = self.q_esiti / f"{m.group(1)}.pdf"
            if p.is_file():
                return self._invia_pdf(start, p, m.group(1), metodo == "HEAD", cache="no-store")
        return self._rispondi(start, "404 Not Found", b"Non trovato", "text/plain; charset=utf-8")

    def _catalogo_aggiunti(self) -> list[dict]:
        try:
            dati = json.loads((self.c.cartella_aggiunti / "catalogo.json").read_text(encoding="utf-8"))
            return dati if isinstance(dati, list) else []
        except (OSError, ValueError):
            return []

    def _stato_admin(self) -> dict:
        in_attesa = {p.stem for p in self.q_decisioni.glob("*.json")}
        pronti, scartati = [], []
        for j in self.q_esiti.glob("*.json"):
            if not ID.match(j.stem):
                continue
            e = leggi_json(j) or {}
            voce = {k: e.get(k) for k in ("id", "ricevuto", "titolo", "gruppo", "nota", "pagine", "byte",
                                          "motivo", "analizzato")}
            voce["id"] = j.stem
            voce["in_lavorazione"] = j.stem in in_attesa
            (pronti if e.get("stato") == "pronto" else scartati).append(voce)
        pronti.sort(key=lambda v: v.get("analizzato") or "")
        scartati.sort(key=lambda v: v.get("analizzato") or "", reverse=True)
        pubblicati = [{k: v.get(k) for k in ("id", "titolo", "gruppo", "ai", "pagine", "byte", "approvato")}
                      | {"in_lavorazione": v.get("id") in in_attesa}
                      for v in self._catalogo_aggiunti()]
        in_analisi = sum(1 for p in self.q_arrivi.glob("*.json") if ID.match(p.stem))
        return {"in_analisi": in_analisi, "pronti": pronti, "scartati": scartati,
                "pubblicati": pubblicati, "gruppi": self.gruppi_proposta()}

    def _decisione(self, environ, start):
        if environ.get("HTTP_ORIGIN") != self.c.origine:
            return self._json(start, "403 Forbidden", {"errore": "Origine non consentita."})
        if environ.get("CONTENT_TYPE", "").split(";")[0].strip() != "application/json":
            return self._json(start, "415 Unsupported Media Type", {"errore": "Formato non supportato."})
        try:
            lung = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            lung = 0
        if not 0 < lung <= 4096:
            return self._json(start, "413 Content Too Large", {"errore": "Richiesta troppo grande."})
        try:
            d = json.loads(environ["wsgi.input"].read(lung))
            id_, azione = d["id"], d["azione"]
            if not isinstance(id_, str) or not isinstance(azione, str):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._json(start, "400 Bad Request", {"errore": "Richiesta non valida."})
        if azione in ("approva", "rifiuta") and ID.match(id_):
            esito = leggi_json(self.q_esiti / f"{id_}.json") or {}
            if azione == "approva" and esito.get("stato") != "pronto":
                return self._json(start, "409 Conflict", {"errore": "La proposta non è pronta."})
            if azione == "rifiuta" and not esito:
                return self._json(start, "404 Not Found", {"errore": "Proposta non trovata."})
            decisione = {"azione": azione}
            if azione == "approva":
                titolo = testo_pulito(str(d.get("titolo", "")), TITOLO_MAX)
                gruppo = testo_pulito(str(d.get("gruppo", "")), GRUPPO_MAX) or GRUPPO_ALTRO
                if len(titolo) < TITOLO_MIN:
                    return self._json(start, "400 Bad Request", {"errore": "Titolo troppo corto."})
                decisione.update(titolo=titolo, gruppo=gruppo, ai=d.get("ai") is True)
        elif azione == "ritira" and ID_PUBBLICO.match(id_):
            if not any(v.get("id") == id_ for v in self._catalogo_aggiunti()):
                return self._json(start, "404 Not Found", {"errore": "Documento non trovato."})
            decisione = {"azione": "ritira"}
        else:
            return self._json(start, "400 Bad Request", {"errore": "Richiesta non valida."})
        scrivi_json(self.q_decisioni / f"{id_}.json", decisione)
        log.info(json.dumps({"evento": "admin", "azione": azione, "id": id_[:8]}))
        return self._json(start, "200 OK", {"ok": True})
