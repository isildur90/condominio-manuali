"""Applicazione WSGI (servita da gunicorn). Nessun framework: poche rotte, tutte esplicite.

Rotte:  GET /            pagina con elenco manuali e modulo domande
        GET /static/...   due file fissi (CSS, JS), nessun accesso al filesystem dall'URL
        GET /manuali/<id>.pdf
        POST /api/domanda
        GET /salute
Tutto il resto: 404. Metodi non previsti: 405.
"""
from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

import anthropic

from . import config as cfgmod
from .ia import nuovo_client, rispondi, stima_token_in
from .limiti import Limitatore
from .ricerca import apri, cerca, parole_chiave
from .spesa import Spesa, TettoRaggiunto

log = logging.getLogger("condominio")
STATICI = Path(__file__).resolve().parent / "static"
ID_PDF = re.compile(r"^/manuali/([a-z0-9][a-z0-9-]{0,59})\.pdf$")
MAX_CORPO = 4096
DOMANDA_MIN, DOMANDA_MAX = 3, 500
CODICE_SORGENTE = os.environ.get("CODICE_SORGENTE", "https://github.com/isildur90/condominio-manuali")
ESEMPI = (
    "Sul display della pompa di calore c'è scritto E20: cosa vuol dire?",
    "Non esce più l'acqua calda: cosa posso controllare?",
    "Il fancoil gocciola acqua: cosa devo fare?",
    "Come si pulisce il filtro del fancoil?",
    "Come accendo il raffrescamento d'estate?",
)
TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def intestazioni_sicurezza(turnstile: bool) -> list[tuple[str, str]]:
    cf = "https://challenges.cloudflare.com"
    script = f"'self' {cf}" if turnstile else "'self'"
    frame = cf if turnstile else "'none'"
    csp = ("default-src 'none'; "
           f"script-src {script}; frame-src {frame}; "
           "style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'none'; "
           "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    return [
        ("Content-Security-Policy", csp),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "same-origin"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ]


class App:
    def __init__(self, c: cfgmod.Config, api_key: str):
        self.c = c
        self.db = apri(c.indice)
        self.documenti = self.db.execute(
            "SELECT id, titolo, gruppo, pagine, byte, ai FROM documenti AS d "  # ordine del catalogo.toml
            "ORDER BY (SELECT MIN(rowid) FROM documenti WHERE gruppo = d.gruppo), d.rowid").fetchall()
        self.ids = {r[0] for r in self.documenti}
        for d in self.ids:
            if not (c.cartella_manuali / f"{d}.pdf").is_file():
                raise SystemExit(f"PDF mancante per {d}")
        self.client = nuovo_client(api_key, c.proxy_uscita)
        self.spesa = Spesa(c.db_uso, c.tetto_giorno_micro, c.tetto_mese_micro, c.domande_giorno)
        self.limiti = Limitatore(c.limite_ip_10min, c.limite_ip_giorno)
        self.sicurezza = intestazioni_sicurezza(c.turnstile_segreto is not None)
        self.statici = {
            "/static/stile.css": ((STATICI / "stile.css").read_bytes(), "text/css; charset=utf-8"),
            "/static/app.js": ((STATICI / "app.js").read_bytes(), "text/javascript; charset=utf-8"),
            "/favicon.svg": ((STATICI / "icona.svg").read_bytes(), "image/svg+xml"),
        }
        # Versione dal contenuto (?v=...): a ogni modifica cambia l'URL, così né Cloudflare né il
        # browser possono servire una copia vecchia di CSS/JS insieme alla pagina nuova.
        self.versione = {k: hashlib.sha256(v[0]).hexdigest()[:12] for k, v in self.statici.items()}
        self.pagina_html = self._pagina().encode()
        self.apri_url = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": c.proxy_uscita} if c.proxy_uscita else {}))

    # ───────────── risposta HTTP ─────────────
    def _rispondi(self, start, stato: str, corpo: bytes, tipo: str, extra=(), cache="no-store"):
        h = [("Content-Type", tipo), ("Content-Length", str(len(corpo))), ("Cache-Control", cache)]
        start(stato, h + list(extra) + self.sicurezza)
        return [corpo]

    def _json(self, start, stato: str, dati: dict):
        return self._rispondi(start, stato, json.dumps(dati, ensure_ascii=False).encode(),
                              "application/json; charset=utf-8")

    def __call__(self, environ, start):
        metodo, percorso = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "")
        try:
            if percorso == "/":
                if metodo not in ("GET", "HEAD"):
                    return self._405(start, "GET, HEAD")
                return self._rispondi(start, "200 OK", self.pagina_html, "text/html; charset=utf-8")
            if percorso in self.statici:
                if metodo not in ("GET", "HEAD"):
                    return self._405(start, "GET, HEAD")
                corpo, tipo = self.statici[percorso]
                return self._rispondi(start, "200 OK", corpo, tipo, cache="public, max-age=3600")
            if percorso in ("/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
                return self._rispondi(start, "204 No Content", b"", "text/plain", cache="public, max-age=86400")
            if percorso == "/salute":
                self.db.execute("SELECT 1").fetchone()
                return self._rispondi(start, "200 OK", b"ok", "text/plain; charset=utf-8")
            if percorso == "/api/domanda":
                if metodo != "POST":
                    return self._405(start, "POST")
                return self._domanda(environ, start)
            m = ID_PDF.match(percorso)
            if m and m.group(1) in self.ids:
                if metodo not in ("GET", "HEAD"):
                    return self._405(start, "GET, HEAD")
                return self._pdf(start, m.group(1), metodo == "HEAD")
            return self._rispondi(start, "404 Not Found", b"Non trovato", "text/plain; charset=utf-8")
        except Exception:
            log.exception("errore interno")
            return self._rispondi(start, "500 Internal Server Error", b"Errore interno", "text/plain; charset=utf-8")

    def _405(self, start, consentiti: str):
        return self._rispondi(start, "405 Method Not Allowed", b"Metodo non consentito",
                              "text/plain; charset=utf-8", extra=[("Allow", consentiti)])

    def _pdf(self, start, mid: str, solo_testa: bool):
        p = self.c.cartella_manuali / f"{mid}.pdf"
        dim = p.stat().st_size
        # CSP minima: una CSP con object-src/default-src 'none' può impedire al visualizzatore PDF
        # del browser di funzionare. I PDF sono già privi di JavaScript e azioni (prepara_manuali.py).
        sicurezza_pdf = [(k, v) for k, v in self.sicurezza if k != "Content-Security-Policy"]
        sicurezza_pdf.append(("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"))
        start("200 OK", [("Content-Type", "application/pdf"), ("Content-Length", str(dim)),
                         ("Content-Disposition", f'inline; filename="{mid}.pdf"'),
                         ("Cache-Control", "public, max-age=86400")] + sicurezza_pdf)
        if solo_testa:
            return [b""]
        f = p.open("rb")
        return _file_wrapper(f)

    # ───────────── domande ─────────────
    def ip_client(self, environ) -> str | None:
        remoto = environ.get("REMOTE_ADDR", "")
        if self.c.proxy_fidato is None:
            return remoto if os.environ.get("SVILUPPO") == "1" else None
        try:
            if ipaddress.ip_address(remoto) != self.c.proxy_fidato:
                return None  # solo Caddy deve poterci parlare
            xff = environ.get("HTTP_X_FORWARDED_FOR", "").strip()
            return str(ipaddress.ip_address(xff))  # hop singolo impostato da Caddy da CF-Connecting-IP
        except ValueError:
            return None

    def _domanda(self, environ, start):
        t0 = time.monotonic()
        if environ.get("HTTP_ORIGIN") != self.c.origine:
            return self._json(start, "403 Forbidden", {"errore": "Origine non consentita."})
        if environ.get("CONTENT_TYPE", "").split(";")[0].strip() != "application/json":
            return self._json(start, "415 Unsupported Media Type", {"errore": "Formato non supportato."})
        try:
            lung = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            lung = -1
        if not 0 < lung <= MAX_CORPO:
            return self._json(start, "413 Content Too Large", {"errore": "Richiesta troppo grande."})
        ip = self.ip_client(environ)
        if ip is None:
            return self._json(start, "403 Forbidden", {"errore": "Richiesta non consentita."})
        try:
            dati = json.loads(environ["wsgi.input"].read(lung))
            domanda = dati["domanda"]
            token_ts = dati.get("turnstile", "")
            if not isinstance(domanda, str) or not isinstance(token_ts, str) or len(token_ts) > 4096:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._json(start, "400 Bad Request", {"errore": "Richiesta non valida."})
        domanda = " ".join(domanda.split())
        if not DOMANDA_MIN <= len(domanda) <= DOMANDA_MAX:
            return self._json(start, "400 Bad Request",
                              {"errore": f"La domanda deve avere fra {DOMANDA_MIN} e {DOMANDA_MAX} caratteri."})
        if self.c.turnstile_segreto and not self._turnstile_ok(token_ts, ip):
            self._registra("turnstile_ko", t0)
            return self._json(start, "403 Forbidden", {"errore": "Qualcosa non ha funzionato. Ricarichi la pagina e riprovi."})
        if not self.limiti.consenti(ip):
            self._registra("limite_ip", t0)
            return self._json(start, "429 Too Many Requests",
                              {"errore": "Ha fatto molte domande di seguito. Aspetti qualche minuto e riprovi."})
        if not parole_chiave(domanda):
            return self._json(start, "200 OK", {"segmenti": [{"testo": "Scriva una domanda più precisa "
                              "(per esempio il codice d'errore che vede sul display).", "fonti": []}], "fonti": []})
        pagine = cerca(self.db, domanda, quante=self.c.pagine_per_domanda)
        if not pagine:
            self._registra("nessuna_pagina", t0)
            return self._json(start, "200 OK", {"segmenti": [{"testo": "Nei manuali disponibili non ho trovato "
                              "nulla su questo argomento.", "fonti": []}], "fonti": []})
        prenotato = self._costo(stima_token_in(domanda, pagine), self.c.max_token)
        try:
            giorno = self.spesa.prenota(prenotato)
        except TettoRaggiunto as e:
            self._registra(f"tetto_{e}", t0)
            return self._json(start, "503 Service Unavailable",
                              {"errore": "Per oggi sono state fatte troppe domande. Riprovi domani."})
        try:
            r = rispondi(self.client, self.c.modello, self.c.sforzo, self.c.max_token, domanda, pagine)
        except anthropic.RateLimitError:
            self.spesa.conferma(giorno, prenotato, 0)
            self._registra("api_429", t0)
            return self._json(start, "503 Service Unavailable", {"errore": "In questo momento ci sono troppe domande. Riprovi fra qualche minuto."})
        except anthropic.APIStatusError as e:
            if 400 <= e.status_code < 500:
                self.spesa.conferma(giorno, prenotato, 0)  # richiesta respinta: nessun costo
            # 5xx: esito incerto, la prenotazione resta per prudenza.
            log.error("errore API %s (request_id=%s)", e.status_code, getattr(e, "request_id", None))
            self._registra(f"api_{e.status_code}", t0)
            return self._json(start, "502 Bad Gateway", {"errore": "In questo momento non riesco a rispondere. "
                              "Riprovi fra qualche minuto."})
        except anthropic.APIConnectionError:
            # Timeout o rete: esito incerto, la prenotazione resta per prudenza.
            log.error("API non raggiungibile")
            self._registra("api_errore", t0)
            return self._json(start, "502 Bad Gateway", {"errore": "In questo momento non riesco a rispondere. Riprovi fra qualche minuto."})
        costo = self._costo(r.token_in, r.token_out)
        self.spesa.conferma(giorno, prenotato, costo)
        self._registra("rifiutata" if r.rifiutata else "ok", t0, r.token_in, r.token_out, costo)
        if r.rifiutata or not r.segmenti:
            return self._json(start, "200 OK", {"segmenti": [{"testo": "Non posso rispondere a questa domanda: "
                              "provi a riformularla su un impianto o un apparecchio di casa di cui ci sono i manuali.", "fonti": []}], "fonti": []})
        return self._json(start, "200 OK", risposta_pubblica(r))

    def _costo(self, token_in: int, token_out: int) -> int:
        """Micro-dollari, arrotondati per eccesso."""
        return int(token_in * self.c.prezzo_input_mtok + token_out * self.c.prezzo_output_mtok) + 1

    def _turnstile_ok(self, token: str, ip: str) -> bool:
        if not token:
            return False
        corpo = urllib.parse.urlencode({"secret": self.c.turnstile_segreto, "response": token,
                                        "remoteip": ip}).encode()
        try:
            with self.apri_url.open(urllib.request.Request(TURNSTILE_URL, data=corpo, method="POST"),
                                    timeout=8) as resp:
                esito = json.loads(resp.read(65536))
        except Exception:
            log.warning("verifica Turnstile non riuscita (rete)")
            return False  # fail closed
        atteso = urllib.parse.urlsplit(self.c.origine).hostname
        return esito.get("success") is True and esito.get("hostname") == atteso

    @staticmethod
    def _registra(esito: str, t0: float, tin: int = 0, tout: int = 0, micro: int = 0):
        # Niente IP, niente testo delle domande: solo esito, durata, token e costo.
        log.info(json.dumps({"evento": "domanda", "esito": esito, "ms": int((time.monotonic() - t0) * 1000),
                             "token_in": tin, "token_out": tout, "usd": round(micro / 1e6, 4)}))

    # ───────────── pagina ─────────────
    def _pagina(self) -> str:
        e = html.escape
        gruppi: dict[str, list] = {}
        for d in self.documenti:
            gruppi.setdefault(d[2], []).append(d)
        # Prima la pompa di calore, poi i fancoil, poi comandi e accessori, poi gli altri apparecchi.
        ordine = {"pompa": 0, "fancoil": 1, "comandi": 2}
        gruppi = dict(sorted(gruppi.items(), key=lambda kv: ordine.get(chiave_gruppo(kv[0]), 3)))
        elenco = []
        for g, docs in gruppi.items():
            righe = "".join(
                f'<li><a class="doc" href="/manuali/{e(d[0])}.pdf">'
                f'<span class="doc-icona" aria-hidden="true">PDF</span>'
                f'<span class="doc-testo"><span class="doc-titolo">{e(d[1])}</span>'
                f'<span class="doc-meta">{d[3]} {"pagina" if d[3] == 1 else "pagine"} · {dimensione(d[4])}'
                f'{"" if d[5] else " · solo da guardare (non letto dall&#39;assistente)"}</span></span></a></li>'
                for d in docs)
            elenco.append(f'<details class="gruppo"><summary>{icona_gruppo(g)}'
                          f'<span class="gruppo-nome">{e(g)}</span>'
                          f'<span class="conta">{len(docs)}</span></summary><ul class="docs">{righe}</ul></details>')
        totale = len(self.documenti)
        conosco = "".join(
            f'<li>{icona_gruppo(g)}<span><strong>{e(g)}</strong>'
            f'<span class="doc-meta">{len(docs)} {"documento" if len(docs) == 1 else "documenti"}</span></span></li>'
            for g, docs in gruppi.items())
        # Turnstile discreto: invisibile salvo quando Cloudflare chiede davvero un'interazione,
        # largo quanto il modulo, in italiano, tema automatico (chiaro/scuro come il telefono).
        widget = (f'<div class="cf-turnstile" data-sitekey="{e(self.c.turnstile_sitekey)}" '
                  'data-action="domanda" data-appearance="interaction-only" data-size="flexible" '
                  'data-callback="turnstileOk" data-before-interactive-callback="turnstileTocco" '
                  'data-error-callback="turnstileErrore" '
                  'data-theme="auto" data-language="it"></div>'
                  '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
                  if self.c.turnstile_segreto else "")
        esempi = "".join(f'<li><button type="button" class="esempio">{e(x)}</button></li>' for x in ESEMPI)
        return f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#0b5cad" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0f1720" media="(prefers-color-scheme: dark)">
<title>Aiuto per impianti e apparecchi di casa</title>
<link rel="icon" href="/favicon.svg?v={self.versione["/favicon.svg"]}" type="image/svg+xml">
<link rel="stylesheet" href="/static/stile.css?v={self.versione["/static/stile.css"]}"></head>
<body>
<a class="salta" href="#domanda">Vai alla domanda</a>
<header class="testata"><div class="contenitore testata-riga">
<svg class="logo" viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="14"/><path d="M14 34 32 18l18 16v16H38V38H26v12H14z"/></svg>
<span class="testata-nome">Assistente impianti di casa</span>
</div></header>
<main class="contenitore">
<section class="eroe">
<h1>Aiuto per gli impianti e gli apparecchi di casa</h1>
<p class="intro">Scriva con parole sue cosa succede. Le rispondo leggendo i manuali caricati
e le dico dove l'ho letto.</p>
</section>
<div class="griglia">
<div class="colonna-principale">
<section class="scheda domanda" aria-labelledby="titolo-domanda">
<form id="modulo" autocomplete="off">
<label id="titolo-domanda" for="domanda">Cosa succede?</label>
<textarea id="domanda" name="domanda" maxlength="{DOMANDA_MAX}" minlength="{DOMANDA_MIN}" rows="3" required
 enterkeyhint="send" placeholder="Per esempio: sul display c'è scritto E20"></textarea>
{widget}
<button type="submit" class="principale">Chiedi</button>
</form>
<div id="risposta" aria-live="polite"></div>
</section>
<section class="esempi" aria-labelledby="titolo-esempi">
<h2 id="titolo-esempi">Oppure tocchi un esempio</h2>
<ul>{esempi}</ul>
</section>
</div>
<aside class="colonna-laterale">
<section class="scheda conosco" aria-labelledby="titolo-conosco">
<h2 id="titolo-conosco">Manuali caricati</h2>
<ul class="gruppi">{conosco}</ul>
<a class="collegamento-freccia" href="#manuali">Vedi e scarica tutti i {totale} documenti</a>
</section>
<section class="avviso" role="note" aria-labelledby="titolo-avviso">
<h2 id="titolo-avviso"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 1 21h22L12 2zm1 15h-2v2h2v-2zm0-7h-2v5h2v-5z"/></svg>In caso di pericolo</h2>
<p>Se sente odore di bruciato, vede fumo o acqua che esce in quantità: <strong>spenga
l'apparecchio dall'interruttore e chiami un tecnico</strong>. Non apra l'apparecchio.</p>
</section>
</aside>
</div>
<section class="manuali" id="manuali" aria-labelledby="titolo-manuali">
<h2 id="titolo-manuali">Tutti i manuali <span class="conta">{totale}</span></h2>
<p class="nota">Tocchi un gruppo per vedere i documenti, poi un documento per aprirlo o scaricarlo.</p>
{"".join(elenco)}
</section>
</main>
<footer class="piede"><div class="contenitore">
<p><strong>Privacy.</strong> La domanda e le pagine di manuale pertinenti vengono inviate ad Anthropic
(il fornitore dell'intelligenza artificiale) per preparare la risposta: non scriva nomi, numeri di
telefono o altri dati personali. Il servizio non conserva le domande né l'indirizzo IP.</p>
<p>Le risposte sono preparate automaticamente e possono contenere errori: in caso di dubbio controlli
la pagina del manuale indicata o chieda a un tecnico. I manuali sono del costruttore (Olimpia
Splendid) e sono condivisi per uso dei condomini.</p>
<p>Software libero (licenza AGPL-3.0): <a href="{e(CODICE_SORGENTE)}" rel="noopener">codice sorgente</a>.</p>
</div></footer>
<script src="/static/app.js?v={self.versione["/static/app.js"]}"></script></body></html>"""


def dimensione(byte: int) -> str:
    if byte < 1048576:
        return f"{max(1, round(byte / 1024))} KB"
    return f"{byte / 1048576:.1f} MB".replace(".", ",")


_ICONE = {
    # Icone semplici in linea (nessuna risorsa esterna, compatibili con la CSP).
    "pompa": '<path d="M4 4h16v12H4z" fill="none" stroke="currentColor" stroke-width="2"/>'
             '<circle cx="14" cy="10" r="3.5" fill="none" stroke="currentColor" stroke-width="2"/>'
             '<path d="M7 7h3M7 10h3M7 13h3M6 16v4M18 16v4" stroke="currentColor" stroke-width="2"/>',
    "fancoil": '<path d="M3 6h18v8H3z" fill="none" stroke="currentColor" stroke-width="2"/>'
               '<path d="M6 17c1 1.5 2 1.5 3 0M11 17c1 1.5 2 1.5 3 0M16 17c1 1.5 2 1.5 3 0M6 10h12" '
               'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    "altro": '<path d="M6 2h8l4 4v16H6z" fill="none" stroke="currentColor" stroke-width="2" '
             'stroke-linejoin="round"/><path d="M14 2v4h4M9 12h6M9 16h6" fill="none" stroke="currentColor" '
             'stroke-width="2"/>',
    "comandi": '<rect x="6" y="2" width="12" height="20" rx="2" fill="none" stroke="currentColor" stroke-width="2"/>'
               '<path d="M9 6h6v4H9z" fill="currentColor"/><circle cx="12" cy="16" r="2" fill="currentColor"/>',
}


def chiave_gruppo(nome: str) -> str:
    n = nome.lower()
    if "pompa" in n:
        return "pompa"
    if "fancoil" in n:
        return "fancoil"
    return "comandi" if ("comand" in n or "accessori" in n) else "altro"


def icona_gruppo(nome: str) -> str:
    return f'<svg class="icona-gruppo" viewBox="0 0 24 24" aria-hidden="true">{_ICONE[chiave_gruppo(nome)]}</svg>'


def senza_formattazione(testo: str) -> str:
    """Toglie i segni di markdown che il modello a volte usa comunque (la pagina mostra testo puro)."""
    testo = testo.replace("**", "").replace("__", "")
    return re.sub(r"(?m)^[ \t]*#{1,6}[ \t]+", "", testo)


def risposta_pubblica(r) -> dict:
    """Solo le pagine effettivamente citate, numerate 1..n nell'ordine in cui compaiono."""
    nuovi: dict[int, int] = {}
    for seg in r.segmenti:
        for i in seg.fonti:
            nuovi.setdefault(i, len(nuovi))
    fonti = [None] * len(nuovi)
    for vecchio, nuovo in nuovi.items():
        p = r.pagine[vecchio]
        fonti[nuovo] = {"titolo": p.titolo, "riferimento": p.riferimento,
                        "url": f"/manuali/{p.doc_id}.pdf#page={p.pagina}"}
    return {"segmenti": [{"testo": senza_formattazione(seg.testo), "fonti": [nuovi[i] for i in seg.fonti]} for seg in r.segmenti],
            "fonti": fonti, "troncata": r.troncata}


def _file_wrapper(f, blocco: int = 1 << 16):
    try:
        while True:
            dati = f.read(blocco)
            if not dati:
                break
            yield dati
    finally:
        f.close()


def crea_app() -> App:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    c = cfgmod.carica()
    chiave = cfgmod._segreto(os.environ.get("ANTHROPIC_KEY_FILE", "/run/secrets/anthropic_api_key"))
    return App(c, chiave)
