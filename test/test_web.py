"""Test dell'app WSGI con l'AI simulata: nessuna chiamata reale, nessuna chiave.
Richiede l'indice locale e i PDF in ./manuali (non nel repo): senza, viene saltato."""
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RADICE = Path(__file__).resolve().parent.parent
PRONTO = (RADICE / "indice" / "indice.sqlite").exists() and (RADICE / "manuali").is_dir()


def chiama(app, metodo, percorso, corpo=b"", intestazioni=None, remoto="172.48.0.2"):
    env = {"REQUEST_METHOD": metodo, "PATH_INFO": percorso, "REMOTE_ADDR": remoto,
           "CONTENT_LENGTH": str(len(corpo)), "wsgi.input": io.BytesIO(corpo)}
    env.update(intestazioni or {})
    stato = {}
    corpo_out = b"".join(app(env, lambda s, h: stato.update(s=s, h=dict(h))))
    return stato["s"], stato["h"], corpo_out


@unittest.skipUnless(PRONTO, "indice o manuali locali assenti")
class TestWeb(unittest.TestCase):
    def setUp(self):
        from app import config, web
        from app.ia import Risposta, Segmento
        self.tmp = tempfile.TemporaryDirectory()
        env = {"ORIGINE_PUBBLICA": "https://condominio.example.org", "TURNSTILE": "no",
               "CARTELLA_MANUALI": str(RADICE / "manuali"), "INDICE": str(RADICE / "indice" / "indice.sqlite"),
               "DB_USO": str(Path(self.tmp.name) / "uso.sqlite"), "PROXY_FIDATO": "172.48.0.2",
               "TETTO_GIORNO_USD": "1", "LIMITE_IP_10MIN": "3"}
        self.patch_env = mock.patch.dict(os.environ, env, clear=False)
        self.patch_env.start()
        self.chiamate = []

        def finta_risposta(client, modello, sforzo, max_token, domanda, pagine):
            self.chiamate.append((modello, domanda, [p.riferimento for p in pagine]))
            return Risposta([Segmento("Il codice E20 indica un errore del flussostato. ", [0]),
                             Segmento("Chiama un tecnico.", [])], pagine, 5000, 300)

        self.patch_ia = mock.patch.object(web, "rispondi", finta_risposta)
        self.patch_ia.start()
        self.app = web.App(config.carica(), "chiave-finta-di-test")

    def tearDown(self):
        self.patch_ia.stop()
        self.patch_env.stop()
        self.tmp.cleanup()

    def domanda(self, testo, ip="203.0.113.7", origine="https://condominio.example.org", remoto="172.48.0.2"):
        corpo = json.dumps({"domanda": testo}).encode()
        return chiama(self.app, "POST", "/api/domanda", corpo, {
            "HTTP_ORIGIN": origine, "CONTENT_TYPE": "application/json", "HTTP_X_FORWARDED_FOR": ip}, remoto)

    def test_pagina_e_intestazioni(self):
        s, h, b = chiama(self.app, "GET", "/")
        self.assertEqual(s, "200 OK")
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertIn("Cosa succede?".encode(), b)
        self.assertIn("Manuali caricati".encode(), b)
        for gruppo in ("Pompa di calore Sherpa Aquadue S2", "Fancoil Bi2 SMART", "Comandi e accessori Olimpia Splendid"):
            self.assertIn(gruppo.encode(), b)

    def test_senza_formattazione(self):
        from app.web import senza_formattazione
        self.assertEqual(senza_formattazione("**Chiama un tecnico.** Poi\n## Passi\n1. uno"),
                         "Chiama un tecnico. Poi\nPassi\n1. uno")

    def test_statici_con_versione_dal_contenuto(self):
        import hashlib
        _, _, pagina = chiama(self.app, "GET", "/")
        for percorso in ("/static/app.js", "/static/stile.css", "/favicon.svg"):
            s, _, corpo = chiama(self.app, "GET", percorso)
            self.assertEqual(s, "200 OK")
            v = hashlib.sha256(corpo).hexdigest()[:12]
            self.assertIn(f"{percorso}?v={v}".encode(), pagina)

    def test_e20_risposta_con_fonte(self):
        s, _, b = self.domanda("Sul display c'è scritto E20 errore flussostato circuito DHW")
        self.assertEqual(s, "200 OK")
        d = json.loads(b)
        self.assertEqual(d["fonti"][0]["url"], "/manuali/sherpa-small-uso.pdf#page=53")
        self.assertIn("IT-37", d["fonti"][0]["riferimento"])
        self.assertEqual(self.chiamate[0][0], "claude-opus-5-5")

    def test_solo_fonti_citate(self):
        # la risposta finta cita solo la prima pagina: le altre 5 trovate non devono comparire
        d = json.loads(self.domanda("errore E20 flussostato")[2])
        self.assertEqual(len(d["fonti"]), 1)
        self.assertEqual(d["segmenti"][0]["fonti"], [0])
        self.assertEqual(d["segmenti"][1]["fonti"], [])

    def test_errore_4xx_rilascia_la_prenotazione(self):
        import anthropic
        from app import web
        risp = mock.Mock(status_code=401, headers={}, request=mock.Mock())
        errore = anthropic.AuthenticationError("chiave", response=risp, body=None)
        with mock.patch.object(web, "rispondi", side_effect=errore):
            for _ in range(3):
                self.assertEqual(self.domanda("errore E20")[0], "502 Bad Gateway")
        self.assertEqual(self.app.spesa.stato()["usd_oggi"], 0)

    def test_turnstile_fallito_non_consuma_la_quota(self):
        self.app.c = self.app.c.__class__(**{**self.app.c.__dict__, "turnstile_segreto": "x"})
        with mock.patch.object(self.app, "_turnstile_ok", return_value=False):
            for _ in range(5):
                self.assertEqual(self.domanda("errore E20")[0], "403 Forbidden")
        self.app.c = self.app.c.__class__(**{**self.app.c.__dict__, "turnstile_segreto": None})
        self.assertEqual(self.domanda("errore E20")[0], "200 OK")

    def test_origine_sbagliata(self):
        s, _, _ = self.domanda("errore E20", origine="https://cattivo.example")
        self.assertEqual(s, "403 Forbidden")

    def test_solo_dal_proxy_fidato(self):
        s, _, _ = self.domanda("errore E20", remoto="10.0.0.9")
        self.assertEqual(s, "403 Forbidden")

    def test_limite_per_ip(self):
        for _ in range(3):
            self.assertEqual(self.domanda("errore E20")[0], "200 OK")
        self.assertEqual(self.domanda("errore E20")[0], "429 Too Many Requests")
        self.assertEqual(self.domanda("errore E20", ip="203.0.113.8")[0], "200 OK")

    def test_tetto_di_spesa(self):
        self.app.spesa.tetto_giorno = 1  # 1 micro-dollaro: nessuna domanda possibile
        s, _, _ = self.domanda("errore E20")
        self.assertEqual(s, "503 Service Unavailable")
        self.assertEqual(self.chiamate, [])

    def test_corpo_troppo_grande(self):
        corpo = json.dumps({"domanda": "x" * 5000}).encode()
        s, _, _ = chiama(self.app, "POST", "/api/domanda", corpo, {
            "HTTP_ORIGIN": "https://condominio.example.org", "CONTENT_TYPE": "application/json",
            "HTTP_X_FORWARDED_FOR": "203.0.113.7"})
        self.assertEqual(s, "413 Content Too Large")

    def test_pdf_e_percorsi_vietati(self):
        s, h, _ = chiama(self.app, "HEAD", "/manuali/sherpa-small-uso.pdf")
        self.assertEqual((s, h["Content-Type"]), ("200 OK", "application/pdf"))
        for p in ("/manuali/../catalogo.toml", "/manuali/inesistente.pdf", "/static/../web.py",
                  "/manuali/catalogo.json", "/.git/config"):
            self.assertEqual(chiama(self.app, "GET", p)[0], "404 Not Found", p)

    def test_metodo_non_consentito(self):
        self.assertEqual(chiama(self.app, "GET", "/api/domanda")[0], "405 Method Not Allowed")


if __name__ == "__main__":
    unittest.main()
