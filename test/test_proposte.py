"""Test delle proposte (caricamento pubblico in quarantena) e della loro approvazione da /admin.
Girano nell'immagine del sito; senza indice/PDF locali o senza le dipendenze vengono saltati."""
import json
import os
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from test.test_web import PRONTO, RADICE, chiama

try:
    import anthropic  # noqa: F401
    import webauthn  # noqa: F401
    DIPENDENZE = True
except ImportError:
    DIPENDENZE = False

ORIGINE = "https://condominio.example.org"
PDF = b"%PDF-1.4\n" + b"0" * 2000 + b"\n%%EOF\n"


@unittest.skipUnless(PRONTO and DIPENDENZE, "indice/PDF locali o dipendenze assenti")
class TestProposte(unittest.TestCase):
    def setUp(self):
        from app import config, web
        self.web = web
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        for c in ("arrivi", "esiti", "decisioni"):
            (t / "q" / c).mkdir(parents=True)
        (t / "aggiunti").mkdir()
        self.q = t / "q"
        env = {"ORIGINE_PUBBLICA": ORIGINE, "TURNSTILE": "no", "SVILUPPO": "1",
               "CARTELLA_MANUALI": str(RADICE / "manuali"), "INDICE": str(RADICE / "indice" / "indice.sqlite"),
               "DB_USO": str(t / "uso.sqlite"), "PROXY_FIDATO": "172.48.0.2",
               "PROPOSTE": "si", "QUARANTENA": str(self.q), "CARTELLA_AGGIUNTI": str(t / "aggiunti"),
               "MAX_PDF_MB": "1", "PROPOSTE_IN_ATTESA": "5", "LIMITE_IP_10MIN": "3",
               "ACCESSO": "si", "DB_UTENTI": str(t / "utenti.sqlite")}
        self.patch_env = mock.patch.dict(os.environ, env, clear=False)
        self.patch_env.start()
        self.app = web.App(config.carica(), "chiave-finta-di-test")
        u = self.app.utenti
        id_ = u.crea("Amministratore", "A", "A1", "admin")
        self.sessione = u.registra_passkey(u.invita(id_), id_, b"passkey-di-prova", b"chiave", 0)
        c = u.crea("Condomino", "A", "B2")
        self.sessione_condomino = u.registra_passkey(u.invita(c), c, b"altra-passkey", b"chiave", 0)

    def tearDown(self):
        self.patch_env.stop()
        self.tmp.cleanup()

    # ───────────── caricamento ─────────────
    def proponi(self, corpo=PDF, titolo="Manuale del forno", ip="203.0.113.7", origine=ORIGINE,
                tipo="application/pdf", remoto="172.48.0.2", lunghezza=None):
        return chiama(self.app, "POST", "/api/proposta", corpo, {
            "HTTP_ORIGIN": origine, "CONTENT_TYPE": tipo, "HTTP_X_FORWARDED_FOR": ip,
            "HTTP_X_TITOLO": urllib.parse.quote(titolo),
            "HTTP_X_GRUPPO": "Fancoil%20Bi2%20SMART", "HTTP_X_NOTA": "riga%201%0Ariga%202",
            "CONTENT_LENGTH": str(len(corpo) if lunghezza is None else lunghezza)}, remoto)

    def arrivi(self):
        return sorted(p.name for p in (self.q / "arrivi").iterdir())

    def test_proposta_finisce_in_quarantena(self):
        s, h, b = self.proponi(titolo="Manuale del forno «XY»")
        self.assertEqual(s, "200 OK", b)
        nomi = self.arrivi()
        self.assertEqual(len(nomi), 2)                      # <id>.pdf + <id>.json, niente .part
        id_ = nomi[0].split(".")[0]
        self.assertRegex(id_, r"^[0-9a-f]{32}$")
        self.assertEqual((self.q / "arrivi" / f"{id_}.pdf").read_bytes(), PDF)
        meta = json.loads((self.q / "arrivi" / f"{id_}.json").read_text())
        self.assertEqual(meta["titolo"], "Manuale del forno «XY»")
        self.assertEqual(meta["gruppo"], "Fancoil Bi2 SMART")
        self.assertEqual(meta["nota"], "riga 1\nriga 2")
        self.assertNotIn("ip", json.dumps(meta).lower())
        # il file in quarantena non è raggiungibile dal sito
        self.assertEqual(chiama(self.app, "GET", f"/manuali/{id_}.pdf")[0], "404 Not Found")

    def test_rifiuti_prima_di_salvare(self):
        self.assertEqual(self.proponi(origine="https://altro.example")[0], "403 Forbidden")
        self.assertEqual(self.proponi(tipo="application/octet-stream")[0], "415 Unsupported Media Type")
        self.assertEqual(self.proponi(lunghezza=2 * 1024 * 1024)[0], "413 Content Too Large")
        self.assertEqual(self.proponi(remoto="10.0.0.9")[0], "403 Forbidden")
        self.assertEqual(self.proponi(titolo="x")[0], "400 Bad Request")
        s, h, _ = self.proponi(corpo=b"MZ\x90\x00" + b"0" * 500)
        self.assertEqual(s, "400 Bad Request")
        self.assertEqual(h.get("Connection"), "close")
        self.assertEqual(self.arrivi(), [])

    def test_gruppo_sconosciuto_diventa_altro(self):
        corpo = PDF
        s, _, _ = chiama(self.app, "POST", "/api/proposta", corpo, {
            "HTTP_ORIGIN": ORIGINE, "CONTENT_TYPE": "application/pdf", "HTTP_X_FORWARDED_FOR": "203.0.113.9",
            "HTTP_X_TITOLO": "Manuale", "HTTP_X_GRUPPO": "%3Cscript%3E"})
        self.assertEqual(s, "200 OK")
        meta = json.loads(next((self.q / "arrivi").glob("*.json")).read_text())
        self.assertEqual(meta["gruppo"], "Altri apparecchi")

    def test_limite_per_ip_e_quarantena_piena(self):
        self.assertEqual(self.proponi()[0], "200 OK")
        self.assertEqual(self.proponi()[0], "200 OK")
        self.assertEqual(self.proponi()[0], "429 Too Many Requests")
        for i in range(3):
            self.assertEqual(self.proponi(ip=f"203.0.113.{20 + i}")[0], "200 OK")
        self.assertEqual(self.proponi(ip="203.0.113.99")[0], "503 Service Unavailable")  # 5 in attesa

    def test_proposte_non_consumano_le_domande(self):
        self.proponi()
        self.proponi()
        s, _, _ = chiama(self.app, "POST", "/api/domanda", json.dumps({"domanda": "ciao"}).encode(), {
            "HTTP_ORIGIN": ORIGINE, "CONTENT_TYPE": "application/json", "HTTP_X_FORWARDED_FOR": "203.0.113.7"})
        self.assertNotEqual(s, "429 Too Many Requests")

    def test_pagina_proponi(self):
        s, h, b = chiama(self.app, "GET", "/proponi")
        self.assertEqual(s, "200 OK")
        self.assertIn(b'id="proposta"', b)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])

    # ───────────── /admin ─────────────
    def admin(self, percorso, sessione=None, metodo="GET", corpo=b"", extra=None):
        h = {"HTTP_COOKIE": f"__Host-sessione={self.sessione if sessione is None else sessione}"}
        h.update(extra or {})
        return chiama(self.app, metodo, percorso, corpo, h)

    def test_admin_solo_amministratori(self):
        self.assertEqual(self.admin("/admin/api/stato")[0], "200 OK")
        self.assertEqual(self.admin("/admin")[0], "200 OK")
        self.assertEqual(self.admin("/admin/api/stato", sessione="")[0], "403 Forbidden")
        self.assertEqual(self.admin("/admin/api/stato", sessione="b" * 43)[0], "403 Forbidden")
        self.assertEqual(self.admin("/admin/api/stato", sessione=self.sessione_condomino)[0], "403 Forbidden")
        self.assertEqual(self.admin("/admin", sessione=self.sessione_condomino)[0], "303 See Other")

    def test_admin_spento_senza_accesso(self):
        with mock.patch.dict(os.environ, {"ACCESSO": "no"}):
            from app import config
            app = self.web.App(config.carica(), "x")
        self.assertEqual(chiama(app, "GET", "/admin")[0], "404 Not Found")

    def esito_pronto(self, id_="0" * 32):
        (self.q / "esiti" / f"{id_}.pdf").write_bytes(PDF)
        (self.q / "esiti" / f"{id_}.json").write_text(json.dumps(
            {"id": id_, "stato": "pronto", "titolo": "Forno", "gruppo": "Altri apparecchi",
             "pagine": 1, "byte": len(PDF), "sha256": "x", "analizzato": "2026-12-08T10:00:00+01:00"}))
        return id_

    def decidi(self, dati, origine=ORIGINE):
        corpo = json.dumps(dati).encode()
        return self.admin("/admin/api/decisione", metodo="POST", corpo=corpo,
                          extra={"HTTP_ORIGIN": origine, "CONTENT_TYPE": "application/json"})

    def test_admin_decisioni(self):
        id_ = self.esito_pronto()
        stato = json.loads(self.admin("/admin/api/stato")[2])
        self.assertEqual([p["id"] for p in stato["pronti"]], [id_])
        s, h, b = self.admin(f"/admin/anteprima/{id_}.pdf")
        self.assertEqual((s, b), ("200 OK", PDF))
        self.assertEqual(h["Cache-Control"], "private, no-store")
        self.assertEqual(self.decidi({"id": id_, "azione": "approva", "titolo": "Forno", "gruppo": "X"},
                                     origine="https://altro.example")[0], "403 Forbidden")
        self.assertEqual(self.decidi({"id": "../../x", "azione": "approva"})[0], "400 Bad Request")
        self.assertEqual(self.decidi({"id": "1" * 32, "azione": "approva", "titolo": "Forno"})[0], "409 Conflict")
        s, _, _ = self.decidi({"id": id_, "azione": "approva", "titolo": " Forno  ventilato ", "gruppo": "Cucina",
                               "ai": True})
        self.assertEqual(s, "200 OK")
        d = json.loads((self.q / "decisioni" / f"{id_}.json").read_text())
        self.assertEqual(d, {"azione": "approva", "titolo": "Forno ventilato", "gruppo": "Cucina", "ai": True})
        stato = json.loads(self.admin("/admin/api/stato")[2])
        self.assertTrue(stato["pronti"][0]["in_lavorazione"])


if __name__ == "__main__":
    unittest.main()
