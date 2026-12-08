"""Test dell'area condòmini: richiesta, approvazione, invito, passkey (autenticatore software ES256),
sessioni e /admin. Girano nell'immagine del sito; senza indice/PDF locali o dipendenze vengono saltati."""
import base64
import hashlib
import json
import os
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test.test_web import PRONTO, RADICE, chiama

try:
    import cbor2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    import anthropic  # noqa: F401
    import webauthn  # noqa: F401
    DIPENDENZE = True
except ImportError:
    DIPENDENZE = False

ORIGINE = "https://condominio.example.org"
RP_ID = "condominio.example.org"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def deb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Autenticatore:
    """Passkey software (ES256, attestazione «none»), come un telefono ma senza telefono."""

    def __init__(self, rp_id=RP_ID, origine=ORIGINE):
        self.chiave = ec.generate_private_key(ec.SECP256R1())
        self.id = secrets.token_bytes(16)
        self.rp_id, self.origine = rp_id, origine
        self.contatore = 0
        self.maniglia = secrets.token_bytes(32)   # sostituita da quella del sito alla registrazione

    def _dati(self, flags: int, attestata: bool) -> bytes:
        d = hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + self.contatore.to_bytes(4, "big")
        if attestata:
            n = self.chiave.public_key().public_numbers()
            cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
            d += bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cose
        return d

    def _client(self, tipo: str, sfida: str) -> bytes:
        return json.dumps({"type": tipo, "challenge": sfida, "origin": self.origine,
                           "crossOrigin": False}).encode()

    def crea(self, opzioni: dict, uv=True) -> dict:
        self.maniglia = deb64(opzioni["user"]["id"])
        flags = 0x01 | (0x04 if uv else 0) | 0x40
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self._dati(flags, True)})
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key",
                "response": {"clientDataJSON": b64(self._client("webauthn.create", opzioni["challenge"])),
                             "attestationObject": b64(att), "transports": ["internal"]},
                "clientExtensionResults": {}}

    def firma(self, opzioni: dict, uv=True, maniglia=None) -> dict:
        self.contatore += 1
        dati = self._dati(0x01 | (0x04 if uv else 0), False)
        client = self._client("webauthn.get", opzioni["challenge"])
        firma = self.chiave.sign(dati + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key",
                "response": {"clientDataJSON": b64(client), "authenticatorData": b64(dati),
                             "signature": b64(firma), "userHandle": b64(maniglia or self.maniglia)},
                "clientExtensionResults": {}}


@unittest.skipUnless(PRONTO and DIPENDENZE, "indice/PDF locali o dipendenze assenti")
class TestAccesso(unittest.TestCase):
    def setUp(self):
        from app import config, web
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        env = {"ORIGINE_PUBBLICA": ORIGINE, "TURNSTILE": "no", "SVILUPPO": "1",
               "CARTELLA_MANUALI": str(RADICE / "manuali"), "INDICE": str(RADICE / "indice" / "indice.sqlite"),
               "DB_USO": str(t / "uso.sqlite"), "DB_UTENTI": str(t / "utenti.sqlite"),
               "PROXY_FIDATO": "172.48.0.2", "ACCESSO": "si", "RICHIESTE_IN_ATTESA": "3", "SCALE": "A,B"}
        self.patch_env = mock.patch.dict(os.environ, env, clear=False)
        self.patch_env.start()
        self.app = web.App(config.carica(), "chiave-finta-di-test")
        self.u = self.app.utenti

    def tearDown(self):
        self.patch_env.stop()
        self.tmp.cleanup()

    # ───────────── aiuti ─────────────
    def post(self, percorso, dati, cookie=None, origine=ORIGINE, ip="203.0.113.7"):
        h = {"HTTP_ORIGIN": origine, "CONTENT_TYPE": "application/json", "HTTP_X_FORWARDED_FOR": ip}
        if cookie:
            h["HTTP_COOKIE"] = f"__Host-sessione={cookie}"
        s, hh, b = chiama(self.app, "POST", percorso, json.dumps(dati).encode(), h)
        return s, hh, json.loads(b) if b else {}

    def get(self, percorso, cookie=None):
        h = {"HTTP_COOKIE": f"__Host-sessione={cookie}"} if cookie else {}
        return chiama(self.app, "GET", percorso, b"", h)

    @staticmethod
    def cookie(h) -> str:
        v = h["Set-Cookie"]
        for attr in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            assert attr in v, v
        return v.split(";")[0].split("=", 1)[1]

    def registra(self, token, aut=None, **kw):
        aut = aut or Autenticatore()
        s, _, d = self.post("/api/passkey/registra/inizio", {"invito": token})
        self.assertEqual(s, "200 OK", d)
        s, h, d2 = self.post("/api/passkey/registra/fine", {"sfida": d["sfida"], "credenziale": aut.crea(d["opzioni"], **kw)})
        return aut, s, h, d, d2

    def entra(self, aut, **kw):
        s, _, d = self.post("/api/passkey/entra/inizio", {})
        self.assertEqual(s, "200 OK", d)
        return self.post("/api/passkey/entra/fine", {"sfida": d["sfida"], "credenziale": aut.firma(d["opzioni"], **kw)})

    def admin_con_passkey(self):
        id_ = self.u.crea("Amministratore Prova", "A", "A1", "admin")
        aut, s, h, _, _ = self.registra(self.u.invita(id_))
        self.assertEqual(s, "200 OK")
        return id_, aut, self.cookie(h)

    # ───────────── test ─────────────
    def test_percorso_completo(self):
        # richiesta dal sito
        s, _, d = self.post("/api/richiesta", {"nome": "Maria  Rossi", "scala": "B", "interno": "4"})
        self.assertEqual(s, "200 OK", d)
        # l'amministratore entra e approva: riceve link e QR
        _, _, adm = self.admin_con_passkey()
        s, _, b = self.get("/admin/api/utenti", adm)
        self.assertEqual(s, "200 OK")
        richiesta = [x for x in json.loads(b)["utenti"] if x["stato"] == "richiesta"][0]
        self.assertEqual((richiesta["nome"], richiesta["scala"], richiesta["interno"]), ("Maria Rossi", "B", "4"))
        s, _, d = self.post("/admin/api/utente", {"id": richiesta["id"], "azione": "approva"}, adm)
        self.assertEqual(s, "200 OK", d)
        self.assertTrue(d["link"].startswith(ORIGINE + "/invito#"))
        self.assertTrue(all(set(r) <= {"0", "1"} for r in d["qr"]))
        token = d["link"].split("#", 1)[1]
        # il condòmino crea la passkey
        aut, s, h, inizio, fine = self.registra(token)
        self.assertEqual(s, "200 OK", fine)
        o = inizio["opzioni"]
        self.assertEqual(o["rp"]["id"], RP_ID)
        self.assertEqual(o["authenticatorSelection"]["userVerification"], "required")
        self.assertEqual(o["authenticatorSelection"]["residentKey"], "required")
        self.assertEqual({p["alg"] for p in o["pubKeyCredParams"]}, {-7, -8})
        sess = self.cookie(h)
        s, _, b = self.get("/api/io", sess)
        self.assertEqual(json.loads(b)["utente"], {"nome": "Maria Rossi", "scala": "B", "interno": "4",
                                                   "ruolo": "condomino"})
        # l'invito vale una volta sola
        s, _, _ = self.post("/api/passkey/registra/inizio", {"invito": token})
        self.assertEqual(s, "404 Not Found")
        # un condòmino non entra in /admin
        self.assertEqual(self.get("/admin/api/utenti", sess)[0], "403 Forbidden")
        s, h, _ = self.get("/admin", sess)
        self.assertEqual((s, h.get("Location")), ("303 See Other", "/entra"))
        # esce e rientra con la passkey
        self.post("/api/esci", {}, sess)
        self.assertIsNone(json.loads(self.get("/api/io", sess)[2])["utente"])
        s, h, d = self.entra(aut)
        self.assertEqual(s, "200 OK", d)
        self.assertIsNotNone(json.loads(self.get("/api/io", self.cookie(h))[2])["utente"])
        # nel database ci sono solo impronte, mai i token
        grezzo = Path(self.tmp.name, "utenti.sqlite").read_bytes()
        self.assertNotIn(token.encode(), grezzo)
        self.assertNotIn(sess.encode(), grezzo)

    def test_registrazione_rifiutata(self):
        id_ = self.u.crea("Luca Bianchi", "A", "C3")
        token = self.u.invita(id_)
        # senza verifica dell'utente (impronta/volto): rifiutata, e l'invito resta valido
        _, s, _, _, _ = self.registra(token, uv=False)
        self.assertEqual(s, "400 Bad Request")
        # origine diversa (sito di phishing)
        _, s, _, _, _ = self.registra(token, Autenticatore(origine="https://condominio.example.org.evil"))
        self.assertEqual(s, "400 Bad Request")
        # dominio delle passkey diverso
        _, s, _, _, _ = self.registra(token, Autenticatore(rp_id="evil.example"))
        self.assertEqual(s, "400 Bad Request")
        # sfida riusata: la seconda volta non vale
        aut = Autenticatore()
        s, _, d = self.post("/api/passkey/registra/inizio", {"invito": token})
        cred = aut.crea(d["opzioni"])
        self.assertEqual(self.post("/api/passkey/registra/fine", {"sfida": d["sfida"], "credenziale": cred})[0], "200 OK")
        self.assertEqual(self.post("/api/passkey/registra/fine", {"sfida": d["sfida"], "credenziale": cred})[0],
                         "400 Bad Request")
        # invito scaduto
        id2 = self.u.crea("Anna Verdi", "A", "D1")
        scaduto = self.u.invita(id2, durata=-1)
        self.assertEqual(self.post("/api/passkey/registra/inizio", {"invito": scaduto})[0], "404 Not Found")
        self.assertEqual(self.post("/api/passkey/registra/inizio", {"invito": "x" * 43})[0], "404 Not Found")
        self.assertEqual(self.post("/api/passkey/registra/inizio", {"invito": token},
                                   origine="https://altro.example")[0], "403 Forbidden")

    def test_accesso_rifiutato(self):
        id_ = self.u.crea("Paolo Neri", "A", "E2")
        aut, s, _, _, _ = self.registra(self.u.invita(id_))
        self.assertEqual(s, "200 OK")
        # niente impronta/volto
        self.assertEqual(self.entra(aut, uv=False)[0], "401 Unauthorized")
        # userHandle di un altro utente
        self.assertEqual(self.entra(aut, maniglia=secrets.token_bytes(32))[0], "401 Unauthorized")
        # passkey sconosciuta
        self.assertEqual(self.entra(Autenticatore())[0], "401 Unauthorized")
        # contatore che torna indietro (passkey clonata)
        aut.contatore = 0
        self.assertEqual(self.entra(aut)[0], "200 OK")
        aut.contatore = 0
        self.assertEqual(self.entra(aut)[0], "401 Unauthorized")
        aut.contatore = 10
        # sospeso: niente accesso e sessioni chiuse
        s, h, _ = self.entra(aut)
        sess = self.cookie(h)
        self.u.imposta(id_, stato="sospeso")
        self.assertIsNone(json.loads(self.get("/api/io", sess)[2])["utente"])
        self.assertEqual(self.entra(aut)[0], "401 Unauthorized")

    def test_sessioni_scadono(self):
        id_, aut, adm = self.admin_con_passkey()
        self.assertEqual(self.get("/admin/api/utenti", adm)[0], "200 OK")
        dopo = time.time() + 31 * 60          # amministratore: 30 minuti di inattività
        with mock.patch("app.utenti.time.time", return_value=dopo):
            self.assertEqual(self.get("/admin/api/utenti", adm)[0], "403 Forbidden")
        self.assertEqual(self.get("/admin/api/utenti", "A" * 43)[0], "403 Forbidden")
        self.assertEqual(self.get("/admin/api/utenti", "corto")[0], "403 Forbidden")

    def test_admin_azioni(self):
        io, _, adm = self.admin_con_passkey()
        # su se stesso non può togliersi l'accesso
        for azione in ("sospendi", "elimina", "condomino", "togli_passkey"):
            self.assertEqual(self.post("/admin/api/utente", {"id": io, "azione": azione}, adm)[0], "409 Conflict")
        # nuovo condòmino senza richiesta, poi telefono perso
        s, _, d = self.post("/admin/api/utente", {"azione": "nuovo", "nome": "Gino Gialli", "scala": "A", "interno": "5"}, adm)
        self.assertEqual(s, "200 OK", d)
        gino = [x for x in self.u.elenco() if x["nome"] == "Gino Gialli"][0]["id"]
        aut, s, h, _, _ = self.registra(d["link"].split("#", 1)[1])
        sess = self.cookie(h)
        self.assertEqual(self.post("/admin/api/utente", {"id": gino, "azione": "togli_passkey"}, adm)[0], "200 OK")
        self.assertIsNone(json.loads(self.get("/api/io", sess)[2])["utente"])
        self.assertEqual(self.entra(aut)[0], "401 Unauthorized")
        # CSRF: origine diversa, tipo diverso
        self.assertEqual(self.post("/admin/api/utente", {"id": gino, "azione": "elimina"}, adm,
                                   origine="https://altro.example")[0], "403 Forbidden")
        self.assertEqual(self.post("/admin/api/utente", {"id": "1", "azione": "elimina"}, adm)[0], "400 Bad Request")
        self.assertEqual(self.post("/admin/api/utente", {"id": 999, "azione": "elimina"}, adm)[0], "404 Not Found")
        self.assertEqual(self.post("/admin/api/utente", {"id": gino, "azione": "elimina"}, adm)[0], "200 OK")
        self.assertEqual(self.u.elenco()[-1]["id"], io)

    def test_inviti_annullati(self):
        io, _, adm = self.admin_con_passkey()
        id_ = self.u.crea("Sara Blu", "A", "G1")
        # telefono perso: il link non ancora usato non deve più funzionare
        token = self.u.invita(id_)
        self.assertEqual(self.post("/admin/api/utente", {"id": id_, "azione": "togli_passkey"}, adm)[0], "200 OK")
        self.assertEqual(self.post("/api/passkey/registra/inizio", {"invito": token})[0], "404 Not Found")
        # un link da condòmino non diventa un link da amministratore
        token = self.u.invita(id_)
        self.assertEqual(self.post("/admin/api/utente", {"id": id_, "azione": "admin"}, adm)[0], "200 OK")
        self.assertEqual(self.post("/api/passkey/registra/inizio", {"invito": token})[0], "404 Not Found")
        # i link da amministratore valgono 30 minuti
        s, _, d = self.post("/admin/api/utente", {"id": id_, "azione": "invito"}, adm)
        self.assertTrue(d["breve"])
        scade = [x for x in self.u.elenco() if x["id"] == id_][0]["invito_scade"]
        self.assertLessEqual(scade - time.time(), 30 * 60 + 5)

    def test_aggiornamento_automatico_non_e_attivita(self):
        _, _, adm = self.admin_con_passkey()
        auto = {"HTTP_COOKIE": f"__Host-sessione={adm}", "HTTP_X_AGGIORNAMENTO": "auto"}
        t0 = time.time()
        for minuti in (10, 20, 29):
            with mock.patch("app.utenti.time.time", return_value=t0 + minuti * 60):
                self.assertEqual(chiama(self.app, "GET", "/admin/api/utenti", b"", auto)[0], "200 OK")
        with mock.patch("app.utenti.time.time", return_value=t0 + 31 * 60):
            self.assertEqual(chiama(self.app, "GET", "/admin/api/utenti", b"", auto)[0], "403 Forbidden")

    def test_richieste_limitate(self):
        self.assertEqual(self.post("/api/richiesta", {"nome": "x", "scala": "A", "interno": "1"})[0], "400 Bad Request")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Mario Rossi", "scala": "A", "interno": ""})[0], "400 Bad Request")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Mario Rossi", "scala": "Z", "interno": "1"})[0], "400 Bad Request")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Mario Rossi", "interno": "1"})[0], "400 Bad Request")
        for i in range(2):
            self.assertEqual(self.post("/api/richiesta", {"nome": f"Persona {i}", "scala": "B", "interno": "1"})[0], "200 OK")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Persona 3", "scala": "A", "interno": "1"})[0], "429 Too Many Requests")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Persona 4", "scala": "A", "interno": "1"}, ip="203.0.113.8")[0], "200 OK")
        self.assertEqual(self.post("/api/richiesta", {"nome": "Persona 5", "scala": "A", "interno": "1"}, ip="203.0.113.9")[0],
                         "503 Service Unavailable")      # 3 in attesa

    def test_pagine(self):
        for p in ("/entra", "/invito"):
            s, h, b = self.get(p)
            self.assertEqual(s, "200 OK")
            self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertIn(b'href="/entra"', self.get("/")[2])

    def test_database_vecchio_senza_scala(self):
        import sqlite3
        from app.utenti import Archivio
        p = Path(self.tmp.name, "vecchio.sqlite")
        db = sqlite3.connect(p)
        db.execute("CREATE TABLE utenti(id INTEGER PRIMARY KEY, maniglia BLOB NOT NULL UNIQUE, nome TEXT NOT NULL, "
                   "interno TEXT NOT NULL, ruolo TEXT NOT NULL, stato TEXT NOT NULL, creato INTEGER NOT NULL)")
        db.execute("INSERT INTO utenti VALUES (1, ?, 'Vecchio', '3', 'admin', 'attivo', 0)", (secrets.token_bytes(32),))
        db.commit()
        db.close()
        a = Archivio(p)
        self.assertEqual((a.utente(1).scala, a.utente(1).interno), ("", "3"))

    def test_pagina_con_scale(self):
        b = self.get("/entra")[2]
        self.assertIn(b'<option value="A">Scala A</option>', b)
        self.assertIn(b'<option value="B">Scala B</option>', b)

    def test_spento(self):
        with mock.patch.dict(os.environ, {"ACCESSO": "no"}):
            from app import config, web
            app = web.App(config.carica(), "x")
        for p in ("/entra", "/admin", "/api/io"):
            self.assertEqual(chiama(app, "GET", p)[0], "404 Not Found")


if __name__ == "__main__":
    unittest.main()
