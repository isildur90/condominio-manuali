"""Accesso dei condòmini con passkey (WebAuthn): impronta o volto, niente password né email.

Flusso:
1. il condòmino chiede l'accesso da /entra (nome, scala e interno, Turnstile);
2. l'admin di sistema approva da /admin e ottiene un link monouso (48 ore) da mandargli o da
   fargli inquadrare col QR;
3. il link /invito#<token> (token nel frammento: non arriva nei log né nel Referer) crea la passkey;
4. da quel momento si entra da /entra con un tocco.

Controlli oltre a quelli della libreria (WebAuthn L3 §7): verifica dell'utente obbligatoria (UV),
chiave residente, sfida monouso legata al tipo di cerimonia e all'invito, ricerca della passkey per id,
userHandle uguale a quello registrato, utente attivo, contatore aggiornato. Algoritmi: solo EdDSA ed
ES256 (niente RSA: la lunghezza della chiave non si può imporre).
"""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time

from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from .utenti import (DURATE_SESSIONE, INTERNO_MAX, INTERNO_MIN, NOME_MAX, NOME_MIN, Archivio, Utente,
                     testo_campo)

log = logging.getLogger("condominio.accesso")
COOKIE = "__Host-sessione"
ALGORITMI = [COSEAlgorithmIdentifier.EDDSA, COSEAlgorithmIdentifier.ECDSA_SHA_256]
DURATA_SFIDA = 300           # secondi per completare una cerimonia
MAX_SFIDE = 500              # sfide in sospeso in memoria (oltre: rifiuto, fail closed)
MAX_CORPO_PASSKEY = 6144     # una risposta WebAuthn reale è ~1-2 KB (l'edge accetta fino a 8 KB)
NOME_SITO = "Assistente impianti di casa"
TIMEOUT_MS = 180_000


class Sfide:
    """Sfide WebAuthn in memoria: casuali (256 bit), monouso, scadono in 5 minuti, in numero limitato."""

    def __init__(self):
        self._sfide: dict[str, tuple[str, bytes, float, object]] = {}
        self._lock = threading.Lock()

    def nuova(self, scopo: str, legame: object = None) -> tuple[str, bytes] | None:
        id_, sfida = secrets.token_urlsafe(32), secrets.token_bytes(32)
        adesso = time.monotonic()
        with self._lock:
            if len(self._sfide) >= MAX_SFIDE:
                for k in [k for k, v in self._sfide.items() if v[2] <= adesso]:
                    del self._sfide[k]
                if len(self._sfide) >= MAX_SFIDE:
                    return None
            self._sfide[id_] = (scopo, sfida, adesso + DURATA_SFIDA, legame)
        return id_, sfida

    def usa(self, id_: object, scopo: str) -> tuple[bytes, object] | None:
        """Toglie la sfida (anche se poi la verifica fallisce: una sola prova per sfida)."""
        if not isinstance(id_, str):
            return None
        with self._lock:
            v = self._sfide.pop(id_, None)
        if v is None or v[0] != scopo or v[2] <= time.monotonic():
            return None
        return v[1], v[3]


class Accesso:
    """Mixin di App: usa self.c, self._json, self._rispondi, self.ip_client, self._turnstile_ok."""

    def _init_accesso(self, limitatore_cls):
        self.utenti = Archivio(self.c.db_utenti)
        self.sfide = Sfide()
        self.rp_id = self.c.rp_id
        self.limiti_cerimonie = limitatore_cls(per_10min=30, per_giorno=300)
        self.limiti_richieste = limitatore_cls(per_10min=2, per_giorno=3)
        self._pulito = 0.0

    # ───────────── sessione ─────────────
    @staticmethod
    def _cookie(environ) -> str:
        for pezzo in environ.get("HTTP_COOKIE", "").split(";"):
            nome, _, valore = pezzo.strip().partition("=")
            if nome == COOKIE:
                return valore
        return ""

    def utente_di(self, environ) -> Utente | None:
        """Utente collegato (attivo, sessione valida) o None. Unico punto di controllo per le aree riservate."""
        if "condominio.utente" not in environ:
            automatico = environ.get("HTTP_X_AGGIORNAMENTO") == "auto"
            environ["condominio.utente"] = self.utenti.sessione(self._cookie(environ), attivita=not automatico)
        return environ["condominio.utente"]

    def _imposta_cookie(self, token: str, ruolo: str) -> tuple[str, str]:
        # __Host-: solo https, solo questo host, Path=/. Strict: mai inviato da altri siti.
        durata = DURATE_SESSIONE[ruolo][1]
        return ("Set-Cookie", f"{COOKIE}={token}; Max-Age={durata}; Path=/; Secure; HttpOnly; SameSite=Strict")

    @staticmethod
    def _cancella_cookie() -> tuple[str, str]:
        return ("Set-Cookie", f"{COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict")

    def _forse_pulisci(self) -> None:
        ora = time.monotonic()
        if ora - self._pulito >= 600:
            self._pulito = ora
            try:
                self.utenti.pulisci()
            except Exception:
                log.exception("pulizia utenti non riuscita")

    # ───────────── richieste JSON ─────────────
    def _corpo_json(self, environ, massimo: int):
        """(dati, None) oppure (None, (stato, messaggio)). Origin e tipo controllati (difesa CSRF)."""
        if environ.get("HTTP_ORIGIN") != self.c.origine:
            return None, ("403 Forbidden", "Origine non consentita.")
        if environ.get("CONTENT_TYPE", "").split(";")[0].strip() != "application/json":
            return None, ("415 Unsupported Media Type", "Formato non supportato.")
        try:
            lung = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            lung = 0
        if not 0 < lung <= massimo:
            return None, ("413 Content Too Large", "Richiesta troppo grande.")
        try:
            dati = json.loads(environ["wsgi.input"].read(lung))
        except ValueError:
            return None, ("400 Bad Request", "Richiesta non valida.")
        if not isinstance(dati, dict):
            return None, ("400 Bad Request", "Richiesta non valida.")
        return dati, None

    def _errore(self, start, stato: str, messaggio: str, extra=()):
        return self._rispondi(start, stato, json.dumps({"errore": messaggio}, ensure_ascii=False).encode(),
                              "application/json; charset=utf-8", extra=extra)

    @staticmethod
    def _evento(esito: str):
        # Niente nomi, id, token o IP nei log.
        log.info(json.dumps({"evento": "accesso", "esito": esito}))

    def _scala(self, v) -> str | None:
        """Scala scelta dall'elenco del condominio; "" se c'è una sola scala; None se non valida."""
        if not self.c.scale:
            return ""
        return v if isinstance(v, str) and v in self.c.scale else None

    # ───────────── rotte ─────────────
    def _rotte_accesso(self, environ, start, metodo: str, percorso: str):
        """Risposta per le rotte dell'accesso, o None se il percorso non è suo."""
        self._forse_pulisci()
        if percorso in ("/entra", "/invito"):
            if metodo not in ("GET", "HEAD"):
                return self._405(start, "GET, HEAD")
            pagina = self.pagina_entra if percorso == "/entra" else self.pagina_invito
            return self._rispondi(start, "200 OK", pagina, "text/html; charset=utf-8")
        if percorso == "/api/io":
            if metodo != "GET":
                return self._405(start, "GET")
            u = self.utente_di(environ)
            return self._json(start, "200 OK", {"utente": None if u is None else
                                                {"nome": u.nome, "scala": u.scala, "interno": u.interno,
                                                 "ruolo": u.ruolo}})
        azioni = {"/api/esci": self._esci, "/api/richiesta": self._richiesta,
                  "/api/passkey/registra/inizio": self._registra_inizio,
                  "/api/passkey/registra/fine": self._registra_fine,
                  "/api/passkey/entra/inizio": self._entra_inizio,
                  "/api/passkey/entra/fine": self._entra_fine}
        if percorso in azioni:
            if metodo != "POST":
                return self._405(start, "POST")
            return azioni[percorso](environ, start)
        return None

    def _esci(self, environ, start):
        dati, err = self._corpo_json(environ, 64)
        if err:
            return self._errore(start, *err)
        self.utenti.esci(self._cookie(environ))
        return self._rispondi(start, "200 OK", b'{"ok": true}', "application/json; charset=utf-8",
                              extra=[self._cancella_cookie()])

    def _richiesta(self, environ, start):
        dati, err = self._corpo_json(environ, 4096)
        if err:
            return self._errore(start, *err)
        ip = self.ip_client(environ)
        if ip is None:
            return self._errore(start, "403 Forbidden", "Richiesta non consentita.")
        nome = testo_campo(dati.get("nome"), NOME_MIN, NOME_MAX)
        interno = testo_campo(dati.get("interno"), INTERNO_MIN, INTERNO_MAX)
        token = dati.get("turnstile", "")
        if not isinstance(token, str) or len(token) > 4096:
            return self._errore(start, "400 Bad Request", "Richiesta non valida.")
        if not nome:
            return self._errore(start, "400 Bad Request", "Scriva nome e cognome.")
        scala = self._scala(dati.get("scala"))
        if scala is None:
            return self._errore(start, "400 Bad Request", "Scelga la scala.")
        if not interno:
            return self._errore(start, "400 Bad Request", "Scriva il numero dell'interno.")
        if self.c.turnstile_segreto and not self._turnstile_ok(token, ip, "richiesta"):
            self._evento("richiesta_turnstile_ko")
            return self._errore(start, "403 Forbidden", "Qualcosa non ha funzionato. Ricarichi la pagina e riprovi.")
        if not self.limiti_richieste.consenti(ip):
            self._evento("richiesta_limite_ip")
            return self._errore(start, "429 Too Many Requests", "Ha già inviato una richiesta. Riprovi domani.")
        if not self.utenti.richiedi(nome, scala, interno, self.c.richieste_in_attesa):
            self._evento("richieste_piene")
            return self._errore(start, "503 Service Unavailable",
                                "Ci sono già molte richieste da controllare. Riprovi fra qualche giorno.")
        self._evento("richiesta")
        return self._json(start, "200 OK", {"ok": True})

    def _limite_cerimonia(self, environ, start):
        ip = self.ip_client(environ)
        if ip is None:
            return self._errore(start, "403 Forbidden", "Richiesta non consentita.")
        if not self.limiti_cerimonie.consenti(ip):
            self._evento("limite_ip")
            return self._errore(start, "429 Too Many Requests", "Troppi tentativi. Aspetti qualche minuto e riprovi.")
        return None

    # registrazione della passkey (con invito)
    def _registra_inizio(self, environ, start):
        dati, err = self._corpo_json(environ, 512)
        if err:
            return self._errore(start, *err)
        if (r := self._limite_cerimonia(environ, start)) is not None:
            return r
        invito = dati.get("invito")
        u = self.utenti.da_invito(invito if isinstance(invito, str) else "")
        if u is None:
            self._evento("invito_non_valido")
            return self._errore(start, "404 Not Found", "Questo link non è valido o è scaduto. "
                                "Chieda all'admin di sistema un link nuovo.")
        nuova = self.sfide.nuova("registra", (invito, u.id))
        if nuova is None:
            return self._errore(start, "503 Service Unavailable", "Servizio occupato. Riprovi fra qualche minuto.")
        id_sfida, sfida = nuova
        opzioni = generate_registration_options(
            rp_id=self.rp_id, rp_name=NOME_SITO, user_id=u.maniglia,
            user_name=f"{u.nome} ({dove(u)})", user_display_name=u.nome, challenge=sfida, timeout=TIMEOUT_MS,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=c) for c in self.utenti.id_passkey(u.id)],
            supported_pub_key_algs=ALGORITMI)
        return self._json(start, "200 OK", {"sfida": id_sfida, "nome": u.nome,
                                            "opzioni": json.loads(options_to_json(opzioni))})

    def _registra_fine(self, environ, start):
        dati, err = self._corpo_json(environ, MAX_CORPO_PASSKEY)
        if err:
            return self._errore(start, *err)
        usata = self.sfide.usa(dati.get("sfida"), "registra")
        credenziale = dati.get("credenziale")
        if usata is None or not isinstance(credenziale, dict):
            return self._errore(start, "400 Bad Request", "Tempo scaduto. Riprovi.")
        sfida, (invito, utente_id) = usata
        try:
            v = verify_registration_response(
                credential=credenziale, expected_challenge=sfida, expected_rp_id=self.rp_id,
                expected_origin=self.c.origine, require_user_presence=True, require_user_verification=True,
                supported_pub_key_algs=ALGORITMI)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            self._evento("registrazione_ko")
            return self._errore(start, "400 Bad Request", "La passkey non è stata accettata. Riprovi.")
        token = self.utenti.registra_passkey(invito, utente_id, v.credential_id, v.credential_public_key,
                                             v.sign_count)
        if token is None:
            self._evento("registrazione_rifiutata")
            return self._errore(start, "409 Conflict", "Questo link non è più valido. "
                                "Chieda all'admin di sistema un link nuovo.")
        u = self.utenti.utente(utente_id)
        self._evento("registrazione")
        return self._rispondi(start, "200 OK", json.dumps({"ok": True, "ruolo": u.ruolo}).encode(),
                              "application/json; charset=utf-8", extra=[self._imposta_cookie(token, u.ruolo)])

    # accesso con passkey (chiave residente: nessun nome da scrivere)
    def _entra_inizio(self, environ, start):
        dati, err = self._corpo_json(environ, 64)
        if err:
            return self._errore(start, *err)
        if (r := self._limite_cerimonia(environ, start)) is not None:
            return r
        nuova = self.sfide.nuova("entra")
        if nuova is None:
            return self._errore(start, "503 Service Unavailable", "Servizio occupato. Riprovi fra qualche minuto.")
        id_sfida, sfida = nuova
        opzioni = generate_authentication_options(rp_id=self.rp_id, challenge=sfida, timeout=TIMEOUT_MS,
                                                  user_verification=UserVerificationRequirement.REQUIRED)
        return self._json(start, "200 OK", {"sfida": id_sfida, "opzioni": json.loads(options_to_json(opzioni))})

    def _entra_fine(self, environ, start):
        dati, err = self._corpo_json(environ, MAX_CORPO_PASSKEY)
        if err:
            return self._errore(start, *err)
        usata = self.sfide.usa(dati.get("sfida"), "entra")
        credenziale = dati.get("credenziale")
        if usata is None or not isinstance(credenziale, dict):
            return self._errore(start, "400 Bad Request", "Tempo scaduto. Riprovi.")
        sfida, _ = usata
        no = ("401 Unauthorized", "Accesso non riuscito. Se ha cambiato telefono, chieda all'admin di sistema "
              "un link nuovo.")
        try:
            cred = parse_authentication_credential_json(credenziale)
            trovata = self.utenti.passkey(cred.raw_id)
            if trovata is None:
                self._evento("passkey_sconosciuta")
                return self._errore(start, *no)
            u, chiave, contatore = trovata
            # userHandle obbligatorio con le chiavi residenti, e deve essere quello dell'utente della passkey
            if cred.response.user_handle is None or not secrets.compare_digest(cred.response.user_handle,
                                                                                 u.maniglia):
                self._evento("maniglia_diversa")
                return self._errore(start, *no)
            v = verify_authentication_response(
                credential=cred, expected_challenge=sfida, expected_rp_id=self.rp_id,
                expected_origin=self.c.origine, credential_public_key=chiave,
                credential_current_sign_count=contatore, require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            self._evento("entra_ko")
            return self._errore(start, *no)
        token = self.utenti.accedi(v.credential_id, u.id, v.new_sign_count)
        if token is None:
            return self._errore(start, *no)
        vecchia = self._cookie(environ)
        if vecchia:
            self.utenti.esci(vecchia)          # niente sessioni orfane (né fissazione di sessione)
        self._evento("entra")
        return self._rispondi(start, "200 OK", json.dumps({"ok": True, "ruolo": u.ruolo}).encode(),
                              "application/json; charset=utf-8", extra=[self._imposta_cookie(token, u.ruolo)])

    # ───────────── /admin: condòmini ─────────────
    def _admin_utenti(self, environ, start, admin: Utente):
        return self._json(start, "200 OK", {"io": admin.id, "utenti": self.utenti.elenco()})

    def _admin_utente(self, environ, start, admin: Utente):
        dati, err = self._corpo_json(environ, 1024)
        if err:
            return self._errore(start, *err)
        azione, id_ = dati.get("azione"), dati.get("id")
        if azione == "nuovo":
            nome = testo_campo(dati.get("nome"), NOME_MIN, NOME_MAX)
            interno = testo_campo(dati.get("interno"), INTERNO_MIN, INTERNO_MAX)
            scala = self._scala(dati.get("scala"))
            if not nome or not interno or scala is None:
                return self._errore(start, "400 Bad Request", "Servono nome (almeno 3 lettere), scala e interno.")
            id_ = self.utenti.crea(nome, scala, interno)
            azione = "invito"
        elif not isinstance(id_, int) or isinstance(id_, bool) or not isinstance(azione, str):
            return self._errore(start, "400 Bad Request", "Richiesta non valida.")
        u = self.utenti.utente(id_)
        if u is None:
            return self._errore(start, "404 Not Found", "Condòmino non trovato.")
        # Su se stessi niente azioni che tolgono l'accesso: resta sempre almeno un amministratore.
        if u.id == admin.id and azione in ("sospendi", "elimina", "condomino", "togli_passkey"):
            return self._errore(start, "409 Conflict", "Non può farlo sul suo stesso accesso.")
        if azione == "approva":
            if not self.utenti.approva(u.id):
                return self._errore(start, "409 Conflict", "La richiesta non è più in attesa.")
            azione = "invito"
        if azione == "invito":
            token = self.utenti.invita(u.id)
            if token is None:
                return self._errore(start, "409 Conflict", "Il condòmino non è attivo.")
            self._evento_admin("invito")
            link = f"{self.c.origine}/invito#{token}"
            return self._json(start, "200 OK", {"ok": True, "link": link, "qr": qr_righe(link),
                                                "breve": u.ruolo == "admin"})
        if azione == "rifiuta":
            ok = u.stato == "richiesta" and self.utenti.elimina(u.id)
        elif azione == "elimina":
            ok = self.utenti.elimina(u.id)
        elif azione in ("sospendi", "riattiva"):
            ok = self.utenti.imposta(u.id, stato="sospeso" if azione == "sospendi" else "attivo")
        elif azione in ("admin", "condomino"):
            ok = self.utenti.imposta(u.id, ruolo=azione)
        elif azione == "togli_passkey":
            self.utenti.togli_passkey(u.id)
            ok = True
        else:
            return self._errore(start, "400 Bad Request", "Richiesta non valida.")
        if not ok:
            return self._errore(start, "409 Conflict", "Operazione non possibile in questo stato.")
        self._evento_admin(azione)
        return self._json(start, "200 OK", {"ok": True})

    @staticmethod
    def _evento_admin(azione: str):
        log.info(json.dumps({"evento": "admin_utenti", "azione": azione}))


def dove(u: Utente) -> str:
    return (f"scala {u.scala}, " if u.scala else "") + f"int. {u.interno}"


def qr_righe(testo: str) -> list[str]:
    """Matrice del QR come righe di '0'/'1' (disegnata dalla pagina: niente immagini né HTML dal server)."""
    import segno
    return ["".join("1" if m else "0" for m in riga) for riga in segno.make(testo, error="m", micro=False).matrix]

