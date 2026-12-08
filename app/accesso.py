"""Verifica dell'accesso amministratore tramite Cloudflare Access (difesa in profondità).

Cloudflare Access protegge già /admin a monte (codice via email). Qui, in più, l'app accetta una
richiesta /admin SOLO se porta un JWT di Access valido:
- firma RS256 verificata con le chiavi pubbliche del team (scaricate tramite il proxy d'uscita);
- `aud` = tag dell'applicazione Access, `iss` = dominio del team, `exp`/`iat` obbligatori;
- email nell'elenco degli amministratori (deny by default).
Se qualcosa manca o non torna: accesso negato (fail closed).
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time

import jwt

log = logging.getLogger("condominio.accesso")
TEAM_VALIDO = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com$")
AUD_VALIDO = re.compile(r"^[0-9a-f]{64}$")
DURATA_CHIAVI = 3600       # le chiavi del team ruotano raramente
RIPROVA_MIN = 60           # una chiave sconosciuta fa riscaricare al più una volta al minuto


class VerificaAccess:
    def __init__(self, team: str, aud: str, ammessi: frozenset[str], apri_url):
        if not TEAM_VALIDO.match(team):
            raise SystemExit("ACCESS_TEAM non valido (es. nome.cloudflareaccess.com)")
        if not AUD_VALIDO.match(aud):
            raise SystemExit("ACCESS_AUD non valido (64 caratteri esadecimali)")
        if not ammessi:
            raise SystemExit("ADMIN_EMAIL vuoto")
        self.iss = f"https://{team}"
        self.url_chiavi = f"{self.iss}/cdn-cgi/access/certs"
        self.aud = aud
        self.ammessi = ammessi
        self.apri_url = apri_url
        self._chiavi: dict[str, object] = {}
        self._scaricate = 0.0
        self._tentativo = float("-inf")
        self._lock = threading.Lock()

    def _scarica(self) -> None:
        with self.apri_url.open(self.url_chiavi, timeout=8) as r:
            dati = json.loads(r.read(256 * 1024))
        chiavi = {}
        for k in dati.get("keys", []):
            if k.get("kty") == "RSA" and k.get("kid") and k.get("use", "sig") == "sig":
                chiavi[k["kid"]] = jwt.PyJWK(k, algorithm="RS256").key
        if not chiavi:
            raise ValueError("nessuna chiave")
        self._chiavi, self._scaricate = chiavi, time.monotonic()

    def _chiave(self, kid: str):
        with self._lock:
            adesso = time.monotonic()
            scadute = adesso - self._scaricate > DURATA_CHIAVI
            if (scadute or kid not in self._chiavi) and adesso - self._tentativo > RIPROVA_MIN:
                self._tentativo = adesso
                try:
                    self._scarica()
                except Exception:
                    log.warning("chiavi di Cloudflare Access non scaricate")
            return self._chiavi.get(kid)

    def email(self, token: str) -> str | None:
        """Email dell'amministratore se il token è valido e ammesso, altrimenti None."""
        if not token or len(token) > 8192:
            return None
        try:
            testata = jwt.get_unverified_header(token)
            if testata.get("alg") != "RS256" or not isinstance(testata.get("kid"), str):
                return None
            chiave = self._chiave(testata["kid"])
            if chiave is None:
                return None
            dati = jwt.decode(token, chiave, algorithms=["RS256"], audience=self.aud, issuer=self.iss,
                              leeway=30, options={"require": ["exp", "iat", "iss", "aud"]})
        except jwt.PyJWTError:
            return None
        email = dati.get("email")
        if not isinstance(email, str):
            return None
        email = email.strip().lower()
        return email if email in self.ammessi else None
