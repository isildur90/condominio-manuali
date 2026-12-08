"""Condòmini, passkey, inviti e sessioni (SQLite in /dati, scrivibile solo dal sito).

Deny by default:
- un condòmino entra SOLO con una passkey (impronta/volto) registrata tramite un invito monouso
  creato dall'amministratore; nessuna password, nessuna email;
- inviti e sessioni sono valori casuali da 256 bit; nel database c'è solo il loro SHA-256, così una
  copia del database non permette di entrare;
- a ogni richiesta la sessione viene riletta insieme allo stato dell'utente: sospeso o eliminato =
  fuori subito. Scadenza per inattività e assoluta, più corte per gli amministratori.

Uso da riga di comando, dentro il container (unico modo di creare il PRIMO amministratore o di
recuperarne l'accesso):
    docker exec -it condominio-web python -m app.utenti admin "Nome Cognome" "Scala" "Interno"
        (senza "Scala" se il condominio ha una sola scala, cioè SCALE vuoto)
    docker exec -it condominio-web python -m app.utenti invito <id>
    docker exec -it condominio-web python -m app.utenti elenco
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

RUOLI = ("condomino", "admin")
STATI = ("richiesta", "attivo", "sospeso")
NOME_MIN, NOME_MAX = 3, 80
INTERNO_MIN, INTERNO_MAX = 1, 20
SCALA = re.compile(r"^[A-Za-z0-9]{1,10}$")
TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")          # secrets.token_urlsafe(32)
DURATA_INVITO = 48 * 3600
DURATA_INVITO_CLI = 30 * 60                          # inviti dalla riga di comando: mezz'ora
DURATA_RICHIESTA = 30 * 86400                        # richieste non approvate: cancellate dopo 30 giorni
MAX_PASSKEY = 5                                      # per utente (telefono, tablet, computer…)
# (inattività, durata assoluta) in secondi
DURATE_SESSIONE = {"condomino": (7 * 86400, 30 * 86400), "admin": (30 * 60, 12 * 3600)}
AGGIORNA_ULTIMO = 60                                 # non riscrive "ultimo uso" più di una volta al minuto


def impronta(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def nuovo_token() -> str:
    return secrets.token_urlsafe(32)


@dataclass(frozen=True)
class Utente:
    id: int
    maniglia: bytes          # user handle WebAuthn: 32 byte casuali, nessun dato personale
    nome: str
    scala: str               # "" se il condominio ha una sola scala
    interno: str
    ruolo: str
    stato: str


class Archivio:
    def __init__(self, percorso: Path):
        self._lock = threading.Lock()
        self.db = sqlite3.connect(percorso, isolation_level=None, check_same_thread=False, timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.executescript("""
CREATE TABLE IF NOT EXISTS utenti(
    id INTEGER PRIMARY KEY,
    maniglia BLOB NOT NULL UNIQUE CHECK(length(maniglia) = 32),
    nome TEXT NOT NULL, interno TEXT NOT NULL,
    ruolo TEXT NOT NULL CHECK(ruolo IN ('condomino','admin')),
    stato TEXT NOT NULL CHECK(stato IN ('richiesta','attivo','sospeso')),
    creato INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS passkey(
    id BLOB PRIMARY KEY,
    utente INTEGER NOT NULL REFERENCES utenti(id) ON DELETE CASCADE,
    chiave BLOB NOT NULL, contatore INTEGER NOT NULL,
    creata INTEGER NOT NULL, usata INTEGER);
CREATE INDEX IF NOT EXISTS passkey_utente ON passkey(utente);
CREATE TABLE IF NOT EXISTS inviti(
    impronta BLOB PRIMARY KEY,
    utente INTEGER NOT NULL UNIQUE REFERENCES utenti(id) ON DELETE CASCADE,
    scade INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessioni(
    impronta BLOB PRIMARY KEY,
    utente INTEGER NOT NULL REFERENCES utenti(id) ON DELETE CASCADE,
    creata INTEGER NOT NULL, ultimo INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessioni_utente ON sessioni(utente);
""")
        colonne = {r[1] for r in self.db.execute("PRAGMA table_info(utenti)")}
        if "scala" not in colonne:
            self.db.execute("ALTER TABLE utenti ADD COLUMN scala TEXT NOT NULL DEFAULT ''")
        try:
            os.chmod(percorso, 0o600)
        except OSError:
            pass

    # ───────────── utilità ─────────────
    def _tx(self):
        """Transazione esclusiva (BEGIN IMMEDIATE) sotto lock: tutto o niente."""
        archivio = self

        class _T:
            def __enter__(self):
                archivio._lock.acquire()
                archivio.db.execute("BEGIN IMMEDIATE")
                return archivio.db

            def __exit__(self, tipo, *_):
                try:
                    archivio.db.execute("ROLLBACK" if tipo else "COMMIT")
                finally:
                    archivio._lock.release()
                return False
        return _T()

    @staticmethod
    def _utente(r) -> Utente | None:
        return Utente(*r) if r else None

    _CAMPI = "u.id, u.maniglia, u.nome, u.scala, u.interno, u.ruolo, u.stato"

    def pulisci(self, adesso: int | None = None) -> None:
        t = int(time.time()) if adesso is None else adesso
        with self._tx() as db:
            db.execute("DELETE FROM inviti WHERE scade <= ?", (t,))
            db.execute("DELETE FROM utenti WHERE stato='richiesta' AND creato <= ?", (t - DURATA_RICHIESTA,))
            for ruolo, (inattiva, assoluta) in DURATE_SESSIONE.items():
                db.execute("DELETE FROM sessioni WHERE utente IN (SELECT id FROM utenti WHERE ruolo=?) "
                           "AND (ultimo <= ? OR creata <= ?)", (ruolo, t - inattiva, t - assoluta))

    # ───────────── richieste e utenti ─────────────
    def richiedi(self, nome: str, scala: str, interno: str, max_in_attesa: int) -> bool:
        """Nuova richiesta d'accesso; False se ce ne sono già troppe in attesa."""
        with self._tx() as db:
            n = db.execute("SELECT COUNT(*) FROM utenti WHERE stato='richiesta'").fetchone()[0]
            if n >= max_in_attesa:
                return False
            db.execute("INSERT INTO utenti(maniglia, nome, scala, interno, ruolo, stato, creato) VALUES (?,?,?,?,?,?,?)",
                       (secrets.token_bytes(32), nome, scala, interno, "condomino", "richiesta", int(time.time())))
        return True

    def crea(self, nome: str, scala: str, interno: str, ruolo: str = "condomino") -> int:
        assert ruolo in RUOLI
        with self._tx() as db:
            c = db.execute("INSERT INTO utenti(maniglia, nome, scala, interno, ruolo, stato, creato) "
                           "VALUES (?,?,?,?,?,?,?)",
                           (secrets.token_bytes(32), nome, scala, interno, ruolo, "attivo", int(time.time())))
            return c.lastrowid

    def utente(self, id_: int) -> Utente | None:
        with self._lock:
            return self._utente(self.db.execute(
                f"SELECT {self._CAMPI} FROM utenti u WHERE id=?", (id_,)).fetchone())

    def elenco(self) -> list[dict]:
        t = int(time.time())
        with self._lock:
            righe = self.db.execute(
                "SELECT u.id, u.nome, u.interno, u.ruolo, u.stato, u.creato, u.scala, "
                "(SELECT COUNT(*) FROM passkey p WHERE p.utente=u.id), "
                "(SELECT MAX(usata) FROM passkey p WHERE p.utente=u.id), "
                "(SELECT scade FROM inviti i WHERE i.utente=u.id AND i.scade > ?) AS invito "
                "FROM utenti u ORDER BY u.stato <> 'richiesta', u.scala COLLATE NOCASE, u.interno COLLATE NOCASE, u.nome COLLATE NOCASE",
                (t,)).fetchall()
        return [{"id": r[0], "nome": r[1], "interno": r[2], "ruolo": r[3], "stato": r[4], "creato": r[5],
                 "scala": r[6], "passkey": r[7], "ultimo_accesso": r[8], "invito_scade": r[9]} for r in righe]

    def conta_admin_attivi(self) -> int:
        with self._lock:
            return self.db.execute("SELECT COUNT(*) FROM utenti WHERE ruolo='admin' AND stato='attivo'").fetchone()[0]

    def imposta(self, id_: int, *, stato: str | None = None, ruolo: str | None = None) -> bool:
        """Cambia stato o ruolo. Sospendere o cambiare ruolo chiude subito tutte le sessioni dell'utente."""
        with self._tx() as db:
            if stato is not None:
                assert stato in STATI
                c = db.execute("UPDATE utenti SET stato=? WHERE id=? AND stato<>'richiesta'", (stato, id_))
            else:
                assert ruolo in RUOLI
                c = db.execute("UPDATE utenti SET ruolo=? WHERE id=? AND stato<>'richiesta'", (ruolo, id_))
            if c.rowcount:
                # sessioni chiuse e inviti non usati annullati: un link mandato a un condòmino non
                # deve diventare un link da amministratore, né restare valido per un sospeso
                db.execute("DELETE FROM sessioni WHERE utente=?", (id_,))
                db.execute("DELETE FROM inviti WHERE utente=?", (id_,))
            return c.rowcount == 1

    def approva(self, id_: int) -> bool:
        with self._tx() as db:
            return db.execute("UPDATE utenti SET stato='attivo' WHERE id=? AND stato='richiesta'",
                              (id_,)).rowcount == 1

    def elimina(self, id_: int) -> bool:
        """Elimina l'utente con passkey, inviti e sessioni (ON DELETE CASCADE)."""
        with self._tx() as db:
            return db.execute("DELETE FROM utenti WHERE id=?", (id_,)).rowcount == 1

    def togli_passkey(self, id_: int) -> int:
        """Revoca tutte le passkey dell'utente (telefono perso), chiude le sue sessioni e annulla
        l'eventuale link non usato (potrebbe essere nei messaggi del telefono perso)."""
        with self._tx() as db:
            n = db.execute("DELETE FROM passkey WHERE utente=?", (id_,)).rowcount
            db.execute("DELETE FROM sessioni WHERE utente=?", (id_,))
            db.execute("DELETE FROM inviti WHERE utente=?", (id_,))
            return n

    # ───────────── inviti ─────────────
    def invita(self, id_: int, durata: int | None = None) -> str | None:
        """Nuovo invito monouso per un utente attivo (sostituisce quello precedente).
        Durata predefinita: 48 ore per i condòmini, 30 minuti per gli amministratori."""
        token = nuovo_token()
        with self._tx() as db:
            r = db.execute("SELECT ruolo FROM utenti WHERE id=? AND stato='attivo'", (id_,)).fetchone()
            if not r:
                return None
            if durata is None:
                durata = DURATA_INVITO_CLI if r[0] == "admin" else DURATA_INVITO
            db.execute("INSERT INTO inviti(impronta, utente, scade) VALUES (?,?,?) "
                       "ON CONFLICT(utente) DO UPDATE SET impronta=excluded.impronta, scade=excluded.scade",
                       (impronta(token), id_, int(time.time()) + durata))
        return token

    def da_invito(self, token: str) -> Utente | None:
        """Utente dell'invito se valido (non scaduto, utente attivo). NON consuma l'invito."""
        if not TOKEN.match(token or ""):
            return None
        with self._lock:
            return self._utente(self.db.execute(
                f"SELECT {self._CAMPI} FROM inviti i JOIN utenti u ON u.id=i.utente "
                "WHERE i.impronta=? AND i.scade > ? AND u.stato='attivo'",
                (impronta(token), int(time.time()))).fetchone())

    def id_passkey(self, id_: int) -> list[bytes]:
        with self._lock:
            return [r[0] for r in self.db.execute("SELECT id FROM passkey WHERE utente=?", (id_,))]

    def registra_passkey(self, token: str, utente_id: int, cred_id: bytes, chiave: bytes,
                         contatore: int) -> str | None:
        """In una sola transazione: invito ancora valido e dello stesso utente, passkey nuova,
        invito consumato, sessione creata. Restituisce il token di sessione, o None."""
        t = int(time.time())
        sessione = nuovo_token()
        with self._tx() as db:
            r = db.execute("SELECT i.utente FROM inviti i JOIN utenti u ON u.id=i.utente "
                           "WHERE i.impronta=? AND i.scade > ? AND u.stato='attivo'",
                           (impronta(token), t)).fetchone()
            if not r or r[0] != utente_id:
                return None
            if db.execute("SELECT 1 FROM passkey WHERE id=?", (cred_id,)).fetchone():
                return None
            if db.execute("SELECT COUNT(*) FROM passkey WHERE utente=?", (utente_id,)).fetchone()[0] >= MAX_PASSKEY:
                return None
            db.execute("INSERT INTO passkey(id, utente, chiave, contatore, creata, usata) VALUES (?,?,?,?,?,?)",
                       (cred_id, utente_id, chiave, contatore, t, t))
            db.execute("DELETE FROM inviti WHERE impronta=?", (impronta(token),))
            db.execute("INSERT INTO sessioni(impronta, utente, creata, ultimo) VALUES (?,?,?,?)",
                       (impronta(sessione), utente_id, t, t))
        return sessione

    # ───────────── accesso con passkey ─────────────
    def passkey(self, cred_id: bytes) -> tuple[Utente, bytes, int] | None:
        """(utente attivo, chiave pubblica, contatore) della passkey, o None."""
        with self._lock:
            r = self.db.execute(
                f"SELECT {self._CAMPI}, p.chiave, p.contatore FROM passkey p JOIN utenti u ON u.id=p.utente "
                "WHERE p.id=? AND u.stato='attivo'", (cred_id,)).fetchone()
        return (Utente(*r[:7]), r[7], r[8]) if r else None

    def accedi(self, cred_id: bytes, utente_id: int, contatore: int) -> str | None:
        """Aggiorna il contatore della passkey e crea una sessione nuova."""
        t = int(time.time())
        sessione = nuovo_token()
        with self._tx() as db:
            c = db.execute("UPDATE passkey SET contatore=?, usata=? WHERE id=? AND utente=? AND "
                           "EXISTS(SELECT 1 FROM utenti WHERE id=? AND stato='attivo')",
                           (contatore, t, cred_id, utente_id, utente_id))
            if c.rowcount != 1:
                return None
            db.execute("INSERT INTO sessioni(impronta, utente, creata, ultimo) VALUES (?,?,?,?)",
                       (impronta(sessione), utente_id, t, t))
        return sessione

    # ───────────── sessioni ─────────────
    def sessione(self, token: str, attivita: bool = True) -> Utente | None:
        """Utente della sessione se valida; altrimenti None (e la sessione scaduta viene cancellata).
        attivita=False: controllo automatico della pagina (aggiornamento periodico), che non conta come
        attività e quindi non rinvia la scadenza per inattività."""
        if not TOKEN.match(token or ""):
            return None
        t = int(time.time())
        h = impronta(token)
        with self._lock:
            r = self.db.execute(f"SELECT {self._CAMPI}, s.creata, s.ultimo FROM sessioni s "
                                "JOIN utenti u ON u.id=s.utente WHERE s.impronta=?", (h,)).fetchone()
            if not r:
                return None
            u, creata, ultimo = Utente(*r[:7]), r[7], r[8]
            inattiva, assoluta = DURATE_SESSIONE[u.ruolo]
            if u.stato != "attivo" or t - ultimo >= inattiva or t - creata >= assoluta:
                self.db.execute("DELETE FROM sessioni WHERE impronta=?", (h,))
                return None
            if attivita and t - ultimo >= AGGIORNA_ULTIMO:
                self.db.execute("UPDATE sessioni SET ultimo=? WHERE impronta=?", (t, h))
            return u

    def esci(self, token: str) -> None:
        if TOKEN.match(token or ""):
            with self._lock:
                self.db.execute("DELETE FROM sessioni WHERE impronta=?", (impronta(token),))


def testo_campo(v, minimo: int, massimo: int) -> str | None:
    """Testo di una riga, spazi compattati, senza caratteri di controllo; None se fuori misura."""
    from .quarantena import testo_pulito
    if not isinstance(v, str) or len(v) > massimo * 4:
        return None
    t = testo_pulito(v, massimo)
    return t if minimo <= len(t) <= massimo else None


def scale_ammesse(testo: str) -> tuple[str, ...]:
    """Scale del condominio da SCALE="A,B" (vuoto = scala unica, nessun campo)."""
    scale = tuple(dict.fromkeys(x.strip().upper() for x in testo.split(",") if x.strip()))
    if any(not SCALA.match(x) for x in scale):
        raise SystemExit("SCALE non valido: lettere o numeri separati da virgole, es. A,B")
    return scale


def _cli(argv: list[str]) -> int:
    archivio = Archivio(Path(os.environ.get("DB_UTENTI", "/dati/utenti.sqlite")))
    origine = os.environ.get("ORIGINE_PUBBLICA", "").rstrip("/")
    scale = scale_ammesse(os.environ.get("SCALE", ""))
    if argv[:1] == ["admin"] and len(argv) == (4 if scale else 3):
        nome = testo_campo(argv[1], NOME_MIN, NOME_MAX)
        scala = argv[2].strip().upper() if scale else ""
        interno = testo_campo(argv[-1], INTERNO_MIN, INTERNO_MAX)
        if not nome or not interno or (scale and scala not in scale):
            print("Servono nome (3-80 caratteri)" + (f", scala ({', '.join(scale)})" if scale else "") +
                  " e interno (1-20).", file=sys.stderr)
            return 2
        id_ = archivio.crea(nome, scala, interno, "admin")
    elif len(argv) == 2 and argv[0] == "invito" and argv[1].isdigit():
        id_ = int(argv[1])
    elif argv == ["elenco"]:
        for u in archivio.elenco():
            dove = (f'scala {u["scala"]}, ' if u["scala"] else "") + f'int. {u["interno"]}'
            print(f'{u["id"]:>4}  {u["ruolo"]:<9} {u["stato"]:<9} passkey={u["passkey"]}  {dove} · {u["nome"]}')
        return 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    token = archivio.invita(id_, DURATA_INVITO_CLI)   # dalla riga di comando sempre 30 minuti
    if token is None:
        print("Utente inesistente o non attivo.", file=sys.stderr)
        return 1
    print(f"Invito monouso, valido 30 minuti (aprirlo sul telefono dell'utente {id_}):")
    print(f"{origine}/invito#{token}")
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
