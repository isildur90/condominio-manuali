"""Ricerca delle pagine pertinenti nell'indice FTS5 (BM25). Solo libreria standard.

Il testo dell'utente non arriva MAI grezzo a MATCH: viene ridotto a parole alfanumeriche,
ognuna racchiusa fra virgolette, unite con OR. Niente operatori FTS5 dall'esterno.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

VERSIONE_INDICE = 1

SCHEMA = """
CREATE TABLE meta(chiave TEXT PRIMARY KEY, valore TEXT NOT NULL);
CREATE TABLE documenti(
  id TEXT PRIMARY KEY, titolo TEXT NOT NULL, gruppo TEXT NOT NULL,
  pagine INTEGER NOT NULL, byte INTEGER NOT NULL, sha256 TEXT NOT NULL, ai INTEGER NOT NULL);
CREATE TABLE pagine(
  id INTEGER PRIMARY KEY, doc_id TEXT NOT NULL REFERENCES documenti(id),
  pagina INTEGER NOT NULL, etichetta TEXT, lingua TEXT NOT NULL, testo TEXT NOT NULL);
CREATE VIRTUAL TABLE pagine_fts USING fts5(
  testo, content='pagine', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
"""

MAX_PAROLE = 16
MAX_DOMANDA = 600

PAROLE_VUOTE = set("""
a ad al allo ai agli all alla alle anche avere c ce che chi ci come con cosa cui da dal dallo dai
dagli dalla dalle del dello dei degli della delle devo di dove e ed è era fa fare gli ha hai ho i
il in io la le li lo ma mi mia mio ne nei negli nel nello nella nelle no non o per perché più può
quale quali quando quello questa questo se si sia sono su sul sullo sui sugli sulla sulle ti tra
fra tu un una uno vi voi mio mia miei mie suo sua significa vuol dire cos mostra appare compare
salve buongiorno ciao grazie favore aiuto domanda vorrei sapere mi potete potresti
""".split())

# Parole di tutti i giorni → termini usati nei manuali (i condomini non conoscono il gergo tecnico).
SINONIMI = {
    "calda": "acs sanitaria", "caldo": "riscaldamento acs", "doccia": "acs sanitaria",
    "rubinetto": "acs sanitaria", "rubinetti": "acs sanitaria", "bollitore": "accumulo acs",
    "boiler": "accumulo acs", "serbatoio": "accumulo", "termosifoni": "riscaldamento radiatori",
    "termosifone": "riscaldamento radiatori", "caloriferi": "riscaldamento radiatori",
    "pavimento": "radiante", "fresco": "raffrescamento raffreddamento",
    "freddo": "raffrescamento raffreddamento", "condizionatore": "raffrescamento fancoil",
    "gocciola": "condensa scarico", "goccia": "condensa scarico", "gocciolare": "condensa scarico",
    "perde": "perdita condensa", "allagato": "perdita condensa scarico",
    "schermo": "display", "lampeggia": "allarme errore", "codice": "errore allarme",
    "rumore": "rumorosità vibrazioni", "rumorosa": "rumorosità vibrazioni", "fischia": "rumorosità",
    "pulire": "pulizia filtro manutenzione", "pulisco": "pulizia filtro manutenzione",
    "sporco": "pulizia filtro", "consuma": "consumo energia", "consumi": "consumo energia",
    "bolletta": "consumo energia", "spenta": "accensione alimentazione",
    "spento": "accensione alimentazione", "accende": "accensione alimentazione",
    "ghiaccio": "sbrinamento", "brina": "sbrinamento", "legionella": "antilegionella disinfezione",
    "telecomando": "comando", "termostato": "comando temperatura", "fancoil": "ventilconvettore",
    "ventola": "ventilatore", "orario": "fasce orarie programmazione", "programmare": "programmazione fasce",
}
MAX_TERMINI = 28

PAROLA = re.compile(r"[0-9a-zà-ÿ]+", re.I)


@dataclass(frozen=True)
class Pagina:
    doc_id: str
    titolo: str
    pagina: int
    etichetta: str | None
    lingua: str
    testo: str
    punteggio: float

    @property
    def riferimento(self) -> str:
        if self.etichetta:
            return f"pag. {self.etichetta} (pag. {self.pagina} del PDF)"
        return f"pag. {self.pagina}"


def parole_chiave(domanda: str) -> list[str]:
    viste, out = set(), []
    for p in PAROLA.findall(domanda[:MAX_DOMANDA].lower()):
        if p in PAROLE_VUOTE or (len(p) < 3 and not any(c.isdigit() for c in p)):
            continue
        if p not in viste:
            viste.add(p)
            out.append(p)
    out = out[:MAX_PAROLE]
    for p in list(out):
        for extra in SINONIMI.get(p, "").split():
            if extra not in viste:
                viste.add(extra)
                out.append(extra)
    return out[:MAX_TERMINI]


def espressione_fts(parole: list[str]) -> str | None:
    """Ogni parola fra virgolette; le parole lunghe anche come prefisso (errore/errori, flussostato/flussostati)."""
    termini = []
    for p in parole:
        termini.append(f'"{p}"')
        if len(p) >= 6 and p.isalpha():
            termini.append(f'"{p[:-2]}"*')
    return " OR ".join(termini) if termini else None


def apri(percorso: Path) -> sqlite3.Connection:
    """Connessione in sola lettura (il file dell'indice è montato :ro nel container)."""
    db = sqlite3.connect(f"file:{percorso}?mode=ro&immutable=1", uri=True, check_same_thread=False)
    db.execute("PRAGMA query_only = ON")
    v = db.execute("SELECT valore FROM meta WHERE chiave='versione'").fetchone()
    if not v or int(v[0]) != VERSIONE_INDICE:
        raise RuntimeError("indice di versione diversa: ricostruirlo con strumenti/indicizza.py")
    return db


def cerca(db: sqlite3.Connection, domanda: str, quante: int = 6, per_documento: int = 3,
          lingua: str = "it") -> list[Pagina]:
    """Pagine più pertinenti; prima quelle nella lingua scelta (o di lingua incerta), poi le altre."""
    espr = espressione_fts(parole_chiave(domanda))
    if not espr:
        return []
    righe = db.execute(
        """SELECT p.doc_id, d.titolo, p.pagina, p.etichetta, p.lingua, p.testo, bm25(pagine_fts) AS r
             FROM pagine_fts JOIN pagine p ON p.id = pagine_fts.rowid JOIN documenti d ON d.id = p.doc_id
            WHERE pagine_fts MATCH ? ORDER BY r LIMIT 200""", (espr,)).fetchall()
    preferite = [r for r in righe if r[4] in (lingua, "xx")]
    altre = [r for r in righe if r[4] not in (lingua, "xx")]
    scelte, per_doc = [], {}
    for r in preferite + altre:
        if per_doc.get(r[0], 0) >= per_documento:
            continue
        per_doc[r[0]] = per_doc.get(r[0], 0) + 1
        scelte.append(Pagina(r[0], r[1], r[2], r[3], r[4], r[5], -r[6]))
        if len(scelte) >= quante:
            break
    return scelte
