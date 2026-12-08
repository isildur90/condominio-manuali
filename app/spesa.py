"""Contatore di domande e spesa (SQLite, scrivibile solo in /dati).

Prima di chiamare l'API si PRENOTA il costo massimo possibile della domanda (token in ingresso
stimati + max_token in uscita) in una transazione IMMEDIATE: due richieste concorrenti non
possono sforare il tetto. Dopo la risposta la prenotazione viene sostituita dal costo reale.
Niente dati personali: solo date, conteggi e importi.
"""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

FUSO = ZoneInfo("Europe/Rome")


class TettoRaggiunto(Exception):
    pass


class Spesa:
    def __init__(self, percorso: Path, tetto_giorno: int, tetto_mese: int, domande_giorno: int):
        self.tetto_giorno, self.tetto_mese, self.domande_giorno = tetto_giorno, tetto_mese, domande_giorno
        self._lock = threading.Lock()
        self.db = sqlite3.connect(percorso, isolation_level=None, check_same_thread=False, timeout=10)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS giorni(
            giorno TEXT PRIMARY KEY, domande INTEGER NOT NULL DEFAULT 0,
            micro_usd INTEGER NOT NULL DEFAULT 0)""")

    @staticmethod
    def _oggi() -> tuple[str, str]:
        d = datetime.now(FUSO)
        return d.strftime("%Y-%m-%d"), d.strftime("%Y-%m")

    def prenota(self, micro_usd_max: int) -> str:
        giorno, mese = self._oggi()
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                r = self.db.execute("SELECT domande, micro_usd FROM giorni WHERE giorno=?", (giorno,)).fetchone()
                domande, speso_g = r if r else (0, 0)
                speso_m = self.db.execute("SELECT COALESCE(SUM(micro_usd),0) FROM giorni WHERE giorno LIKE ?",
                                          (mese + "-%",)).fetchone()[0]
                if domande >= self.domande_giorno:
                    raise TettoRaggiunto("domande_giorno")
                if speso_g + micro_usd_max > self.tetto_giorno:
                    raise TettoRaggiunto("spesa_giorno")
                if speso_m + micro_usd_max > self.tetto_mese:
                    raise TettoRaggiunto("spesa_mese")
                self.db.execute("""INSERT INTO giorni(giorno, domande, micro_usd) VALUES (?,1,?)
                    ON CONFLICT(giorno) DO UPDATE SET domande=domande+1, micro_usd=micro_usd+excluded.micro_usd""",
                                (giorno, micro_usd_max))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return giorno

    def conferma(self, giorno: str, prenotato: int, reale: int) -> None:
        """Sostituisce la prenotazione col costo reale (mai sotto zero)."""
        with self._lock:
            self.db.execute("UPDATE giorni SET micro_usd = MAX(0, micro_usd - ? + ?) WHERE giorno=?",
                            (prenotato, reale, giorno))

    def stato(self) -> dict:
        giorno, mese = self._oggi()
        with self._lock:
            r = self.db.execute("SELECT domande, micro_usd FROM giorni WHERE giorno=?", (giorno,)).fetchone() or (0, 0)
            m = self.db.execute("SELECT COALESCE(SUM(micro_usd),0) FROM giorni WHERE giorno LIKE ?",
                                (mese + "-%",)).fetchone()[0]
        return {"domande_oggi": r[0], "usd_oggi": r[1] / 1e6, "usd_mese": m / 1e6}
