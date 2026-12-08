"""Limiti per client, solo in memoria (si azzerano al riavvio: nessun dato persistito).

L'IP non viene mai conservato in chiaro: la chiave è HMAC-SHA256(IP) con un sale casuale da 256 bit
generato all'avvio e mai scritto da nessuna parte.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque


class Limitatore:
    def __init__(self, per_10min: int, per_giorno: int, max_chiavi: int = 50_000):
        self.per_10min, self.per_giorno, self.max_chiavi = per_10min, per_giorno, max_chiavi
        self._sale = secrets.token_bytes(32)
        self._eventi: dict[bytes, deque[float]] = {}
        self._lock = threading.Lock()

    def chiave(self, ip: str) -> bytes:
        return hmac.new(self._sale, ip.encode(), hashlib.sha256).digest()

    def consenti(self, ip: str, adesso: float | None = None) -> bool:
        t = time.monotonic() if adesso is None else adesso
        k = self.chiave(ip)
        with self._lock:
            ev = self._eventi.get(k)
            if ev is None:
                if len(self._eventi) >= self.max_chiavi:
                    self._pulisci(t)
                    if len(self._eventi) >= self.max_chiavi:
                        return False  # memoria piena: fail closed
                ev = self._eventi[k] = deque()
            while ev and t - ev[0] > 86_400:
                ev.popleft()
            ultimi_10 = sum(1 for x in ev if t - x <= 600)
            if ultimi_10 >= self.per_10min or len(ev) >= self.per_giorno:
                return False
            ev.append(t)
            return True

    def _pulisci(self, t: float) -> None:
        for k in [k for k, ev in self._eventi.items() if not ev or t - ev[-1] > 86_400]:
            del self._eventi[k]
