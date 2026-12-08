#!/usr/bin/env python3
"""Proxy d'uscita con allowlist (solo HTTP CONNECT verso host:443 in elenco).

È l'UNICA strada verso Internet del servizio: il container dell'app sta solo su reti Docker
interne (senza gateway) e raggiunge fuori soltanto passando di qui.
- Solo CONNECT, solo porta 443, solo host esattamente in allowlist (niente jolly).
- Allowlist PER CLIENT (ALLOWLIST_CLIENT, per IP statico del container): il sito raggiunge solo
  Anthropic, Turnstile e Cloudflare Access; l'aggiornatore delle firme antivirus solo
  database.clamav.net. Un client non in elenco non raggiunge nulla.
- Il nome viene risolto QUI e ci si collega all'IP: se un indirizzo risolto non è pubblico
  (LAN, loopback, link-local, rete Docker...) la connessione è rifiutata. Così nemmeno un DNS
  manomesso porta verso Home Assistant, Mosquitto o la LAN.
- Il TLS resta end-to-end fra app e destinazione: il proxy non vede il contenuto.
- Nei log: solo host di destinazione ed esito, mai l'IP del client.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket

def _host(h: str) -> str | None:
    h = h.strip().lower()
    return h if h and len(h) <= 253 and all(c.isalnum() or c in "-." for c in h) else None


def allowlist_client(testo: str) -> dict[str, frozenset[str]]:
    """«10.0.0.2=a.com,b.com;10.0.0.3=c.com» → {IP: {host}} (host vuoti ignorati)."""
    mappa = {}
    for voce in testo.split(";"):
        if not voce.strip():
            continue
        ip, _, hosts = voce.partition("=")
        ip = str(ipaddress.ip_address(ip.strip()))
        mappa[ip] = frozenset(h for h in map(_host, hosts.split(",")) if h)
    return mappa


ALLOWLIST = frozenset(h for h in map(_host, os.environ.get(
    "ALLOWLIST", "api.anthropic.com,challenges.cloudflare.com").split(",")) if h)
PER_CLIENT = allowlist_client(os.environ.get("ALLOWLIST_CLIENT", ""))
PORTA = int(os.environ.get("PORTA", "3128"))
MAX_CONNESSIONI = int(os.environ.get("MAX_CONNESSIONI", "64"))
INATTIVITA = float(os.environ.get("INATTIVITA_S", "120"))
MAX_TESTATA = 8192

log = logging.getLogger("uscita")
posti = asyncio.Semaphore(MAX_CONNESSIONI)


async def leggi_testata(r: asyncio.StreamReader) -> bytes:
    dati = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=10)
    if len(dati) > MAX_TESTATA:
        raise ValueError("testata troppo lunga")
    return dati


async def risolvi_pubblico(host: str) -> str:
    infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    indirizzi = {i[4][0] for i in infos}
    if not indirizzi or not all(ipaddress.ip_address(a).is_global for a in indirizzi):
        raise PermissionError("indirizzo non pubblico")
    # preferisce IPv4 (le reti Docker qui sono solo IPv4)
    return sorted(indirizzi, key=lambda a: ":" in a)[0]


async def travasa(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while True:
            dati = await asyncio.wait_for(r.read(65536), timeout=INATTIVITA)
            if not dati:
                break
            w.write(dati)
            await w.drain()
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def gestisci(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
    if posti.locked():
        cw.close()
        return
    async with posti:
        host = "?"
        try:
            peer = cw.get_extra_info("peername")
            consentiti = PER_CLIENT.get(peer[0] if peer else "", frozenset()) if PER_CLIENT else ALLOWLIST
            testata = await leggi_testata(cr)
            riga = testata.split(b"\r\n", 1)[0].decode("ascii")
            metodo, destinazione, versione = riga.split(" ")
            host, _, porta = destinazione.rpartition(":")
            host = host.lower()
            if metodo != "CONNECT" or porta != "443" or host not in consentiti or not versione.startswith("HTTP/1."):
                raise PermissionError("destinazione non consentita")
            ip = await risolvi_pubblico(host)
            sr, sw = await asyncio.wait_for(asyncio.open_connection(ip, 443), timeout=10)
        except PermissionError as e:
            log.warning("rifiutato host=%r: %s", host[:100], e)
            cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await cw.drain()
            cw.close()
            return
        except Exception as e:
            log.warning("errore host=%r: %s", host[:100], type(e).__name__)
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            try:
                await cw.drain()
            finally:
                cw.close()
            return
        log.info("tunnel host=%s", host)
        cw.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await cw.drain()
        await asyncio.gather(travasa(cr, sw), travasa(sr, cw))


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    server = await asyncio.start_server(gestisci, "0.0.0.0", PORTA, limit=MAX_TESTATA * 2)
    if PER_CLIENT:
        for ip, hosts in sorted(PER_CLIENT.items()):
            log.info("allowlist %s → %s", ip, ",".join(sorted(hosts)) or "(niente)")
    else:
        log.info("allowlist=%s", ",".join(sorted(ALLOWLIST)))
    log.info("in ascolto su :%d", PORTA)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
