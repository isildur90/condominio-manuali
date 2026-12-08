"""Configurazione da variabili d'ambiente e file di segreti. Fallisce all'avvio se qualcosa manca
o è incoerente (fail closed): meglio un servizio fermo che uno aperto o senza tetto di spesa."""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path


def _env(nome: str, predefinito: str | None = None) -> str:
    v = os.environ.get(nome, predefinito)
    if v is None or v == "":
        raise SystemExit(f"configurazione mancante: {nome}")
    return v


def _segreto(percorso: str) -> str:
    p = Path(percorso)
    if not p.is_file():
        raise SystemExit(f"file di segreto mancante: {percorso}")
    v = p.read_text(encoding="utf-8").strip()
    if not v:
        raise SystemExit(f"file di segreto vuoto: {percorso}")
    return v


@dataclass(frozen=True)
class Config:
    origine: str                    # es. https://condominio.example.org (controllo Origin)
    modello: str
    sforzo: str                     # output_config.effort
    max_token: int
    pagine_per_domanda: int
    cartella_manuali: Path
    indice: Path
    db_uso: Path
    proxy_uscita: str | None
    proxy_fidato: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    # tetti (in micro-dollari per non avere float nel DB)
    tetto_giorno_micro: int
    tetto_mese_micro: int
    domande_giorno: int
    prezzo_input_mtok: float        # $ per milione di token in ingresso (stima prudente)
    prezzo_output_mtok: float
    limite_ip_10min: int
    limite_ip_giorno: int
    turnstile_sitekey: str | None
    turnstile_segreto: str | None
    # proposte di nuovi manuali (fase 2): spente se PROPOSTE=no
    proposte: bool
    quarantena: Path
    cartella_aggiunti: Path
    max_pdf_byte: int
    proposte_ip_giorno: int
    proposte_giorno: int
    proposte_in_attesa: int
    quarantena_max_byte: int
    # /admin dietro Cloudflare Access: attivo solo se team, aud ed email sono tutti impostati
    access_team: str | None
    access_aud: str | None
    admin_email: frozenset[str]


def carica() -> Config:
    turnstile = _env("TURNSTILE", "si").lower()
    if turnstile not in ("si", "no"):
        raise SystemExit("TURNSTILE deve essere 'si' o 'no'")
    sitekey = segreto_ts = None
    if turnstile == "si":
        sitekey = _env("TURNSTILE_SITEKEY")
        segreto_ts = _segreto(_env("TURNSTILE_SEGRETO_FILE", "/run/secrets/turnstile_secret"))
    proxy_fidato = os.environ.get("PROXY_FIDATO")
    origine = _env("ORIGINE_PUBBLICA")
    if not origine.startswith("https://") and os.environ.get("SVILUPPO") != "1":
        raise SystemExit("ORIGINE_PUBBLICA deve essere https://")
    proposte = _env("PROPOSTE", "no").lower()
    if proposte not in ("si", "no"):
        raise SystemExit("PROPOSTE deve essere 'si' o 'no'")
    if proposte == "si" and turnstile != "si" and os.environ.get("SVILUPPO") != "1":
        raise SystemExit("PROPOSTE=si richiede TURNSTILE=si")
    access_team = os.environ.get("ACCESS_TEAM", "").strip().lower() or None
    access_aud = os.environ.get("ACCESS_AUD", "").strip().lower() or None
    admin_email = frozenset(x.strip().lower() for x in os.environ.get("ADMIN_EMAIL", "").split(",") if x.strip())
    if any((access_team, access_aud, admin_email)) and not all((access_team, access_aud, admin_email)):
        raise SystemExit("per /admin servono insieme ACCESS_TEAM, ACCESS_AUD e ADMIN_EMAIL")
    effort = _env("SFORZO", "medium")
    if effort not in ("low", "medium", "high", "xhigh", "max"):
        raise SystemExit("SFORZO non valido")
    return Config(
        origine=origine.rstrip("/"),
        modello=_env("MODELLO", "claude-opus-5-5"),
        sforzo=effort,
        max_token=int(_env("MAX_TOKEN", "6000")),
        pagine_per_domanda=int(_env("PAGINE_PER_DOMANDA", "6")),
        cartella_manuali=Path(_env("CARTELLA_MANUALI", "/manuali")),
        indice=Path(_env("INDICE", "/indice/indice.sqlite")),
        db_uso=Path(_env("DB_USO", "/dati/uso.sqlite")),
        proxy_uscita=os.environ.get("PROXY_USCITA") or None,
        proxy_fidato=ipaddress.ip_address(proxy_fidato) if proxy_fidato else None,
        tetto_giorno_micro=int(float(_env("TETTO_GIORNO_USD", "1.00")) * 1_000_000),
        tetto_mese_micro=int(float(_env("TETTO_MESE_USD", "10.00")) * 1_000_000),
        domande_giorno=int(_env("DOMANDE_GIORNO", "60")),
        prezzo_input_mtok=float(_env("PREZZO_INPUT_MTOK", "5.0")),
        prezzo_output_mtok=float(_env("PREZZO_OUTPUT_MTOK", "25.0")),
        limite_ip_10min=int(_env("LIMITE_IP_10MIN", "5")),
        limite_ip_giorno=int(_env("LIMITE_IP_GIORNO", "20")),
        turnstile_sitekey=sitekey,
        turnstile_segreto=segreto_ts,
        proposte=proposte == "si",
        quarantena=Path(_env("QUARANTENA", "/quarantena")),
        cartella_aggiunti=Path(_env("CARTELLA_AGGIUNTI", "/aggiunti")),
        max_pdf_byte=int(_env("MAX_PDF_MB", "30")) * 1024 * 1024,
        proposte_ip_giorno=int(_env("PROPOSTE_IP_GIORNO", "3")),
        proposte_giorno=int(_env("PROPOSTE_GIORNO", "20")),
        proposte_in_attesa=int(_env("PROPOSTE_IN_ATTESA", "30")),
        quarantena_max_byte=int(_env("QUARANTENA_MAX_MB", "600")) * 1024 * 1024,
        access_team=access_team,
        access_aud=access_aud,
        admin_email=admin_email,
    )
