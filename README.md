# Manuali del condominio

Un piccolo servizio web per i condomini: l'archivio dei manuali degli impianti comuni (pompa di
calore, fancoil, comandi) e un assistente AI che risponde alle domande **usando solo quei manuali**
e indica **documento e pagina** dove ha letto la risposta.

È pensato per persone senza competenze tecniche: una casella, qualche esempio da toccare,
risposte brevi in italiano semplice, e l'indicazione di chiamare un tecnico quando serve.

> Il repository contiene solo il codice. I PDF dei manuali, l'indice di ricerca, la configurazione
> e i segreti **non** sono nel repository.

## Come funziona

```
domanda ──► ricerca per pagina (SQLite FTS5, BM25, preferenza per l'italiano, sinonimi comuni)
        ──► le ~6 pagine più pertinenti vanno a Claude come documenti con citazioni attive
        ──► risposta divisa in frasi, ognuna con le pagine che la sostengono
        ──► link al PDF aperto alla pagina giusta
```

- **Nessuno strumento all'AI**: il testo dei PDF è solo materiale da leggere; un'eventuale
  «istruzione» nascosta in un documento non può far fare nulla al servizio.
- **Il container pubblico non analizza PDF**: l'indice si costruisce fuori (`strumenti/`) e viene
  montato in sola lettura.
- **Uscita verso Internet solo tramite un proxy con allowlist** (`proxy/uscita.py`): solo
  `api.anthropic.com` e `challenges.cloudflare.com` sulla 443, e mai verso indirizzi non pubblici.

## Struttura

| Percorso | Cosa contiene |
|---|---|
| `catalogo.toml` | allowlist dei manuali pubblicati (id, titolo, gruppo, se l'AI li usa) |
| `strumenti/prepara_manuali.py` | copia i PDF e li ripulisce: metadati, XMP annidati, dati privati delle app, azioni automatiche; verifica il risultato |
| `strumenti/indicizza.py` | estrae il testo per pagina (poppler) e costruisce `indice/indice.sqlite` |
| `app/` | applicazione WSGI (gunicorn): ricerca, chiamata a Claude, tetti di spesa, limiti per IP |
| `proxy/uscita.py` | proxy CONNECT con allowlist, unica strada verso Internet |
| `deploy/` | esempio di blocco per il reverse proxy Caddy |
| `test/` | test (quelli che richiedono indice e PDF locali vengono saltati in CI) |

## Preparare i manuali e l'indice (in locale)

Richiede `qpdf` e `poppler` (`pdfinfo`, `pdftotext`).

```bash
mkdir -m 700 -p segreti && printf 'parola1\nparola2\n' > segreti/parole_vietate.txt && chmod 600 segreti/parole_vietate.txt
MANUALI_SORGENTE=/percorso/dei/pdf/originali python3 strumenti/prepara_manuali.py
python3 strumenti/indicizza.py
```

`segreti/parole_vietate.txt` elenca parole (nomi, indirizzi…) che non devono mai comparire nei PDF
pubblicati: se una compare, il file viene scartato.

## Avvio con Docker

1. Copiare `.env.example` in `.env` e completarlo.
2. Segreti (permessi `600`, proprietario l'utente del container `10003`):
   `segreti/anthropic_api_key` e `segreti/turnstile_secret` (anche vuoto se `TURNSTILE=no`).
3. `dati/` scrivibile dall'utente `10003` (contatore di domande e spesa; nessun dato personale).
4. Rete edge dedicata: `docker network create --internal --subnet <EDGE_SUBNET> edge_condominio`,
   collegata al reverse proxy con IP statico `.2` (= `PROXY_FIDATO`).
5. `docker compose up -d --build`

## Protezioni

- Tetti di spesa giornaliero e mensile e numero massimo di domande al giorno: il costo massimo di
  ogni domanda viene **prenotato prima** della chiamata, così anche richieste simultanee non
  sforano il tetto. Impostare un tetto anche nella console Anthropic.
- Limiti per connessione (in memoria, IP mai salvati in chiaro: HMAC con sale casuale all'avvio).
- Cloudflare Turnstile sul modulo (fallisce chiuso se la verifica non riesce).
- Controllo di `Origin`, corpo massimo 4 KB, CSP restrittiva, nessun `innerHTML`.
- Container in sola lettura, utente non root, `cap_drop: ALL`, `no-new-privileges`, limiti di
  memoria e processi, dipendenze fissate con hash, immagine base fissata per digest.
- Nessun log di domande o IP.

## Test

```bash
python -m unittest discover -s test -t .
```

## Licenza

Codice rilasciato sotto [GNU AGPL-3.0](LICENSE): chi lo modifica e lo offre come servizio web deve
rendere disponibile il proprio codice. I manuali non fanno parte del repository e restano del
rispettivo costruttore.

## Contribuire

Vedi [CONTRIBUTING.md](CONTRIBUTING.md). Per segnalare un problema di sicurezza vedi
[SECURITY.md](SECURITY.md).
