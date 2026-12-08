# Manuali del condominio

Un piccolo servizio web per i condomini: l'archivio dei manuali degli impianti e degli apparecchi di
casa (pompa di calore, fancoil, comandi e altri) e un assistente AI che risponde alle domande
**usando solo quei manuali** e indica **documento e pagina** dove ha letto la risposta. Chiunque può
**proporre un manuale mancante**: passa da quarantena, antivirus e pulizia, e viene pubblicato solo
dopo l'approvazione dell'admin di sistema.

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
- **Uscita verso Internet solo tramite un proxy con allowlist per container** (`proxy/uscita.py`):
  il sito raggiunge solo `api.anthropic.com` e `challenges.cloudflare.com`; l'aggiornatore delle firme antivirus solo `database.clamav.net`; tutti sulla
  443 e mai verso indirizzi non pubblici. Analizzatore e antivirus non hanno alcuna uscita.

## Proposte di nuovi manuali

```
/proponi ──► sito: Origin, Turnstile, limiti, max 30 MB, «%PDF-» ──► quarantena/arrivi (nome casuale)
         ──► analizzatore (senza rete): ClamAV → cifrato? pagine? → pulizia qpdf + verifica
             → ClamAV sulla copia ripulita → quarantena/esiti (l'originale viene cancellato)
         ──► /admin (solo admin di sistema, con passkey): anteprima, approva / rifiuta
         ──► analizzatore: pubblica in aggiunti/, ricostruisce l'indice; il sito lo ricarica da solo
```

- Il sito **non apre mai i PDF caricati**: li salva e basta. Tutto il resto avviene nel container
  `analisi`, senza rete, con tetti di tempo, CPU e memoria per ogni comando.
- Viene pubblicata **solo la copia ripulita**, mai il file originale.
- Proposte non decise entro 30 giorni e scarti dopo 7 giorni vengono cancellati.
- `/admin` è riservato agli admin di sistema collegati con passkey (vedi sotto). Con `ACCESSO=no` è spento.

## Area condòmini (passkey)

```
/entra    ──► «Chiedi l'accesso»: nome, scala e interno (Turnstile, limiti) ──► richiesta in attesa
/admin    ──► l'admin di sistema approva chi riconosce ──► link monouso /invito#<codice> (48 ore) + QR
/invito   ──► il telefono crea la passkey (impronta o volto) ──► sessione
/entra    ──► «Entra con impronta o volto»: un tocco, niente password né email
```

- **Niente password e niente email**: solo passkey WebAuthn con verifica dell'utente obbligatoria
  (impronta, volto o PIN del telefono), chiave residente, algoritmi EdDSA ed ES256, nessuna
  attestazione (nessuna chiamata verso l'esterno).
- Il codice d'invito sta nel frammento dell'URL (`#…`): non finisce nei log né nel Referer; vale una
  sola volta e viene consumato solo quando la passkey è stata verificata.
- Nel database (`dati/utenti.sqlite`) ci sono solo **impronte SHA-256** di inviti e sessioni, e le
  chiavi pubbliche delle passkey: una copia del database non permette di entrare.
- Sessione: cookie `__Host-sessione` (`Secure`, `HttpOnly`, `SameSite=Strict`), valore casuale da 256
  bit. Condòmini: scade dopo 7 giorni di inattività e comunque dopo 30. Admin di sistema: 30 minuti di
  inattività, 12 ore al massimo. Sospendere, eliminare o bloccare i dispositivi chiude subito le sessioni.
- Telefono nuovo o perso: dall'amministrazione «Blocca i dispositivi» e/o «Nuovo link».
- **Primo admin di sistema** (o recupero se l'admin di sistema perde il telefono), solo dal server:
  `docker exec -it condominio-web python -m app.utenti admin "Nome Cognome" "Scala" "Interno"` stampa un link
  valido 30 minuti. `… python -m app.utenti elenco` e `… invito <id>` per gli altri casi.
- Per proteggere nuove pagine riservate basta `self.utente_di(environ)`: restituisce l'utente
  collegato (attivo) o `None`. I contenuti riservati vanno serviti con `Cache-Control: private, no-store`.

## Struttura

| Percorso | Cosa contiene |
|---|---|
| `catalogo.toml` | allowlist dei manuali pubblicati (id, titolo, gruppo, se l'AI li usa) |
| `strumenti/prepara_manuali.py` | copia i PDF del catalogo e li ripulisce (usa `strumenti/pulizia.py`) |
| `strumenti/pulizia.py` | pulizia e verifica dei PDF: metadati, XMP annidati, dati privati delle app, azioni automatiche |
| `strumenti/indicizza.py` | estrae il testo per pagina (poppler) e costruisce `indice/indice.sqlite` |
| `app/` | applicazione WSGI (gunicorn): ricerca, chiamata a Claude, tetti di spesa, limiti, proposte, /admin |
| `analisi/lavoratore.py` | analizzatore delle proposte (antivirus, pulizia, pubblicazione, indice) |
| `proxy/uscita.py` | proxy CONNECT con allowlist per container, unica strada verso Internet |
| `deploy/` | esempio di blocco Caddy e configurazione di ClamAV |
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
3. `dati/`, `indice/`, `aggiunti/` e `quarantena/{arrivi,esiti,decisioni}` scrivibili dall'utente
   `10003`; `clamav-db/` dall'utente `100` (ClamAV). Con userns-remap aggiungere lo scostamento.
   Facoltativo: `segreti/parole_vietate` (parole da non pubblicare mai, una per riga).
4. Rete edge dedicata: `docker network create --internal --subnet <EDGE_SUBNET> edge_condominio`,
   collegata al reverse proxy con IP statico `.2` (= `PROXY_FIDATO`).
5. Per l'area condòmini e `/admin`: `ACCESSO=si`, poi il primo admin di sistema con
   `docker exec -it condominio-web python -m app.utenti admin "Nome Cognome" "Scala" "Interno"`.
   Per le proposte: `PROPOSTE=si`.
6. `docker compose up -d --build`. Al primo avvio l'analizzatore ricostruisce l'indice da
   `manuali/` + `aggiunti/`, e l'aggiornatore scarica le firme antivirus (alcuni minuti).

## Protezioni

- Tetti di spesa giornaliero e mensile e numero massimo di domande al giorno: il costo massimo di
  ogni domanda viene **prenotato prima** della chiamata, così anche richieste simultanee non
  sforano il tetto. Impostare un tetto anche nella console Anthropic.
- Limiti per connessione (in memoria, IP mai salvati in chiaro: HMAC con sale casuale all'avvio).
- Cloudflare Turnstile sul modulo (fallisce chiuso se la verifica non riesce).
- Controllo di `Origin`, corpo massimo 4 KB, CSP restrittiva, nessun `innerHTML`.
- Container in sola lettura, utente non root, `cap_drop: ALL`, `no-new-privileges`, limiti di
  memoria e processi, dipendenze fissate con hash, immagine base fissata per digest.
- Nessun log di domande, proposte (titoli e note) o IP.
- Proposte: al massimo due caricamenti contemporanei, limiti per connessione e
  giornalieri, quarantena con tetto di numero e spazio, antivirus con firme aggiornate (senza firme
  recenti l'analisi si ferma), pulizia, approvazione manuale.

## Test

```bash
python -m unittest discover -s test -t .          # immagine del sito
python -m unittest test.test_analisi               # immagine dell'analizzatore (qpdf, poppler)
```

## Licenza

Codice rilasciato sotto [GNU AGPL-3.0](LICENSE): chi lo modifica e lo offre come servizio web deve
rendere disponibile il proprio codice. I manuali non fanno parte del repository e restano del
rispettivo costruttore.

## Contribuire

Vedi [CONTRIBUTING.md](CONTRIBUTING.md). Per segnalare un problema di sicurezza vedi
[SECURITY.md](SECURITY.md).
