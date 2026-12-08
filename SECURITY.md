# Sicurezza

## Segnalare una vulnerabilità

Non aprire una issue pubblica. Usa la segnalazione privata di GitHub:
**Security → Report a vulnerability** in questo repository.

Indica cosa hai trovato, come riprodurlo e l'impatto. Riceverai una risposta appena possibile.

## Ambito

- Codice dell'applicazione (`app/`), dell'analizzatore (`analisi/`), del proxy d'uscita (`proxy/`)
  e degli strumenti (`strumenti/`).
- Configurazione di container e CI presente nel repository.

Fuori ambito: test di carico o di negazione del servizio sull'istanza pubblica, ingegneria
sociale, attacchi all'infrastruttura di terzi (Cloudflare, Anthropic).

## Modello di minaccia (sintesi)

- Il servizio è pubblico: chiunque può fare domande e proporre manuali. I costi sono contenuti da
  tetti giornalieri e mensili con prenotazione preventiva, limiti per connessione e Turnstile.
- I PDF proposti sono **non fidati**: il sito non li apre; vengono analizzati in un container senza
  rete (ClamAV, qpdf, poppler con tetti di tempo/CPU/memoria), ripuliti, e pubblicati solo come copia
  ripulita dopo l'approvazione manuale. L'originale viene cancellato.
- Il contenuto dei PDF è trattato come dato non fidato: l'AI non ha strumenti, quindi non può agire.
- `/admin` richiede Cloudflare Access e, nell'app, un JWT di Access valido con email ammessa.
- Nessun container ha accesso diretto a Internet o alla rete locale: si esce solo tramite un proxy
  con allowlist per container che rifiuta indirizzi non pubblici.
- Nessun dato personale viene registrato (né domande, né IP, né titoli o note delle proposte).
