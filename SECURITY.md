# Sicurezza

## Segnalare una vulnerabilità

Non aprire una issue pubblica. Usa la segnalazione privata di GitHub:
**Security → Report a vulnerability** in questo repository.

Indica cosa hai trovato, come riprodurlo e l'impatto. Riceverai una risposta appena possibile.

## Ambito

- Codice dell'applicazione (`app/`), del proxy d'uscita (`proxy/`) e degli strumenti (`strumenti/`).
- Configurazione di container e CI presente nel repository.

Fuori ambito: test di carico o di negazione del servizio sull'istanza pubblica, ingegneria
sociale, attacchi all'infrastruttura di terzi (Cloudflare, Anthropic).

## Modello di minaccia (sintesi)

- Il servizio è pubblico: chiunque può fare domande. I costi sono contenuti da tetti giornalieri e
  mensili con prenotazione preventiva, limiti per connessione e Turnstile.
- Il contenuto dei PDF è trattato come dato non fidato: l'AI non ha strumenti, quindi non può agire.
- Il container web non ha accesso diretto a Internet né alla rete locale: esce solo tramite un proxy
  con allowlist che rifiuta indirizzi non pubblici.
- Nessun dato personale viene registrato (né domande né IP).
