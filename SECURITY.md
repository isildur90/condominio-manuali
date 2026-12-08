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
- Area condòmini e `/admin`: solo passkey WebAuthn (verifica dell'utente obbligatoria, EdDSA/ES256),
  inviti monouso creati dall'admin di sistema, sessioni con cookie `__Host-` `Secure` `HttpOnly`
  `SameSite=Strict`; nel database solo impronte SHA-256 di inviti e sessioni. Il primo admin di sistema
  si crea solo dal server.
- Nessun container ha accesso diretto a Internet o alla rete locale: si esce solo tramite un proxy
  con allowlist per container che rifiuta indirizzi non pubblici.
- Nessun dato personale nei log (né domande, né IP, né titoli o note delle proposte, né nomi).
  Nome e interno di chi chiede l'accesso stanno solo nel database dell'area condòmini.
