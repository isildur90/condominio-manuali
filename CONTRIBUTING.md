# Contribuire

Grazie dell'aiuto! Il progetto è pubblico, ma ogni modifica entra **solo dopo l'approvazione del
proprietario del repository**.

## Come proporre una modifica

1. Apri prima una *issue* per discutere l'idea (tranne per correzioni piccole).
2. Fai un fork, crea un branch e apri una *pull request* verso `master`.
3. La CI deve passare; la revisione del proprietario (CODEOWNERS) è obbligatoria.
4. Niente merge di modifiche proprie senza revisione, niente push diretti su `master` da parte di altri.

## Regole

- **Mai** aggiungere al repository: PDF, indice (`*.sqlite`), file `.env`, segreti, chiavi API,
  dati personali (nomi, indirizzi, dettagli della rete o delle abitazioni).
- La sicurezza è il default: se una scelta è ambigua, si sceglie l'opzione più sicura. Modifiche che
  allentano controlli (CSP, limiti, tetti di spesa, allowlist del proxy, controllo di `Origin`)
  vanno motivate nella PR.
- Nuove dipendenze solo se indispensabili; vanno aggiunte a `requirements.in` e il file
  `requirements.txt` va rigenerato con gli hash (vedi intestazione di `requirements.in`).
- Le GitHub Actions vanno fissate per SHA del commit.
- Testi per gli utenti in italiano semplice: chi usa il servizio non è un tecnico.
- Aggiungi o aggiorna i test in `test/`.
