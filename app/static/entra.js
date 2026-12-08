// Area condòmini (/entra) e attivazione dell'accesso (/invito#<codice>) con passkey.
// Testi inseriti SOLO con textContent. Il codice d'invito sta nel frammento (#): non arriva al server
// con la pagina, ma solo nella richiesta di attivazione.
"use strict";
(function () {
  function el(tag, testo, classe) {
    const e = document.createElement(tag);
    if (testo !== undefined && testo !== null) e.textContent = testo;
    if (classe) e.className = classe;
    return e;
  }
  function scrivi(dove, testo, classe) { dove.replaceChildren(el("p", testo, classe)); }

  // ── base64url ↔ ArrayBuffer (fatto a mano: non tutti i browser hanno i metodi JSON di WebAuthn)
  function daB64(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    const b = atob(s);
    const u = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    return u.buffer;
  }
  function aB64(buf) {
    if (!buf) return null;
    const u = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function descrittori(lista) {
    return (lista || []).map(function (c) { return { type: c.type, id: daB64(c.id), transports: c.transports }; });
  }

  const supportate = !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
  const NON_SUPPORTATE = "Questo browser non permette di usare impronta o volto. Apra il link con Safari " +
    "(iPhone) o Chrome (Android): tenga premuto sul link e scelga «Apri nel browser».";

  async function chiama(url, corpo) {
    const r = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(corpo || {}),
    });
    let dati = {};
    try { dati = await r.json(); } catch (_) { /* risposta non JSON */ }
    if (!r.ok) throw new Error(dati.errore || "Operazione non riuscita. Riprovi.");
    return dati;
  }

  function erroreWebAuthn(e) {
    if (e && e.name === "NotAllowedError") return "Operazione annullata o tempo scaduto. Riprovi quando vuole.";
    if (e && e.name === "InvalidStateError") return "Questo telefono ha già l'accesso: usi «Entra» dall'area condòmini.";
    if (e && e.name === "SecurityError") return "Il browser ha bloccato l'operazione per sicurezza. Riprovi da Safari o Chrome.";
    return (e && e.message) || "Operazione non riuscita. Riprovi.";
  }

  // ───────────── /invito: registrazione della passkey ─────────────
  const crea = document.getElementById("crea");
  if (crea) {
    const esito = document.getElementById("esito-invito");
    const codice = location.hash.slice(1);
    // il codice non resta nella barra degli indirizzi né nella cronologia
    if (codice) history.replaceState(null, "", location.pathname);
    if (!/^[A-Za-z0-9_-]{43}$/.test(codice)) {
      crea.hidden = true;
      scrivi(esito, "Il link non è completo. Lo apra di nuovo dal messaggio ricevuto, oppure chieda " +
        "all'admin di sistema un link nuovo.", "errore");
    } else if (!supportate) {
      crea.hidden = true;
      scrivi(esito, NON_SUPPORTATE, "errore");
    }
    crea.addEventListener("click", async function () {
      crea.disabled = true;
      scrivi(esito, "Un attimo…", "attesa");
      try {
        const inizio = await chiama("/api/passkey/registra/inizio", { invito: codice });
        const o = inizio.opzioni;
        o.challenge = daB64(o.challenge);
        o.user.id = daB64(o.user.id);
        o.excludeCredentials = descrittori(o.excludeCredentials);
        scrivi(esito, "Segua le indicazioni del telefono (impronta o volto)…", "attesa");
        const c = await navigator.credentials.create({ publicKey: o });
        const r = c.response;
        await chiama("/api/passkey/registra/fine", {
          sfida: inizio.sfida,
          credenziale: {
            id: c.id, rawId: aB64(c.rawId), type: c.type,
            authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: {},
            response: {
              clientDataJSON: aB64(r.clientDataJSON), attestationObject: aB64(r.attestationObject),
              transports: typeof r.getTransports === "function" ? r.getTransports() : [],
            },
          },
        });
        crea.hidden = true;
        esito.replaceChildren(el("p", "Fatto! D'ora in poi entra con l'impronta o il volto, senza password.", "successo"));
        const a = el("a", "Vai all'area condòmini", "collegamento-freccia");
        a.href = "/entra";
        esito.append(a);
      } catch (e) {
        scrivi(esito, erroreWebAuthn(e), "errore");
        crea.disabled = false;
      }
    });
    return;
  }

  // ───────────── /entra ─────────────
  const dentro = document.getElementById("dentro");
  const fuori = document.getElementById("fuori");
  const chiedi = document.getElementById("chiedi");
  const esitoEntra = document.getElementById("esito-entra");

  function mostraDentro(u) {
    document.getElementById("chi").textContent = u.nome + " · " + (u.scala ? "scala " + u.scala + ", " : "") + "int. " + u.interno;
    document.getElementById("vai-admin").hidden = u.ruolo !== "admin";
    dentro.hidden = false;
    fuori.hidden = true;
    chiedi.hidden = true;
  }
  function mostraFuori() {
    dentro.hidden = true;
    fuori.hidden = false;
    chiedi.hidden = false;
    if (!supportate) {
      document.getElementById("entra").disabled = true;
      scrivi(esitoEntra, NON_SUPPORTATE, "errore");
    }
  }

  async function stato() {
    try {
      const r = await fetch("/api/io", { credentials: "same-origin" });
      const d = await r.json();
      if (d.utente) mostraDentro(d.utente); else mostraFuori();
    } catch (_) {
      mostraFuori();
    }
  }

  document.getElementById("entra").addEventListener("click", async function () {
    const b = this;
    b.disabled = true;
    scrivi(esitoEntra, "Un attimo…", "attesa");
    try {
      const inizio = await chiama("/api/passkey/entra/inizio", {});
      const o = inizio.opzioni;
      o.challenge = daB64(o.challenge);
      o.allowCredentials = descrittori(o.allowCredentials);
      const c = await navigator.credentials.get({ publicKey: o });
      const r = c.response;
      await chiama("/api/passkey/entra/fine", {
        sfida: inizio.sfida,
        credenziale: {
          id: c.id, rawId: aB64(c.rawId), type: c.type,
          authenticatorAttachment: c.authenticatorAttachment || undefined,
          clientExtensionResults: {},
          response: {
            clientDataJSON: aB64(r.clientDataJSON), authenticatorData: aB64(r.authenticatorData),
            signature: aB64(r.signature), userHandle: aB64(r.userHandle),
          },
        },
      });
      esitoEntra.replaceChildren();
      await stato();
    } catch (e) {
      scrivi(esitoEntra, erroreWebAuthn(e), "errore");
    } finally {
      b.disabled = false;
    }
  });

  document.getElementById("esci").addEventListener("click", async function () {
    try { await chiama("/api/esci", {}); } catch (_) { /* in ogni caso si ricarica lo stato */ }
    await stato();
  });

  // Richiesta d'accesso (con Turnstile, come le domande)
  const ts = { tocco: false, errore: false };
  window.turnstileOk = function () { ts.tocco = false; ts.errore = false; };
  window.turnstileTocco = function () { ts.tocco = true; };
  window.turnstileErrore = function () { ts.errore = true; };
  const modulo = document.getElementById("richiesta");
  const esitoRichiesta = document.getElementById("esito-richiesta");
  modulo.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const nome = modulo.nome.value.trim();
    const interno = modulo.interno.value.trim();
    if (nome.length < 3) { scrivi(esitoRichiesta, "Scriva nome e cognome.", "errore"); return; }
    const scala = modulo.scala ? modulo.scala.value : "";
    if (modulo.scala && !scala) { scrivi(esitoRichiesta, "Scelga la scala.", "errore"); return; }
    if (!interno) { scrivi(esitoRichiesta, "Scriva il numero dell'interno.", "errore"); return; }
    const bottone = modulo.querySelector("button");
    bottone.disabled = true;
    let token = "";
    const widget = modulo.querySelector(".cf-turnstile");
    if (widget) {
      scrivi(esitoRichiesta, "Un attimo…", "attesa");
      let avvisato = false;
      for (let i = 0; i < 240 && !token && !ts.errore; i++) {
        if (window.turnstile) token = window.turnstile.getResponse() || "";
        if (!token && ts.tocco && !avvisato) {
          avvisato = true;
          scrivi(esitoRichiesta, "Tocchi la casella qui sopra per confermare che non è un robot: poi la richiesta parte da sola.", "avviso-tocco");
        }
        if (!token) await new Promise(function (ok) { setTimeout(ok, 500); });
      }
      if (!token) {
        scrivi(esitoRichiesta, "La verifica anti-robot non è riuscita. Ricarichi la pagina e riprovi.", "errore");
        bottone.disabled = false;
        return;
      }
    }
    try {
      await chiama("/api/richiesta", { nome: nome, scala: scala, interno: interno, turnstile: token });
      modulo.hidden = true;
      scrivi(esitoRichiesta, "Richiesta inviata. Quando l'admin di sistema l'avrà approvata, le manderà un link " +
        "per attivare l'accesso con impronta o volto.", "successo");
    } catch (e) {
      scrivi(esitoRichiesta, e.message, "errore");
      bottone.disabled = false;
      if (window.turnstile) window.turnstile.reset();
    }
  });

  stato();
})();
