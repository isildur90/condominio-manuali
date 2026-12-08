// Modulo «Proponga un manuale». Testi inseriti SOLO con textContent (mai innerHTML).
"use strict";
(function () {
  const modulo = document.getElementById("proposta");
  const file = document.getElementById("file");
  const titolo = document.getElementById("titolo");
  const gruppo = document.getElementById("gruppo");
  const nota = document.getElementById("nota");
  const esito = document.getElementById("esito");
  const barra = document.getElementById("avanzamento");
  const bottone = modulo.querySelector("button[type=submit]");
  const MAX = parseInt(file.dataset.max, 10) || 0;
  const rid = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const stato = { tocco: false, errore: false };
  window.turnstileOk = function () { stato.tocco = false; stato.errore = false; };
  window.turnstileTocco = function () { stato.tocco = true; };
  window.turnstileErrore = function () { stato.errore = true; };

  function el(tag, testo, classe) {
    const e = document.createElement(tag);
    if (testo !== undefined) e.textContent = testo;
    if (classe) e.className = classe;
    return e;
  }
  function messaggio(testo, classe) {
    esito.replaceChildren(el("p", testo, classe));
    esito.scrollIntoView({ behavior: rid ? "auto" : "smooth", block: "nearest" });
  }
  function mb(byte) { return (byte / 1048576).toLocaleString("it-IT", { maximumFractionDigits: 1 }) + " MB"; }
  function ePdf(f) { return f && (f.type === "application/pdf" || /\.pdf$/i.test(f.name)); }

  file.addEventListener("change", function () {
    const f = file.files[0];
    if (!f) { esito.replaceChildren(); return; }
    if (!ePdf(f)) { messaggio("Questo file non è un PDF: scelga un file che finisce con .pdf.", "errore"); return; }
    if (MAX && f.size > MAX) { messaggio("Il file è troppo grande (" + mb(f.size) + "): il massimo è " + mb(MAX) + ".", "errore"); return; }
    messaggio("File scelto: " + f.name + " (" + mb(f.size) + ").", "meta");
    if (!titolo.value.trim()) {
      // Suggerimento dal nome del file (modificabile): niente estensione, niente trattini bassi.
      titolo.value = f.name.replace(/\.pdf$/i, "").replace(/[_]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 150);
    }
  });

  async function attendiToken() {
    if (!document.querySelector(".cf-turnstile")) return "";
    let token = "";
    let avvisato = false;
    for (let i = 0; i < 240 && !token && !stato.errore; i++) {
      if (window.turnstile) token = window.turnstile.getResponse() || "";
      if (!token && stato.tocco && !avvisato) {
        avvisato = true;
        messaggio("Tocchi la casella qui sopra per confermare che non è un robot: poi l'invio parte da solo.", "avviso-tocco");
      }
      if (!token) await new Promise(function (ok) { setTimeout(ok, 500); });
    }
    return token;
  }

  function invia(f, token) {
    return new Promise(function (ok) {
      const x = new XMLHttpRequest();
      x.open("POST", "/api/proposta");
      x.setRequestHeader("Content-Type", "application/pdf");
      x.setRequestHeader("X-Titolo", encodeURIComponent(titolo.value.trim()));
      x.setRequestHeader("X-Gruppo", encodeURIComponent(gruppo.value));
      x.setRequestHeader("X-Nota", encodeURIComponent(nota.value.trim()));
      x.setRequestHeader("X-Turnstile", token);
      x.upload.onprogress = function (ev) {
        if (ev.lengthComputable) barra.value = Math.round((ev.loaded / ev.total) * 100);
      };
      x.onload = function () {
        let dati = {};
        try { dati = JSON.parse(x.responseText); } catch (_) { dati = { errore: "Risposta non valida dal server." }; }
        ok(x.status === 200 && dati.ok ? { ok: true } : { errore: dati.errore || "Invio non riuscito. Riprovi." });
      };
      x.onerror = function () { ok({ errore: "Connessione non riuscita. Controlli internet e riprovi." }); };
      x.send(f);
    });
  }

  modulo.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const f = file.files[0];
    if (!f) { messaggio("Scelga prima il file PDF da proporre.", "errore"); file.focus(); return; }
    if (!ePdf(f)) { messaggio("Questo file non è un PDF: scelga un file che finisce con .pdf.", "errore"); file.focus(); return; }
    if (MAX && f.size > MAX) { messaggio("Il file è troppo grande: il massimo è " + mb(MAX) + ".", "errore"); return; }
    if (titolo.value.trim().length < 3) { messaggio("Scriva in poche parole di che documento si tratta.", "errore"); titolo.focus(); return; }
    bottone.disabled = true;
    stato.errore = false;
    messaggio("Un attimo…", "attesa");
    try {
      const token = await attendiToken();
      if (document.querySelector(".cf-turnstile") && !token) {
        messaggio("La verifica anti-robot non è riuscita. Ricarichi la pagina e riprovi.", "errore");
        return;
      }
      messaggio("Invio del file in corso…", "attesa");
      barra.value = 0;
      barra.hidden = false;
      const r = await invia(f, token);
      if (r.ok) {
        modulo.reset();
        messaggio("Grazie! Il file è arrivato. Verrà controllato e, se approvato, comparirà nell'elenco dei manuali.", "successo");
      } else {
        messaggio(r.errore, "errore");
      }
    } finally {
      barra.hidden = true;
      bottone.disabled = false;
      if (window.turnstile) window.turnstile.reset();
    }
  });
})();
