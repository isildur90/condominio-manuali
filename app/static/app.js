// Modulo domande. Il testo della risposta è inserito SOLO con textContent (mai innerHTML).
"use strict";
(function () {
  const modulo = document.getElementById("modulo");
  const campo = document.getElementById("domanda");
  const uscita = document.getElementById("risposta");
  const bottone = modulo.querySelector("button");

  // Stato della verifica Turnstile, aggiornato dalle callback indicate nel widget.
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

  function mostra(dati) {
    uscita.replaceChildren();
    if (dati.errore) {
      uscita.append(el("p", dati.errore, "errore"));
      return;
    }
    const p = el("p");
    for (const s of dati.segmenti || []) {
      p.append(document.createTextNode(s.testo));
      for (const i of s.fonti || []) p.append(el("sup", "[" + (i + 1) + "]"));
    }
    uscita.append(p);
    if (dati.troncata) uscita.append(el("p", "(Risposta interrotta perché troppo lunga.)", "meta"));
    if ((dati.fonti || []).length) {
      uscita.append(el("h3", "Dove l'ho letto (si apre il manuale alla pagina giusta)"));
      const ol = el("ol");
      for (const f of dati.fonti) {
        const li = el("li");
        const a = el("a", f.titolo + ", " + f.riferimento);
        // url viene dal server ed è sempre un percorso relativo /manuali/<id>.pdf#page=N
        if (/^\/manuali\/[a-z0-9-]+\.pdf#page=\d+$/.test(f.url)) a.href = f.url;
        a.target = "_blank";
        a.rel = "noopener";
        li.append(a);
        ol.append(li);
      }
      uscita.append(ol);
    }
  }

  const rid = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Esempi: un tocco riempie la domanda e la invia (per chi non sa cosa scrivere).
  for (const b of document.querySelectorAll("button.esempio")) {
    b.addEventListener("click", function () {
      campo.value = b.textContent;
      modulo.requestSubmit();
      campo.scrollIntoView({ behavior: rid ? "auto" : "smooth", block: "center" });
    });
  }

  modulo.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const domanda = campo.value.trim();
    if (domanda.length < 3) return;
    let token = "";
    stato.errore = false;
    bottone.disabled = true;
    const widget = document.querySelector(".cf-turnstile");
    if (widget) {
      // Di solito la verifica anti-bot è invisibile. Se Cloudflare chiede una spunta, lo diciamo
      // chiaramente e la domanda parte da sola appena la casella è spuntata (attesa max 2 minuti).
      uscita.replaceChildren(el("p", "Un attimo…", "attesa"));
      let avvisato = false;
      for (let i = 0; i < 240 && !token && !stato.errore; i++) {
        if (window.turnstile) token = window.turnstile.getResponse() || "";
        if (!token && stato.tocco && !avvisato) {
          avvisato = true;
          uscita.replaceChildren(el("p", "Tocchi la casella qui sopra per confermare che non è un robot: poi la domanda parte da sola.", "avviso-tocco"));
          widget.scrollIntoView({ behavior: "smooth", block: "center" });
        }
        if (!token) await new Promise(function (ok) { setTimeout(ok, 500); });
      }
      if (!token) {
        mostra({ errore: "La verifica anti-robot non è riuscita. Ricarichi la pagina e riprovi." });
        bottone.disabled = false;
        return;
      }
    }
    uscita.replaceChildren(el("p", "Sto leggendo i manuali, un momento…", "attesa"));
    try {
      const r = await fetch("/api/domanda", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domanda: domanda, turnstile: token }),
        credentials: "same-origin",
      });
      let dati;
      try { dati = await r.json(); } catch (_) { dati = { errore: "Risposta non valida dal server." }; }
      mostra(dati);
      uscita.scrollIntoView({ behavior: rid ? "auto" : "smooth", block: "start" });
    } catch (_) {
      mostra({ errore: "Connessione non riuscita. Controlli internet e riprovi." });
    } finally {
      bottone.disabled = false;
      stato.errore = false;
      if (window.turnstile) window.turnstile.reset();
    }
  });
})();
