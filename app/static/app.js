// Modulo domande. Il testo della risposta è inserito SOLO con textContent (mai innerHTML).
"use strict";
(function () {
  const modulo = document.getElementById("modulo");
  const campo = document.getElementById("domanda");
  const uscita = document.getElementById("risposta");
  const bottone = modulo.querySelector("button");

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

  // Esempi: un tocco riempie la domanda e la invia (per chi non sa cosa scrivere).
  for (const b of document.querySelectorAll("button.esempio")) {
    b.addEventListener("click", function () {
      campo.value = b.textContent;
      modulo.requestSubmit();
      campo.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  modulo.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const domanda = campo.value.trim();
    if (domanda.length < 3) return;
    let token = "";
    bottone.disabled = true;
    if (document.querySelector(".cf-turnstile")) {
      // Aspetta la verifica anti-bot (invisibile) fino a 15 secondi, senza far fare nulla all'utente.
      uscita.replaceChildren(el("p", "Un attimo…", "meta"));
      for (let i = 0; i < 30 && !token; i++) {
        if (window.turnstile) token = window.turnstile.getResponse() || "";
        if (!token) await new Promise(function (ok) { setTimeout(ok, 500); });
      }
      if (!token) {
        mostra({ errore: "Qualcosa non ha funzionato. Ricarica la pagina e riprova." });
        bottone.disabled = false;
        return;
      }
    }
    uscita.replaceChildren(el("p", "Sto leggendo i manuali, un momento…", "meta"));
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
    } catch (_) {
      mostra({ errore: "Connessione non riuscita. Controlla internet e riprova." });
    } finally {
      bottone.disabled = false;
      if (window.turnstile) window.turnstile.reset();
    }
  });
})();
