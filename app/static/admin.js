// Pagina /admin: proposte da approvare. Testi inseriti SOLO con textContent (mai innerHTML):
// titoli e note arrivano da sconosciuti e vanno trattati come dati non fidati.
"use strict";
(function () {
  const radice = document.getElementById("admin");
  let gruppi = [];
  let timer = null;

  function el(tag, testo, classe) {
    const e = document.createElement(tag);
    if (testo !== undefined && testo !== null) e.textContent = testo;
    if (classe) e.className = classe;
    return e;
  }
  function kb(byte) {
    if (!byte) return "";
    return byte < 1048576 ? Math.max(1, Math.round(byte / 1024)) + " KB"
      : (byte / 1048576).toLocaleString("it-IT", { maximumFractionDigits: 1 }) + " MB";
  }
  function data(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleDateString("it-IT", { day: "numeric", month: "long", year: "numeric" });
  }

  async function decidi(corpo, bottone) {
    bottone.disabled = true;
    try {
      const r = await fetch("/admin/api/decisione", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(corpo),
      });
      let dati = {};
      try { dati = await r.json(); } catch (_) { /* risposta non JSON */ }
      if (!r.ok) alert(dati.errore || "Operazione non riuscita.");
    } catch (_) {
      alert("Connessione non riuscita.");
    }
    carica();
  }

  function sceltaGruppo(attuale) {
    const s = el("select");
    const tutti = gruppi.slice();
    if (attuale && tutti.indexOf(attuale) < 0) tutti.unshift(attuale);
    for (const g of tutti) {
      const o = el("option", g);
      o.value = g;
      if (g === attuale) o.selected = true;
      s.append(o);
    }
    return s;
  }

  function campo(etichetta, controllo) {
    const d = el("div", undefined, "campo");
    const l = el("label", etichetta);
    const id = "c" + Math.random().toString(36).slice(2);
    controllo.id = id;
    l.htmlFor = id;
    d.append(l, controllo);
    return d;
  }

  function schedaPronta(p) {
    const s = el("article", undefined, "scheda proposta");
    s.append(el("h3", p.titolo || "(senza titolo)"));
    s.append(el("p", ["Arrivata il " + data(p.ricevuto), (p.pagine || "?") + " pagine", kb(p.byte)].join(" · "), "doc-meta"));
    if (p.nota) {
      const n = el("blockquote", p.nota, "nota-proponente");
      s.append(n);
    }
    const anteprima = el("a", "Apri l'anteprima (versione ripulita)", "collegamento-freccia");
    anteprima.href = "/admin/anteprima/" + encodeURIComponent(p.id) + ".pdf";
    anteprima.target = "_blank";
    anteprima.rel = "noopener";
    s.append(anteprima);
    if (p.in_lavorazione) {
      s.append(el("p", "Decisione registrata: in lavorazione…", "attesa"));
      return s;
    }
    const titolo = el("input");
    titolo.type = "text";
    titolo.maxLength = 150;
    titolo.value = p.titolo || "";
    const gruppo = sceltaGruppo(p.gruppo);
    const ai = el("input");
    ai.type = "checkbox";
    const etAi = el("label", undefined, "spunta");
    etAi.append(ai, document.createTextNode(" Lo faccia leggere all'assistente (risponderà anche con questo manuale)"));
    s.append(campo("Titolo pubblico", titolo), campo("Gruppo", gruppo), etAi);
    const azioni = el("div", undefined, "azioni");
    const si = el("button", "Approva e pubblica", "principale");
    si.type = "button";
    si.addEventListener("click", function () {
      if (titolo.value.trim().length < 3) { alert("Il titolo è troppo corto."); return; }
      if (!confirm("Pubblicare «" + titolo.value.trim() + "» per tutti?")) return;
      decidi({ id: p.id, azione: "approva", titolo: titolo.value.trim(), gruppo: gruppo.value, ai: ai.checked }, si);
    });
    const no = el("button", "Rifiuta", "secondario");
    no.type = "button";
    no.addEventListener("click", function () {
      if (!confirm("Rifiutare ed eliminare questa proposta?")) return;
      decidi({ id: p.id, azione: "rifiuta" }, no);
    });
    azioni.append(si, no);
    s.append(azioni);
    return s;
  }

  function sezione(titolo, n) {
    const sec = el("section", undefined, "blocco-admin");
    const h = el("h2", titolo + " ");
    h.append(el("span", String(n), "conta"));
    sec.append(h);
    return sec;
  }

  function disegna(st) {
    gruppi = st.gruppi || [];
    const parti = [];
    if (st.in_analisi) {
      parti.push(el("p", st.in_analisi === 1 ? "1 file in analisi (antivirus e pulizia)…"
        : st.in_analisi + " file in analisi (antivirus e pulizia)…", "attesa"));
    }
    const pronti = sezione("Da approvare", st.pronti.length);
    if (!st.pronti.length) pronti.append(el("p", "Nessuna proposta in attesa.", "meta"));
    for (const p of st.pronti) pronti.append(schedaPronta(p));
    parti.push(pronti);

    const pub = sezione("Pubblicati dalle proposte", st.pubblicati.length);
    if (!st.pubblicati.length) pub.append(el("p", "Ancora nessuno.", "meta"));
    const ul = el("ul", undefined, "elenco-admin");
    for (const d of st.pubblicati) {
      const li = el("li");
      const a = el("a", d.titolo);
      a.href = "/manuali/" + encodeURIComponent(d.id) + ".pdf";
      a.target = "_blank";
      a.rel = "noopener";
      li.append(a, el("span", [d.gruppo, (d.pagine || "?") + " pagine", d.ai ? "letto dall'assistente" : "solo da guardare",
        "approvato il " + data(d.approvato)].join(" · "), "doc-meta"));
      if (d.in_lavorazione) {
        li.append(el("span", "In lavorazione…", "attesa"));
      } else {
        const b = el("button", "Ritira", "secondario piccolo");
        b.type = "button";
        b.addEventListener("click", function () {
          if (!confirm("Togliere «" + d.titolo + "» dal sito?")) return;
          decidi({ id: d.id, azione: "ritira" }, b);
        });
        li.append(b);
      }
      ul.append(li);
    }
    pub.append(ul);
    parti.push(pub);

    if (st.scartati.length) {
      const sc = sezione("Scartati automaticamente (ultimi 7 giorni)", st.scartati.length);
      const ul2 = el("ul", undefined, "elenco-admin");
      for (const p of st.scartati) {
        const li = el("li");
        li.append(el("strong", p.titolo || "(senza titolo)"), el("span", p.motivo || "", "doc-meta"));
        ul2.append(li);
      }
      sc.append(ul2);
      parti.push(sc);
    }
    radice.replaceChildren.apply(radice, parti);

    clearTimeout(timer);
    const occupato = st.in_analisi || st.pronti.some(function (p) { return p.in_lavorazione; }) ||
      st.pubblicati.some(function (d) { return d.in_lavorazione; });
    timer = setTimeout(carica, occupato ? 5000 : 60000);
  }

  async function carica() {
    try {
      const r = await fetch("/admin/api/stato", { credentials: "same-origin" });
      if (!r.ok) throw new Error(String(r.status));
      disegna(await r.json());
    } catch (_) {
      radice.replaceChildren(el("p", "Non riesco a caricare le proposte. Ricarichi la pagina.", "errore"));
    }
  }
  carica();
})();
