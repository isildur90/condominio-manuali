// Pagina /admin: condòmini (richieste, accessi) e proposte da approvare. Testi inseriti SOLO con textContent (mai innerHTML):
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
    const h = el("h3", titolo + " ");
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
      // l'aggiornamento automatico non conta come attività (la sessione da amministratore scade
      // comunque dopo 30 minuti senza azioni)
      const r = await fetch("/admin/api/stato", { credentials: "same-origin", headers: { "X-Aggiornamento": "auto" } });
      if (r.status === 403) { location.href = "/entra"; return; }
      if (!r.ok) throw new Error(String(r.status));
      disegna(await r.json());
    } catch (_) {
      radice.replaceChildren(el("p", "Non riesco a caricare le proposte. Ricarichi la pagina.", "errore"));
    }
  }
  if (radice) carica();
})();

// ───────────── Condòmini ─────────────
(function () {
  const radice = document.getElementById("condomini");
  if (!radice) return;
  const SVG = "http://www.w3.org/2000/svg";
  let io = null;

  function el(tag, testo, classe) {
    const e = document.createElement(tag);
    if (testo !== undefined && testo !== null) e.textContent = testo;
    if (classe) e.className = classe;
    return e;
  }
  function data(sec) {
    if (!sec) return "";
    return new Date(sec * 1000).toLocaleString("it-IT", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
  }
  function dove(u) { return (u.scala ? "Scala " + u.scala + ", " : "") + "int. " + u.interno; }
  function bottone(testo, classe, azione) {
    const b = el("button", testo, classe);
    b.type = "button";
    b.addEventListener("click", function () { azione(b); });
    return b;
  }

  async function invia(corpo, b) {
    if (b) b.disabled = true;
    try {
      const r = await fetch("/admin/api/utente", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(corpo),
      });
      let d = {};
      try { d = await r.json(); } catch (_) { /* risposta non JSON */ }
      if (r.status === 403) { location.href = "/entra"; return null; }
      if (!r.ok) { alert(d.errore || "Operazione non riuscita."); return null; }
      return d;
    } catch (_) {
      alert("Connessione non riuscita.");
      return null;
    } finally {
      if (b) b.disabled = false;
      carica();
    }
  }

  // QR disegnato qui a partire dalla matrice inviata dal server (niente immagini esterne, niente HTML).
  function qr(righe) {
    const n = righe.length, bordo = 4, lato = n + 2 * bordo;
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 " + lato + " " + lato);
    s.setAttribute("class", "qr");
    s.setAttribute("role", "img");
    s.setAttribute("aria-label", "Codice QR del link di accesso");
    const fondo = document.createElementNS(SVG, "rect");
    fondo.setAttribute("width", lato);
    fondo.setAttribute("height", lato);
    fondo.setAttribute("fill", "#fff");
    s.append(fondo);
    let d = "";
    righe.forEach(function (riga, y) {
      for (let x = 0; x < riga.length; x++) if (riga[x] === "1") d += "M" + (x + bordo) + " " + (y + bordo) + "h1v1h-1z";
    });
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", d);
    p.setAttribute("fill", "#000");
    s.append(p);
    return s;
  }

  function mostraInvito(nome, d) {
    const fin = el("div", undefined, "scheda invito-creato");
    fin.setAttribute("role", "dialog");
    fin.setAttribute("aria-label", "Link di accesso per " + nome);
    fin.append(el("h3", "Link di accesso per " + nome));
    fin.append(el("p", (d.breve ? "Link da admin di sistema: vale 30 minuti" : "Vale 48 ore") +
      " e una sola volta. Lo mandi solo a questa persona: chi lo apre per primo crea l'accesso.", "nota"));
    fin.append(qr(d.qr));
    const campo = el("input");
    campo.type = "text";
    campo.readOnly = true;
    campo.value = d.link;
    campo.setAttribute("aria-label", "Link di accesso");
    fin.append(campo);
    const azioni = el("div", undefined, "azioni");
    if (navigator.share) {
      azioni.append(bottone("Condividi (WhatsApp, SMS…)", "principale", function () {
        navigator.share({ title: "Accesso all'area condòmini", text: "Ecco il link per attivare l'accesso all'area condòmini:", url: d.link }).catch(function () {});
      }));
    }
    azioni.append(bottone("Copia il link", "principale", async function (b) {
      try { await navigator.clipboard.writeText(d.link); b.textContent = "Copiato"; }
      catch (_) { campo.select(); }
    }));
    azioni.append(bottone("Chiudi", "neutro", function () { fin.remove(); }));
    fin.append(azioni);
    radice.before(fin);
    fin.scrollIntoView({ block: "center" });
  }

  async function invito(u, azione, b) {
    const d = await invia({ id: u.id, azione: azione }, b);
    if (d && d.link) mostraInvito(u.nome, d);
  }

  function riga(u) {
    const li = el("li");
    const titolo = el("strong", dove(u) + " · " + u.nome);
    const info = [];
    if (u.stato === "richiesta") info.push("chiesto il " + data(u.creato));
    else {
      if (u.ruolo === "admin") info.push("admin di sistema");
      if (u.stato === "sospeso") info.push("sospeso");
      info.push(u.passkey ? (u.passkey === 1 ? "1 dispositivo" : u.passkey + " dispositivi") : "accesso non ancora attivato");
      if (u.ultimo_accesso) info.push("ultimo accesso " + data(u.ultimo_accesso));
      if (u.invito_scade) info.push("link valido fino al " + data(u.invito_scade));
    }
    li.append(titolo, el("span", info.join(" · "), "doc-meta"));
    const az = el("div", undefined, "azioni");
    const io_stesso = u.id === io;
    if (u.stato === "richiesta") {
      az.append(bottone("Approva e crea il link", "principale piccolo", function (b) {
        if (confirm("Conosce " + u.nome + " (" + dove(u) + ")? Approvare la richiesta?")) invito(u, "approva", b);
      }));
      az.append(bottone("Rifiuta", "secondario piccolo", function (b) {
        if (confirm("Rifiutare ed eliminare la richiesta di " + u.nome + "?")) invia({ id: u.id, azione: "rifiuta" }, b);
      }));
    } else {
      if (u.stato === "attivo") {
        az.append(bottone(u.passkey ? "Nuovo link (nuovo telefono)" : "Nuovo link", "neutro piccolo", function (b) {
          invito(u, "invito", b);
        }));
      }
      if (!io_stesso) {
        if (u.passkey) {
          az.append(bottone("Blocca i dispositivi", "secondario piccolo", function (b) {
            if (confirm("Telefono perso o rubato? Tutti i dispositivi di " + u.nome + " non potranno più entrare. Poi potrà mandargli un link nuovo.")) {
              invia({ id: u.id, azione: "togli_passkey" }, b);
            }
          }));
        }
        az.append(u.stato === "sospeso"
          ? bottone("Riattiva", "neutro piccolo", function (b) { invia({ id: u.id, azione: "riattiva" }, b); })
          : bottone("Sospendi", "secondario piccolo", function (b) {
            if (confirm("Sospendere l'accesso di " + u.nome + "?")) invia({ id: u.id, azione: "sospendi" }, b);
          }));
        az.append(u.ruolo === "admin"
          ? bottone("Togli admin di sistema", "neutro piccolo", function (b) {
            if (confirm("Togliere a " + u.nome + " il ruolo di admin di sistema?")) invia({ id: u.id, azione: "condomino" }, b);
          })
          : bottone("Rendi admin di sistema", "neutro piccolo", function (b) {
            if (confirm("Rendere " + u.nome + " admin di sistema, con i suoi stessi poteri (approvare persone e manuali)?")) invia({ id: u.id, azione: "admin" }, b);
          }));
        az.append(bottone("Elimina", "secondario piccolo", function (b) {
          if (confirm("Eliminare " + u.nome + " e il suo accesso? Non si può annullare.")) invia({ id: u.id, azione: "elimina" }, b);
        }));
      }
    }
    li.append(az);
    return li;
  }

  function blocco(titolo, voci, vuoto) {
    const sec = el("section", undefined, "blocco-admin");
    const h = el("h3", titolo + " ");
    h.append(el("span", String(voci.length), "conta"));
    sec.append(h);
    if (!voci.length) { sec.append(el("p", vuoto, "meta")); return sec; }
    const ul = el("ul", undefined, "elenco-admin");
    for (const u of voci) ul.append(riga(u));
    sec.append(ul);
    return sec;
  }

  async function carica() {
    try {
      const r = await fetch("/admin/api/utenti", { credentials: "same-origin" });
      if (r.status === 403) { location.href = "/entra"; return; }
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      io = d.io;
      const richieste = d.utenti.filter(function (u) { return u.stato === "richiesta"; });
      const altri = d.utenti.filter(function (u) { return u.stato !== "richiesta"; });
      radice.replaceChildren(
        blocco("Richieste d'accesso", richieste, "Nessuna richiesta in attesa."),
        blocco("Con accesso", altri, "Ancora nessuno."));
    } catch (_) {
      radice.replaceChildren(el("p", "Non riesco a caricare i condòmini. Ricarichi la pagina.", "errore"));
    }
  }

  const nuovo = document.getElementById("nuovo");
  nuovo.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const nome = document.getElementById("nuovo-nome").value.trim();
    const interno = document.getElementById("nuovo-interno").value.trim();
    const sceltaScala = document.getElementById("nuovo-scala");
    const scala = sceltaScala ? sceltaScala.value : "";
    if (nome.length < 3 || !interno || (sceltaScala && !scala)) { alert("Scriva nome e cognome, scala e interno."); return; }
    const d = await invia({ azione: "nuovo", nome: nome, scala: scala, interno: interno }, nuovo.querySelector("button"));
    if (d && d.link) { nuovo.reset(); mostraInvito(nome, d); }
  });

  carica();
})();
