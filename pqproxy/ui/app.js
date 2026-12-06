// pqproxy web UI: animated sequence diagram + explanation card.
//
// Everything on screen is a pure function of a "show clock" (seconds), so the
// same code drives the live view and frame-exact video rendering (pqvideo.py
// calls PQ.video() and PQ.renderAt(t) for every frame).
//
// All text that came off the network (titles, certificate names, HTTP heads)
// is inserted with textContent, never as HTML.
"use strict";

(function () {
  const SVGNS = "http://www.w3.org/2000/svg";
  const C = {
    bg: "#0B1020", panel: "#121A33", line: "#26305A", tx: "#F2F5FF", dim: "#8A93B8",
    cy: "#39E5FF", mg: "#FF4FD8", li: "#8DFF6A", rd: "#FF5A5A", yl: "#FFD34D",
    or: "#FF9A3D", vi: "#A98BFF",
  };
  const BAR = { pq: C.mg, sig: C.yl, enc: C.vi, app: C.li, dim: "#4A557F", bad: C.rd };
  const TRAVEL = 1.25;            // seconds an arrow takes to draw (at 1x)

  // ------------------------------------------------------------------ state
  const S = {
    mode: "live", steps: [], byId: new Map(), conns: new Map(), view: [],
    filter: "all", clock: 0, playing: true, speed: 1, last: null,
    cur: -1, cardFor: null, cardVer: -1, ver: 0, introAt: 0,
    video: null, overlayKey: null, live: false, backlog: true,
  };

  const $ = (id) => document.getElementById(id);
  const svg = $("diagram");
  const card = $("card");

  // -------------------------------------------------------------- helpers
  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    if (attrs) for (const k in attrs) {
      if (k === "text") e.textContent = attrs[k];
      else if (k === "style") e.style.cssText = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    for (const k of kids) if (k != null) e.appendChild(typeof k === "string" ? document.createTextNode(k) : k);
    return e;
  }
  function sv(tag, attrs, parent) {
    const e = document.createElementNS(SVGNS, tag);
    if (attrs) for (const k in attrs) {
      if (k === "text") e.textContent = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    if (parent) parent.appendChild(e);
    return e;
  }
  const clamp = (x, a = 0, b = 1) => Math.max(a, Math.min(b, x));
  const eo = (x) => 1 - Math.pow(1 - clamp(x), 3);
  const eio = (x) => { x = clamp(x); return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; };
  const fmtB = (n) => n.toLocaleString("en-US") + " B";
  function human(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
    if (n >= 10240) return (n / 1024).toFixed(1) + " KB";
    return fmtB(n);
  }

  function kindColor(st) {
    const e = st.ev;
    if (st.type === "open" || st.type === "close") return C.dim;
    if (e.kind === "alert") return C.rd;
    if (e.kind === "close") return C.yl;
    if (e.kind === "notice") return C.or;
    if (e.kind === "ccs") return C.dim;
    if (e.kind === "appdata") return C.li;
    if (e.encrypted) return C.vi;
    if (/Hello/.test(e.title || "")) return C.cy;
    return C.cy;
  }

  function dwellFor(st) {
    if (st.type === "open") return 2.4;
    if (st.type === "close") return 2.4;
    const e = st.ev, t = e.title || "";
    if (/ClientHello|ServerHello|HelloRetry|Certificate/.test(t)) return 7;
    if (e.kind === "handshake") return 5;
    if (e.kind === "ccs") return 3;
    if (e.kind === "appdata") return 4;
    return 4;
  }

  // --------------------------------------------------------------- events
  function ingest(ev) {
    if (ev.type === "update") {
      const st = S.byId.get("r" + ev.id);
      if (st) { st.ev.count = ev.count; st.ev.bytes = ev.bytes; st.ev.t_last = ev.t_last; S.ver++; }
      return;
    }
    let st;
    if (ev.type === "record") st = { type: "record", id: "r" + ev.id, conn: ev.conn, ev };
    else if (ev.type === "conn_open") st = { type: "open", id: "o" + ev.conn, conn: ev.conn, ev };
    else if (ev.type === "conn_close") st = { type: "close", id: "c" + ev.conn, conn: ev.conn, ev };
    else return;
    if (S.byId.has(st.id)) return;
    st.dwell = dwellFor(st);
    S.steps.push(st);
    S.byId.set(st.id, st);
    if (ev.type === "conn_open" && !S.conns.has(ev.conn)) {
      S.conns.set(ev.conn, ev);
      const o = el("option", { value: String(ev.conn), text: "#" + ev.conn + "  " + ev.client });
      $("conn").appendChild(o);
    }
    if (S.filter === "all" || String(st.conn) === S.filter) {
      const prev = S.view[S.view.length - 1];
      const prevEnd = prev ? prev.start + prev.dwell : 0;
      st.start = Math.max(prevEnd, S.backlog ? prevEnd : S.clock);
      S.view.push(st);
    }
    S.ver++;
  }

  function rebuildView(keepId) {
    S.view = S.steps.filter((s) => S.filter === "all" || String(s.conn) === S.filter);
    let t = 0;
    for (const s of S.view) { s.start = t; t += s.dwell; }
    const k = keepId ? S.view.findIndex((s) => s.id === keepId) : -1;
    S.clock = k >= 0 ? S.view[k].start : 0;
    S.ver++;
  }

  function currentIndex(clock) {
    // last step whose start <= clock (binary search)
    let lo = 0, hi = S.view.length - 1, ans = -1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1;
      if (S.view[m].start <= clock + 1e-9) { ans = m; lo = m + 1; } else hi = m - 1;
    }
    return ans;
  }

  function jump(i) {
    if (!S.view.length) return;
    i = clamp(i, 0, S.view.length - 1);
    S.clock = S.view[i].start;
  }

  // --------------------------------------------------------------- diagram
  const D = { w: 0, h: 0, rows: new Map(), built: false };

  function layout() {
    const r = svg.getBoundingClientRect();
    D.w = Math.max(320, r.width);
    D.h = Math.max(240, r.height);
    const s = Math.min(D.w / 900, D.h / 720);
    D.s = clamp(s, 0.55, 1.6);
    D.xC = D.w * 0.14; D.xP = D.w * 0.5; D.xS = D.w * 0.86;
    D.ay = 26 * D.s;                     // actor icon top
    D.y0 = D.ay + 150 * D.s;             // first row
    D.rowH = clamp(D.h / 14, 40, 70);
    svg.setAttribute("viewBox", `0 0 ${D.w} ${D.h}`);
    D.built = false;
  }

  function actorIcon(g, kind, x, y, s, col) {
    const p = (d) => sv("path", { d, fill: "none", stroke: col, "stroke-width": 2.6 * s,
      "stroke-linecap": "round", "stroke-linejoin": "round", pathLength: 1, class: "draw" }, g);
    if (kind === "client") {          // laptop
      p(`M${x - 34 * s} ${y + 44 * s} V${y + 6 * s} a6 6 0 0 1 6 -6 H${x + 28 * s} a6 6 0 0 1 6 6 V${y + 44 * s}`);
      p(`M${x - 48 * s} ${y + 44 * s} H${x + 48 * s} l-8 ${10 * s} H${x - 40 * s} Z`);
      p(`M${x - 20 * s} ${y + 18 * s} l${8 * s} ${8 * s} l${-8 * s} ${8 * s} M${x - 4 * s} ${y + 34 * s} H${x + 14 * s}`);
    } else if (kind === "server") {   // rack
      for (let i = 0; i < 3; i++) {
        const yy = y + i * 19 * s;
        p(`M${x - 38 * s} ${yy} h${76 * s} v${15 * s} h${-76 * s} Z`);
        p(`M${x - 28 * s} ${yy + 7.5 * s} h${0.1}`);
        p(`M${x + 6 * s} ${yy + 7.5 * s} h${22 * s}`);
      }
    } else {                          // proxy: magnifier over a wire
      p(`M${x - 10 * s} ${y + 22 * s} m-22 0 a22 22 0 1 0 44 0 a22 22 0 1 0 -44 0`);
      p(`M${x + 6 * s} ${y + 38 * s} l${18 * s} ${18 * s}`);
      p(`M${x - 22 * s} ${y + 22 * s} h${24 * s}`);
    }
  }

  function buildStatic() {
    svg.textContent = "";
    const defs = sv("defs", {}, svg);
    const clip = sv("clipPath", { id: "rowsclip" }, defs);
    sv("rect", { x: 0, y: D.y0 - 6, width: D.w, height: D.h }, clip);
    const glow = sv("filter", { id: "glow", x: "-50%", y: "-50%", width: "200%", height: "200%" }, defs);
    sv("feGaussianBlur", { stdDeviation: 4, result: "b" }, glow);
    const m = sv("feMerge", {}, glow);
    sv("feMergeNode", { in: "b" }, m);
    sv("feMergeNode", { in: "SourceGraphic" }, m);

    D.life = sv("g", {}, svg);
    for (const [x, c] of [[D.xC, C.cy], [D.xP, C.dim], [D.xS, C.li]]) {
      sv("line", { x1: x, y1: D.y0 - D.rowH * 0.8, x2: x, y2: D.h, stroke: c, "stroke-opacity": 0.28,
        "stroke-width": 2, "stroke-dasharray": "3 7", class: "life" }, D.life);
    }
    D.rowsG = sv("g", { "clip-path": "url(#rowsclip)" }, svg);
    D.actors = sv("g", {}, svg);
    const s = D.s;
    const names = [["client", D.xC, C.cy, "Client", "pqget"], ["proxy", D.xP, C.tx, "pqproxy", "watches, can't decrypt"],
                   ["server", D.xS, C.li, "Server", "pqhttpd"]];
    for (const [k, x, col, nm, sub] of names) {
      const g = sv("g", {}, D.actors);
      actorIcon(g, k, x, D.ay, s, col);
      sv("text", { x, y: D.ay + 92 * s, "text-anchor": "middle", fill: col, "font-size": 19 * s,
        "font-weight": 800, "font-family": "Inter, system-ui, sans-serif", text: nm, class: "aname" }, g);
      sv("text", { x, y: D.ay + 114 * s, "text-anchor": "middle", fill: C.dim, "font-size": 13 * s,
        "font-family": "JetBrains Mono, DejaVu Sans Mono, monospace", text: sub, class: "asub", "data-k": k }, g);
    }
    D.rows.clear();
    D.built = true;
  }

  function lockGlyph(g, x, y, s, col) {
    sv("rect", { x: x - 7 * s, y: y - 3 * s, width: 14 * s, height: 11 * s, rx: 2.5 * s, fill: col }, g);
    sv("path", { d: `M${x - 4.5 * s} ${y - 3 * s} v${-3 * s} a${4.5 * s} ${4.5 * s} 0 0 1 ${9 * s} 0 v${3 * s}`,
      fill: "none", stroke: col, "stroke-width": 2 * s }, g);
  }

  function rowLabel(st) {
    const e = st.ev;
    if (st.type === "open") return "TCP connection #" + st.conn + " opened";
    if (st.type === "close") return "TCP connection #" + st.conn + " closed by " + (e.closed_by || "?");
    let t = e.title || "";
    if (t.length > 46) t = t.slice(0, 45) + "…";
    return t;
  }
  function rowSize(st) {
    const e = st.ev;
    if (st.type === "open") return e.client + " → " + e.server;
    if (st.type === "close") return human(e.c2s_bytes) + " up, " + human(e.s2c_bytes) + " down" + (e.error ? " · " + e.error : "");
    if (e.count > 1) return "×" + e.count.toLocaleString("en-US") + " records · " + human(e.bytes);
    return human(e.wire) + (e.decrypted ? " · decrypted" : e.encrypted ? " · encrypted" : "");
  }

  function buildRow(st) {
    const g = sv("g", {}, D.rowsG);
    const col = kindColor(st);
    const s = D.s;
    const r = { g, col, ver: -1 };
    if (st.type !== "record") {
      r.line = sv("line", { x1: D.xC, x2: D.xS, y1: 0, y2: 0, stroke: col, "stroke-width": 2,
        "stroke-dasharray": "2 6", "stroke-linecap": "round" }, g);
      r.dots = [D.xC, D.xP, D.xS].map((x) => sv("circle", { cx: x, cy: 0, r: 5 * s, fill: col }, g));
      r.label = sv("text", { x: D.xP, y: -10 * s, "text-anchor": "middle", fill: C.tx, "font-size": 15 * s,
        "font-weight": 700, "font-family": "Inter, system-ui, sans-serif" }, g);
      r.size = sv("text", { x: D.xP, y: 21 * s, "text-anchor": "middle", fill: C.dim, "font-size": 12.5 * s,
        "font-family": "JetBrains Mono, DejaVu Sans Mono, monospace" }, g);
    } else {
      const c2s = st.ev.dir === "c2s";
      const x1 = c2s ? D.xC : D.xS, x2 = c2s ? D.xS : D.xC;
      const w = clamp(1.6 + Math.log10(Math.max(1, st.ev.wire)) * 0.75, 1.8, 5.5) * s;
      r.x1 = x1; r.x2 = x2; r.w = w;
      r.halo = sv("line", { x1, x2, y1: 0, y2: 0, stroke: col, "stroke-width": w * 4, "stroke-opacity": 0,
        "stroke-linecap": "round" }, g);
      r.line = sv("line", { x1, x2, y1: 0, y2: 0, stroke: col, "stroke-width": w, "stroke-linecap": "round" }, g);
      if (st.ev.encrypted) {
        r.line.setAttribute("stroke-dasharray", `${14 * s} ${5 * s}`);
      }
      r.head = sv("path", { d: "", fill: col }, g);
      r.chip = sv("g", {}, g);
      sv("rect", { x: -15 * s, y: -11 * s, width: 30 * s, height: 22 * s, rx: 5 * s, fill: C.bg,
        stroke: col, "stroke-width": 2.2 * s }, r.chip);
      if (st.ev.encrypted && !st.ev.decrypted) lockGlyph(r.chip, 0, -1 * s, s * 0.8, col);
      else if (st.ev.decrypted) {
        sv("path", { d: `M${-7 * s} ${-1 * s} h${14 * s} M${-7 * s} ${4 * s} h${10 * s} M${-7 * s} ${-6 * s} h${12 * s}`,
          stroke: col, "stroke-width": 2 * s, fill: "none", "stroke-linecap": "round" }, r.chip);
      } else {
        sv("path", { d: `M${-7 * s} ${-5 * s} h${14 * s} M${-7 * s} ${0} h${14 * s} M${-7 * s} ${5 * s} h${9 * s}`,
          stroke: col, "stroke-width": 2 * s, fill: "none", "stroke-linecap": "round" }, r.chip);
      }
      r.tap = sv("circle", { cx: D.xP, cy: 0, r: 0, fill: "none", stroke: C.tx, "stroke-width": 2 * s, opacity: 0 }, g);
      if (st.ev.encrypted) {
        // a lock on each hop: the proxy only ever sees ciphertext
        r.locks = [0.25, 0.75].map((f) => {
          const lg = sv("g", {}, g);
          sv("circle", { cx: 0, cy: 0, r: 9 * s, fill: C.bg, stroke: col, "stroke-width": 1.4 * s }, lg);
          lockGlyph(lg, 0, -0.5 * s, s * 0.6, col);
          lg.dataset.f = String(f);
          return lg;
        });
      }
      const lx = c2s ? D.xC + 14 * s : D.xS - 14 * s;
      const anchor = c2s ? "start" : "end";
      r.label = sv("text", { x: lx, y: -14 * s, "text-anchor": anchor, fill: C.tx, "font-size": 16 * s,
        "font-weight": 700, "font-family": "Inter, system-ui, sans-serif" }, g);
      const sx = c2s ? D.xS - 14 * s : D.xC + 14 * s;
      r.size = sv("text", { x: sx, y: -14 * s, "text-anchor": c2s ? "end" : "start", fill: C.dim, "font-size": 13 * s,
        "font-family": "JetBrains Mono, DejaVu Sans Mono, monospace" }, g);
      const bad = (st.ev.checks || []).filter((c) => !c.ok).length;
      if (bad) {
        r.warn = sv("text", { x: c2s ? D.xS - 14 * s : D.xC + 14 * s, y: 22 * s, "text-anchor": c2s ? "end" : "start",
          fill: C.rd, "font-size": 12 * s, "font-weight": 700, "font-family": "Inter, system-ui, sans-serif",
          text: "✗ not CNSA 2.0" }, g);
      }
    }
    D.rows.set(st.id, r);
    return r;
  }

  function scrollFor(i) {
    const avail = D.h - D.y0 - D.rowH * 1.6;
    return Math.max(0, i * D.rowH - avail);
  }

  function drawDiagram(clock, i) {
    if (!D.built) buildStatic();
    // actor draw-in
    const ip = eo((clock - S.introAt) / 1.6);
    for (const p of svg.querySelectorAll(".draw")) p.setAttribute("stroke-dashoffset", String(1 - ip));
    for (const p of svg.querySelectorAll(".draw")) p.setAttribute("stroke-dasharray", "1");
    for (const t of svg.querySelectorAll(".aname, .asub")) t.setAttribute("opacity", String(eo((clock - S.introAt - 0.6) / 0.8)));
    for (const t of svg.querySelectorAll(".life")) t.setAttribute("opacity", String(eo((clock - S.introAt - 0.3) / 1.0)));

    let scroll = 0;
    if (i >= 0) {
      const st = S.view[i];
      const k = eio((clock - st.start) / 0.7);
      scroll = scrollFor(i - 1) + (scrollFor(i) - scrollFor(i - 1)) * k;
    }
    const first = Math.max(0, Math.floor(scroll / D.rowH) - 2);
    const last = Math.min(i, first + Math.ceil(D.h / D.rowH) + 3);
    const keep = new Set();
    const s = D.s;
    for (let j = first; j <= last; j++) {
      const st = S.view[j];
      keep.add(st.id);
      const r = D.rows.get(st.id) || buildRow(st);
      const y = D.y0 + j * D.rowH - scroll + D.rowH * 0.35;
      r.g.setAttribute("transform", `translate(0 ${y})`);
      const isCur = j === i;
      const p = isCur ? eio((clock - st.start) / (TRAVEL * (st.type === "record" ? 1 : 0.8))) : 1;
      const fade = isCur ? 1 : clamp(1 - (i - j) * 0.06, 0.45, 1);
      r.g.setAttribute("opacity", String(fade));
      if (r.ver !== S.ver) {
        r.label.textContent = rowLabel(st);
        r.size.textContent = rowSize(st);
        r.ver = S.ver;
      }
      const labelOp = String(clamp((p - 0.15) / 0.4));
      if (st.type !== "record") {
        const xa = D.xC, xb = D.xC + (D.xS - D.xC) * p;
        r.line.setAttribute("x2", xb);
        r.dots.forEach((d, n) => d.setAttribute("opacity", [xa, D.xP, D.xS][n] <= xb + 0.5 ? 1 : 0));
        r.label.setAttribute("opacity", labelOp);
        r.size.setAttribute("opacity", labelOp);
        continue;
      }
      const hx = r.x1 + (r.x2 - r.x1) * p;
      r.line.setAttribute("x2", hx);
      r.halo.setAttribute("x2", hx);
      r.halo.setAttribute("stroke-opacity", isCur ? String(0.16 + 0.06 * Math.sin((clock - st.start) * 4)) : "0");
      r.line.setAttribute("stroke-width", isCur ? r.w * 1.25 : r.w);
      const dir = Math.sign(r.x2 - r.x1);
      const hs = (7 + r.w) * 1.1;
      if (p > 0.02) {
        r.head.setAttribute("d", `M${hx + dir * hs * 0.2} 0 L${hx - dir * hs} ${-hs * 0.62} L${hx - dir * hs} ${hs * 0.62} Z`);
      } else r.head.setAttribute("d", "");
      const chipOn = isCur && p < 1;
      r.chip.setAttribute("opacity", chipOn ? "1" : "0");
      r.chip.setAttribute("transform", `translate(${hx - dir * 26 * s} 0)`);
      // tap pulse as the packet passes the proxy
      const passed = (D.xP - r.x1) / (r.x2 - r.x1);
      const tp = isCur ? clamp((p - passed) / 0.35) : 0;
      r.tap.setAttribute("r", String(6 * s + tp * 22 * s));
      r.tap.setAttribute("opacity", String(tp > 0 && tp < 1 ? (1 - tp) * 0.9 : 0));
      if (r.locks) {
        for (const lg of r.locks) {
          const f = parseFloat(lg.dataset.f);
          const lx = D.xC + (D.xS - D.xC) * f;
          const reached = (lx - r.x1) / (r.x2 - r.x1);
          lg.setAttribute("transform", `translate(${lx} 0)`);
          lg.setAttribute("opacity", String(clamp((p - reached) / 0.12)));
        }
      }
      r.label.setAttribute("opacity", labelOp);
      r.size.setAttribute("opacity", labelOp);
      if (r.warn) r.warn.setAttribute("opacity", labelOp);
    }
    for (const [id, r] of D.rows) if (!keep.has(id)) { r.g.remove(); D.rows.delete(id); }
    // proxy subtitle reflects key log mode
    const sub = svg.querySelector('.asub[data-k="proxy"]');
    if (sub) {
      const anyDec = S.view.some((s) => s.ev && s.ev.decrypted);
      sub.textContent = anyDec ? "decrypts with key log" : "watches, can't decrypt";
    }
  }

  // ------------------------------------------------------------------ card
  function badge(text, col) {
    return el("span", { class: "badge", text, style: `color:${col};border-color:${col}` });
  }

  function emptyCard() {
    card.textContent = "";
    if (S.mode === "video") return;
    const d = el("div", { class: "empty" });
    d.appendChild(el("p", { text: "Waiting for traffic." }));
    const p = el("p");
    p.append("Point a client at the proxy, for example ");
    p.appendChild(el("code", { text: "pqget -C ca.pem https://localhost:9443/" }));
    p.append(", and every TLS record will appear here with an explanation.");
    d.appendChild(p);
    card.appendChild(d);
  }

  function buildCard(st) {
    card.textContent = "";
    const anim = [];
    const add = (node) => { node.classList.add("fade"); anim.push(node); card.appendChild(node); return node; };
    const e = st.ev;
    const col = kindColor(st);
    if (st.type !== "record") {
      const b = el("div", { class: "badges" }, badge("TCP", C.dim), badge("CONNECTION #" + st.conn, C.dim));
      add(b);
      add(el("h2", { class: "card-title", text: st.type === "open" ? "Connection opened" : "Connection closed" }));
      if (st.type === "open") {
        add(el("div", { class: "card-size", text: e.client + " → pqproxy → " + e.server }));
        const ex = el("div", { class: "explain" });
        ex.appendChild(el("p", { text: "The client opened a TCP connection to the proxy, and the proxy opened one to the server. From now on the proxy copies bytes both ways unchanged and explains each TLS record it sees." }));
        ex.appendChild(el("p", { text: e.keylog ? "A key log is loaded, so encrypted records will be decrypted (read-only) and explained in full." : "The proxy has no keys, just like any eavesdropper on the network. After the first two messages, all it can see are record sizes." }));
        add(ex);
      } else {
        add(el("div", { class: "card-size", text: fmtB(e.c2s_bytes) + " client → server, " + fmtB(e.s2c_bytes) + " server → client" }));
        const ex = el("div", { class: "explain" });
        ex.appendChild(el("p", { text: "The " + (e.closed_by || "?") + " closed the connection." + (e.error ? " " + e.error + "." : "") }));
        add(ex);
      }
      return anim;
    }
    const b = el("div", { class: "badges" });
    if (e.kind === "notice") b.appendChild(badge("NOTICE", C.or));
    else if (e.decrypted) b.appendChild(badge("DECRYPTED WITH KEY LOG", C.li));
    else if (e.encrypted) b.appendChild(badge("ENCRYPTED", C.vi));
    else b.appendChild(badge("CLEAR TEXT", C.cy));
    if (e.inferred) b.appendChild(badge("INFERRED FROM SIZE", C.or));
    if (e.ctype != null) b.appendChild(badge((e.encrypted ? "outer type " : "type ") + e.ctype, C.dim));
    b.appendChild(badge("#" + st.conn, C.dim));
    add(b);
    add(el("div", { class: "dirline", text: e.dir === "c2s" ? "Client  ──▶  Server" : "Client  ◀──  Server" }));
    add(el("h2", { class: "card-title", text: e.title || "", style: `color:${col}` }));
    let size = fmtB(e.wire) + " on the wire";
    if (e.ctype != null && e.kind !== "notice") size += " (5-byte record header + " + fmtB(e.length) + ")";
    if (e.count > 1) size = "×" + e.count.toLocaleString("en-US") + " records, " + fmtB(e.bytes) + " on the wire";
    add(el("div", { class: "card-size", text: size }));

    // where the bytes go
    let bars = (e.bars || []).filter((x) => x.bytes > 0);
    const maxBars = S.mode === "video" ? 4 : 7;
    if (bars.length > maxBars) {
      bars.sort((a, b2) => b2.bytes - a.bytes);
      const keep = bars.slice(0, maxBars - 1), rest = bars.slice(maxBars - 1);
      keep.push({ label: "everything else", bytes: rest.reduce((a, x) => a + x.bytes, 0), kind: "dim" });
      bars = keep;
    }
    const cmp = e.compare || [];
    if (bars.length) {
      add(el("div", { class: "section-h", text: "Where the bytes go" }));
      const box = add(el("div", { class: "bars" }));
      const max = Math.max(...bars.map((x) => x.bytes), ...cmp.map((x) => x.bytes));
      const rows = [];
      for (const x of bars) rows.push([x.label, x.bytes, BAR[x.kind] || BAR.dim, false]);
      for (const x of cmp) rows.push(["vs " + x.label, x.bytes, "transparent", true]);
      for (const [lbl, n, colr, ghost] of rows) {
        const row = el("div", { class: "row" });
        row.appendChild(el("div", { class: "lbl" }, el("span", { text: lbl }), el("span", { text: fmtB(n) })));
        const tr = el("div", { class: "track" });
        const f = el("div", { class: "fill", style: ghost ? `background:transparent;outline:2px dashed ${C.dim};outline-offset:-2px` : `background:${colr}` });
        f.dataset.w = String(Math.max(0.4, (100 * n) / max));
        tr.appendChild(f);
        row.appendChild(tr);
        box.appendChild(row);
      }
    }

    const ex = add(el("div", { class: "explain" }));
    for (const p of e.explain || []) ex.appendChild(el("p", { text: p }));
    if (e.decrypt_error) ex.appendChild(el("p", { text: "Decryption failed: " + e.decrypt_error, style: `color:${C.rd}` }));

    if ((e.checks || []).length) {
      add(el("div", { class: "section-h", text: "CNSA 2.0 checklist" }));
      const box = add(el("div", { class: "checks" }));
      for (const c of e.checks) {
        const row = el("div", { class: "ck" });
        const ic = document.createElementNS(SVGNS, "svg");
        ic.setAttribute("viewBox", "0 0 24 24");
        const path = sv("path", { d: c.ok ? "M4 12.5 L10 18 L20 6" : "M6 6 L18 18 M18 6 L6 18", fill: "none",
          stroke: c.ok ? C.li : C.rd, "stroke-width": 3.2, "stroke-linecap": "round", "stroke-linejoin": "round",
          pathLength: 1, "stroke-dasharray": 1, "stroke-dashoffset": 1, class: "ckpath" }, ic);
        row.appendChild(ic);
        row.appendChild(el("div", {}, el("div", { class: "t", text: c.label }), el("div", { class: "d", text: c.detail })));
        box.appendChild(row);
      }
    }
    if (e.http_head) {
      add(el("div", { class: "section-h", text: "Decrypted HTTP" }));
      add(el("pre", { class: "head", text: e.http_head }));
    }
    if ((e.fields || []).length && S.mode !== "video") {
      add(el("div", { class: "section-h", text: "Fields" }));
      const t = el("table", { class: "fields" });
      for (const [k, v] of e.fields) t.appendChild(el("tr", {}, el("td", { text: k }), el("td", { text: v })));
      add(t);
    }
    return anim;
  }

  function animateCard(clock, st) {
    const dt = clock - st.start;
    S.anim.forEach((n, k) => {
      const p = eo((dt - 0.35 - k * 0.1) / 0.45);
      n.style.opacity = String(p);
      n.style.transform = `translateY(${(1 - p) * 14}px)`;
    });
    for (const f of card.querySelectorAll(".fill")) {
      f.style.width = (parseFloat(f.dataset.w) * eio((dt - 0.9) / 1.2)).toFixed(2) + "%";
    }
    card.querySelectorAll(".ckpath").forEach((p, k) => {
      p.setAttribute("stroke-dashoffset", String(1 - eo((dt - 1.2 - k * 0.18) / 0.35)));
    });
    if (S.mode === "video") {
      // long cards scroll slowly while the narration plays
      const over = card.scrollHeight - card.clientHeight;
      card.scrollTop = over > 0 ? over * eio((dt - 3) / Math.max(1, st.dwell - 5)) : 0;
    }
  }

  function drawCard(clock, i) {
    if (i < 0) {
      if (S.cardFor !== "empty") { emptyCard(); S.cardFor = "empty"; }
      return;
    }
    const st = S.view[i];
    if (S.cardFor !== st.id || S.cardVer !== S.ver) {
      const sameStep = S.cardFor === st.id;
      const scrollTop = card.scrollTop;
      S.anim = buildCard(st);
      S.cardFor = st.id; S.cardVer = S.ver;
      if (sameStep) card.scrollTop = scrollTop; else card.scrollTop = 0;
    }
    animateCard(clock, st);
  }

  // ------------------------------------------------------------- scrubber
  let scrubVer = -1;
  function drawScrub(i) {
    const sc = $("scrub");
    if (scrubVer !== S.ver) {
      sc.textContent = "";
      const n = S.view.length;
      const maxDots = 400;
      const stride = Math.max(1, Math.ceil(n / maxDots));
      for (let j = 0; j < n; j += stride) {
        const d = el("div", { class: "dot", style: `left:${n > 1 ? (100 * j) / (n - 1) : 0}%;background:${kindColor(S.view[j])}` });
        sc.appendChild(d);
      }
      S.nowMark = el("div", { class: "now" });
      sc.appendChild(S.nowMark);
      scrubVer = S.ver;
    }
    const n = S.view.length;
    if (S.nowMark) S.nowMark.style.left = (n > 1 ? (100 * Math.max(0, i)) / (n - 1) : 0) + "%";
    $("stepinfo").textContent = n ? `${i + 1} / ${n}` : "–";
  }

  // ----------------------------------------------------------- render loop
  function render(clock) {
    const i = currentIndex(clock);
    S.cur = i;
    drawDiagram(clock, i);
    drawCard(clock, i);
    if (S.mode !== "video") drawScrub(i);
  }

  function frame(now) {
    if (S.last == null) S.last = now;
    const dt = Math.min(0.25, (now - S.last) / 1000);
    S.last = now;
    if (S.playing) {
      let ahead = 0;
      for (let j = S.view.length - 1; j >= 0 && S.view[j].start > S.clock; j--) ahead++;
      const catchup = Math.max(1, ahead / 8);
      S.clock += dt * S.speed * catchup;
    } else {
      // paused: let the current step finish animating, but don't move on
      const cur = S.view[currentIndex(S.clock)];
      if (cur) S.clock = Math.min(S.clock + dt * Math.max(1, S.speed), cur.start + cur.dwell - 1e-3);
    }
    render(S.clock);
    requestAnimationFrame(frame);
  }

  // ---------------------------------------------------------------- wiring
  function setPlaying(p) {
    S.playing = p;
    $("play").textContent = p ? "❚❚" : "▶︎";
    $("play").classList.toggle("on", !p);
  }

  function step(delta) {
    const i = currentIndex(S.clock);
    jump(i + delta);
    setPlaying(false);
  }

  function loadEvents(list, mode) {
    S.steps = []; S.byId.clear(); S.conns.clear(); S.view = [];
    const sel = $("conn");
    while (sel.options.length > 1) sel.remove(1);
    S.backlog = true;
    for (const e of list) ingest(e);
    S.backlog = false;
    rebuildView(null);
    S.mode = mode;
    S.clock = 0; S.introAt = 0;
    D.built = false;
    setPlaying(true);
  }

  function connectLive() {
    const es = new EventSource("events");
    const st = $("status");
    let pending = [];
    es.addEventListener("hello", (m) => {
      const info = JSON.parse(m.data);
      S.info = info;
      if (info.mode === "replay") { st.textContent = "replay"; }
      $("sub").textContent = info.mode === "replay" ? "Replaying a saved trace"
        : `Relaying ${info.listen} → ${info.upstream}` + (info.keylog ? " · decrypting with key log" : "");
      // reconnect: start fresh
      S.steps = []; S.byId.clear(); S.view = []; S.backlog = true; pending = [];
    });
    es.onmessage = (m) => {
      const ev = JSON.parse(m.data);
      if (S.backlog) pending.push(ev); else ingest(ev);
    };
    es.addEventListener("live", () => {
      for (const e of pending) ingest(e);
      pending = [];
      S.backlog = false;
      rebuildView(null);
      // with history: replay the most recent connection from its start
      let k = 0;
      for (let j = S.view.length - 1; j >= 0; j--) if (S.view[j].type === "open") { k = j; break; }
      S.clock = S.view.length ? S.view[k].start : 0;
      S.introAt = S.clock;
      if (S.info && S.info.mode !== "replay") { st.textContent = "live"; st.className = "live"; }
    });
    es.onerror = () => { st.textContent = "disconnected"; st.className = "off"; };
  }

  function wire() {
    $("play").onclick = () => setPlaying(!S.playing);
    $("prev").onclick = () => step(-1);
    $("next").onclick = () => step(1);
    $("latest").onclick = () => { jump(S.view.length - 1); setPlaying(true); };
    $("speed").onchange = (e) => { S.speed = parseFloat(e.target.value); };
    $("conn").onchange = (e) => {
      const cur = S.view[currentIndex(S.clock)];
      S.filter = e.target.value;
      rebuildView(cur && (S.filter === "all" || String(cur.conn) === S.filter) ? cur.id : null);
      D.built = false;
    };
    $("file").onchange = async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      const txt = await f.text();
      const list = txt.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
      loadEvents(list, "replay");
      $("status").textContent = "file: " + f.name; $("status").className = "";
    };
    $("scrub").onclick = (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      const n = S.view.length;
      if (!n) return;
      jump(Math.round(((e.clientX - r.left) / r.width) * (n - 1)));
      setPlaying(false);
    };
    window.addEventListener("keydown", (e) => {
      if (e.target.tagName === "SELECT" || e.target.tagName === "INPUT") return;
      if (e.key === " ") { setPlaying(!S.playing); e.preventDefault(); }
      else if (e.key === "ArrowLeft") step(-1);
      else if (e.key === "ArrowRight") step(1);
      else if (e.key === "End") { jump(S.view.length - 1); setPlaying(true); }
      else if (e.key === "Home") { jump(0); }
    });
    window.addEventListener("resize", () => { layout(); });
  }

  // ------------------------------------------------------------ video mode
  // PQ.video({events, conn, segments:[{type:"step",id,start,dur}|{type:"overlay",...}],
  //           captions:[{start,end,text}], portrait})
  function overlayNode(seg) {
    const o = el("div", { style: "max-width:78%;text-align:center" });
    const parts = [];
    const push = (n) => { parts.push(n); o.appendChild(n); return n; };
    const d = seg.data || {};
    if (d.kicker) push(el("div", { text: d.kicker, style: `font:700 22px var(--mono);color:${C.cy};letter-spacing:3px;margin-bottom:22px` }));
    if (d.title) push(el("div", { text: d.title, style: "font-size:76px;font-weight:900;line-height:1.05;margin-bottom:22px" }));
    if (d.subtitle) push(el("div", { text: d.subtitle, style: `font-size:30px;color:#DCE2FA;line-height:1.4;margin-bottom:30px` }));
    if (d.chips) {
      const row = push(el("div", { style: "display:flex;gap:14px;justify-content:center;flex-wrap:wrap;margin-top:8px" }));
      for (const [txt, col] of d.chips) row.appendChild(el("span", { text: txt, style: `font:700 24px var(--mono);color:${C[col] || col};border:2px solid ${C[col] || col};border-radius:10px;padding:8px 16px` }));
    }
    if (d.rows) {
      const box = push(el("div", { class: "bars", style: "text-align:left;width:min(1100px,90vw);margin:10px auto 0" }));
      const max = Math.max(...d.rows.map((r) => r.bytes));
      for (const r of d.rows) {
        const row = el("div", { class: "row", style: "margin-bottom:16px" });
        row.appendChild(el("div", { class: "lbl", style: "font-size:22px;color:#DCE2FA" }, el("span", { text: r.label }), el("span", { text: fmtB(r.bytes) })));
        const tr = el("div", { class: "track", style: "height:26px" });
        const f = el("div", { class: "fill", style: `background:${r.ghost ? "transparent" : BAR[r.kind] || r.kind};${r.ghost ? `outline:2px dashed ${C.dim};outline-offset:-2px` : ""}` });
        f.dataset.w = String(Math.max(0.3, (100 * r.bytes) / max));
        tr.appendChild(f); row.appendChild(tr); box.appendChild(row);
      }
    }
    if (d.note) push(el("div", { text: d.note, style: `font-size:22px;color:${C.dim};margin-top:26px;line-height:1.45` }));
    if (d.links) {
      const box = push(el("div", { style: "margin-top:30px;display:flex;flex-direction:column;gap:14px;align-items:center" }));
      for (const l of d.links) box.appendChild(el("div", { text: l, style: `font:700 30px var(--mono);color:${C.cy};background:rgba(57,229,255,.08);border:2px solid ${C.cy};border-radius:12px;padding:10px 22px` }));
    }
    return { node: o, parts };
  }

  function renderVideo(t) {
    const V = S.video;
    S.clock = t;
    render(t);
    // overlay
    const ov = $("overlay");
    const seg = V.segments.find((s) => s.type === "overlay" && t >= s.start && t < s.start + s.dur);
    if (seg) {
      if (S.overlayKey !== seg) {
        ov.textContent = "";
        const { node, parts } = overlayNode(seg);
        ov.appendChild(node);
        S.overlayParts = parts;
        S.overlayKey = seg;
      }
      ov.style.display = "flex";
      const dt = t - seg.start, rem = seg.start + seg.dur - t;
      const fin = seg.fadeIn === false ? 1 : eo(dt / 0.5), fout = seg.fadeOut === false ? 1 : eo(rem / 0.5);
      ov.style.opacity = String(Math.min(fin, fout));
      S.overlayParts.forEach((n, k) => {
        const p = eo((dt - 0.2 - k * 0.25) / 0.5);
        n.style.opacity = String(p);
        n.style.transform = `translateY(${(1 - p) * 24}px)`;
      });
      for (const f of ov.querySelectorAll(".fill")) {
        f.style.width = (parseFloat(f.dataset.w) * eio((dt - 0.8) / 1.4)).toFixed(2) + "%";
      }
    } else {
      ov.style.display = "none";
      S.overlayKey = null;
    }
    // caption
    const cap = $("caption");
    const c = (V.captions || []).find((x) => t >= x.start && t < x.end);
    if (c) { cap.style.display = "block"; if (cap.textContent !== c.text) cap.textContent = c.text; }
    else cap.style.display = "none";
  }

  window.PQ = {
    video(opts) {
      document.body.classList.add("video");
      if (opts.portrait) document.body.classList.add("portrait");
      S.mode = "video";
      S.backlog = true;
      for (const e of opts.events) ingest(e);
      S.backlog = false;
      S.filter = opts.conn != null ? String(opts.conn) : "all";
      S.view = [];
      const segs = opts.segments.filter((s) => s.type === "step");
      for (const sg of segs) {
        const st = S.byId.get(sg.id);
        if (!st) throw new Error("unknown step " + sg.id);
        st.start = sg.start; st.dwell = sg.dur;
        S.view.push(st);
      }
      S.view.sort((a, b) => a.start - b.start);
      S.video = opts;
      S.introAt = opts.introAt || 0;
      $("sub").textContent = opts.subtitle || "TLS 1.3 with CNSA 2.0 post-quantum crypto, explained record by record";
      layout();
      S.ver++;
      return { steps: S.view.length };
    },
    renderAt(t) { renderVideo(t); return true; },
    steps() { return S.steps.map((s) => ({ id: s.id, type: s.type, conn: s.conn, title: s.ev.title || null })); },
    state() { return { mode: S.mode, steps: S.steps.length, view: S.view.length, cur: S.cur, clock: S.clock }; },
  };

  // ------------------------------------------------------------------ boot
  const params = new URLSearchParams(location.search);
  layout();
  wire();
  if (params.has("video")) {
    S.mode = "video";
    window.PQ_READY = true;
    return;
  }
  if (location.protocol === "file:") {
    $("status").textContent = "open a trace file";
    $("save").style.display = "none";
  } else {
    connectLive();
  }
  requestAnimationFrame(frame);
})();
