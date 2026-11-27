/* The signature visual: "the policy is the layout".
   A flow's height when it crosses the fast lane IS its calibrated flood
   probability; the policy's thresholds are lines in space; outcomes are rows
   level with the bands that cause them. Port this to web/src/stage/ keeping the
   geometry, timings and drawing order. No randomness: jitter comes from the
   flow index. */
(function () {
  const T_RULER = 0.9, T_GATE = 1.35, T_END = 1.85;   // seconds after birth
  const WIN_LIFE = 2.4, DECOY_LIFE = 2.6, WINDOW_SLOTS = 100;

  const ease = (u) => (u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2);
  const lerp = (a, b, u) => a + (b - a) * u;
  const clamp01 = (u) => Math.max(0, Math.min(1, u));
  const jitter = (i, k) => ((((i + 1) * 2654435761 * k) >>> 0) % 1000) / 1000 - 0.5;
  // Piecewise scale: the decision bands get room. Axis ticks make this visible.
  const yFrac = (p) => p < 0.5 ? p * 0.8 : p < 0.85 ? 0.4 + (p - 0.5) / 0.35 * 0.28 : 0.68 + (p - 0.85) / 0.15 * 0.32;

  const ROWS = [
    { key: "block", name: "Blocked", rule: "p ≥ 0.85", at: 0.93, color: "block" },
    { key: "throttled", name: "Throttled", rule: "block limit reached", at: 0.745, color: "throttle" },
    { key: "review", name: "Held for review", rule: "0.50 to 0.85", at: 0.54, color: "review" },
    { key: "logged", name: "Logged only", rule: "below 0.50", at: 0.2, color: "logged" },
  ];
  const outcomeOf = (action, reason) =>
    action === "block" ? "block" : action === "throttled" ? "throttled" : reason === "gray_zone" ? "review" : "logged";

  class Stage {
    constructor(canvas) {
      this.cv = canvas; this.g = canvas.getContext("2d");
      this.reset(); this.resize(); this.readTheme();
    }
    reset() {
      this.flows = []; this.windows = []; this.decoys = [];
      this.totals = { block: 0, throttled: 0, review: 0, logged: 0 };
      this.recent = []; this.seen = 0; this.windowed = 0; this.lastWindow = null; this.flashAt = -9;
    }
    readTheme() {
      const s = getComputedStyle(document.documentElement);
      const v = (n) => s.getPropertyValue("--" + n).trim();
      this.c = {};
      ["ink", "ink-2", "ink-3", "line", "line-strong", "surface", "raised", "fast", "graph", "decoy", "block", "throttle", "review", "logged"]
        .forEach((n) => { this.c[n] = v(n); });
      this.font = v("font"); this.mono = v("mono");
    }
    resize() {
      const dpr = window.devicePixelRatio || 1, r = this.cv.getBoundingClientRect();
      this.W = r.width; this.H = r.height;
      this.cv.width = Math.round(r.width * dpr); this.cv.height = Math.round(r.height * dpr);
      this.g.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    geo() {
      const W = this.W, H = this.H, top = 52, bottom = H * 0.68;
      return {
        top, bottom, x0: 18, xR: W * 0.33, xG: W * 0.60, xO: W * 0.665, xEnd: W - 18,
        y: (p) => bottom - yFrac(p) * (bottom - top), fy: (f) => bottom - f * (bottom - top),
        box: { x: W * 0.17, y: H * 0.735, w: W * 0.30, h: H * 0.155 }, yD: H * 0.945,
      };
    }
    addFlow(f, born) {
      this.flows.push({ born, i: f.i, p: f.p_flood, out: outcomeOf(f.action, f.reason), attack: f.category !== "normal" });
      this.recent.push(f.p_flood); if (this.recent.length > 240) this.recent.shift();
      this.seen += 1;
    }
    addWindow(w, born) {
      this.windowed += w.flows; this.flashAt = born; this.lastWindow = w;
      const out = w.decision ? outcomeOf(w.decision.action, w.decision.reason_codes[0]) : "logged";
      this.windows.push({ born, out, label: w.label, confidence: w.confidence });
    }
    addDecoy(d, born) {
      this.decoys.push({ born, out: outcomeOf(d.decision.action, d.decision.reason_codes[0]), ip: d.source_ip });
    }
    setActions(actions) {
      const t = { block: 0, throttled: 0, review: 0, logged: 0 };
      for (const [k, n] of Object.entries(actions)) { const [a, r] = k.split(":"); t[outcomeOf(a, r)] += n; }
      this.totals = t;
    }
    colorOf(out) { return this.c[ROWS.find((r) => r.key === out).color]; }
    text(s, x, y, o = {}) {
      const g = this.g;
      g.font = `${o.weight || 500} ${o.size || 14}px ${o.mono ? this.mono : this.font}`;
      g.fillStyle = o.color || this.c["ink-2"]; g.textAlign = o.align || "left"; g.textBaseline = o.base || "alphabetic";
      g.fillText(s, x, y);
    }
    line(x1, y1, x2, y2, color, width = 1, dash = []) {
      const g = this.g; g.strokeStyle = color; g.lineWidth = width; g.setLineDash(dash);
      g.beginPath(); g.moveTo(x1, y1); g.lineTo(x2, y2); g.stroke(); g.setLineDash([]);
    }
    shape(x, y, r, color, attack, alpha = 1) {
      const g = this.g; g.globalAlpha = alpha; g.fillStyle = color; g.beginPath();
      if (attack) g.rect(x - r, y - r, 2 * r, 2 * r); else g.arc(x, y, r * 1.1, 0, 7);
      g.fill(); g.globalAlpha = 1;
    }
    draw(now) {
      const g = this.g, c = this.c, G = this.geo(), fs = Math.max(12, Math.min(17, this.W / 82));
      g.clearRect(0, 0, this.W, this.H);

      // --- fast lane scaffold -------------------------------------------
      this.text("Fast lane", G.x0, 22, { size: fs + 4, weight: 700, color: c.fast });
      this.text("XGBoost scores every flow. Height is its flood probability.", G.x0, 22 + fs + 5, { size: fs - 1 });
      g.globalAlpha = 0.07; g.fillStyle = c.block; g.fillRect(G.xR, G.y(1), G.xG - G.xR, G.y(0.85) - G.y(1));
      g.fillStyle = c.review; g.fillRect(G.xR, G.y(0.85), G.xG - G.xR, G.y(0.5) - G.y(0.85)); g.globalAlpha = 1;
      for (const t of [0.85, 0.5]) this.line(G.xR, G.y(t), G.xG, G.y(t), c["ink-3"], 1, [5, 5]);
      // distribution of the latest scores, growing leftwards from the ruler
      const bins = new Array(28).fill(0);
      for (const p of this.recent) bins[Math.min(27, Math.floor(yFrac(p) * 28))] += 1;
      const max = Math.max(1, ...bins), bh = (G.bottom - G.top) / 28;
      g.fillStyle = c.fast; g.globalAlpha = 0.28;
      bins.forEach((n, k) => { if (n) { const w = Math.sqrt(n / max) * this.W * 0.07; g.fillRect(G.xR - w, G.bottom - (k + 1) * bh + 1, w, bh - 2); } });
      g.globalAlpha = 1;
      this.line(G.xR, G.top, G.xR, G.bottom, c.fast, 3);
      for (const t of [0, 0.5, 0.85, 1]) {
        this.line(G.xR - 5, G.y(t), G.xR + 5, G.y(t), c.fast, 2);
        this.text(t.toFixed(2), G.xR + 9, G.y(t) + (t === 1 ? 4 : -5), { size: fs - 2, color: c.ink });
      }

      // --- policy gate and outcome rows ---------------------------------
      this.line(G.xG, G.top - 8, G.xG, this.H * 0.97, c.ink, 4);
      this.text("Policy gate", G.xG, 22, { size: fs + 4, weight: 700, color: c.ink, align: "center" });
      this.text("OPA rules decide", G.xG, 22 + fs + 5, { size: fs - 1, align: "center" });
      const inflight = { block: 0, throttled: 0, review: 0, logged: 0 };
      for (const list of [this.flows, this.windows, this.decoys])
        for (const q of list) if (now - q.born < (list === this.flows ? T_END : 1.9)) inflight[q.out] += 1;
      const rowH = Math.min(58, (G.bottom - G.top) * 0.17);
      for (const r of ROWS) {
        const y = G.fy(r.at), col = c[r.color], x = G.xO;
        g.fillStyle = col; g.globalAlpha = 0.13; g.fillRect(x, y - rowH / 2, G.xEnd - x, rowH); g.globalAlpha = 1;
        g.fillStyle = col; g.fillRect(x, y - rowH / 2, 5, rowH);
        this.text(r.name, x + 16, y - 2, { size: fs + 2, weight: 680, color: c.ink });
        this.text(r.rule, x + 16, y + fs + 1, { size: fs - 2 });
        this.text(String(Math.max(0, this.totals[r.key] - inflight[r.key])), G.xEnd - 14, y,
          { size: Math.min(40, rowH * 0.68), weight: 760, color: c.ink, align: "right", base: "middle" });
      }

      // --- graph lane ---------------------------------------------------
      const b = G.box, pending = Math.max(0, this.seen - this.windowed);
      this.text("Graph lane", G.x0, b.y - 8, { size: fs + 4, weight: 700, color: c.graph });
      const flash = clamp01(1 - (now - this.flashAt) / 0.6);
      g.strokeStyle = c.graph; g.lineWidth = 2 + flash * 4; g.strokeRect(b.x, b.y, b.w, b.h);
      const cols = 25, rows = WINDOW_SLOTS / cols, cw = (b.w - 10) / cols, ch = (b.h - 10) / rows;
      for (let k = 0; k < WINDOW_SLOTS; k++) {
        g.fillStyle = k < pending ? c.graph : c.raised;
        g.fillRect(b.x + 5 + (k % cols) * cw + 1, b.y + 5 + Math.floor(k / cols) * ch + 1, cw - 2, ch - 2);
      }
      this.text("2 s window", G.x0, b.y + b.h / 2 - 2, { size: fs - 1 });
      this.text(`${pending} flows`, G.x0, b.y + b.h / 2 + fs + 2, { size: fs + 1, weight: 680, color: c.ink });
      if (this.lastWindow) {
        const w = this.lastWindow;
        this.text(`Last window: ${w.label.replace("_", " ")} ${(w.confidence * 100).toFixed(0)}%`, b.x + b.w, b.y - 8,
          { size: fs, weight: 640, color: c.ink, align: "right" });
      }

      // --- decoy lane ---------------------------------------------------
      this.line(G.x0 + 150, G.yD, G.xG, G.yD, c.decoy, 2, [2, 7]);
      this.text("Honeypot", G.x0, G.yD + 5, { size: fs + 2, weight: 700, color: c.decoy });
      this.text("skips both models, not the policy", G.xG - 12, G.yD - 7, { size: fs - 2, align: "right" });

      // --- particles ----------------------------------------------------
      this.flows = this.flows.filter((q) => now - q.born < T_END);
      for (const q of this.flows) {
        const pos = (t) => {
          const spawn = G.fy(0.42 + jitter(q.i, 3) * 0.3), yr = G.y(q.p) + jitter(q.i, 7) * 7;
          const yo = G.fy(ROWS.find((r) => r.key === q.out).at) + jitter(q.i, 11) * rowH * 0.5;
          if (t < T_RULER) { const u = t / T_RULER; return [lerp(G.x0, G.xR, u), lerp(spawn, yr, ease(u))]; }
          if (t < T_GATE) { const u = (t - T_RULER) / (T_GATE - T_RULER); return [lerp(G.xR, G.xG, u), yr]; }
          const u = clamp01((t - T_GATE) / (T_END - T_GATE)); return [lerp(G.xG, G.xO + 10, u), lerp(yr, yo, ease(u))];
        };
        const age = now - q.born; if (age < 0) continue;
        const col = age < T_GATE ? c.fast : this.colorOf(q.out);
        for (let k = 3; k >= 0; k--) {
          const t = age - k * 0.045; if (t < 0) continue;
          const [x, y] = pos(t); this.shape(x, y, 4.6 - k * 0.7, col, q.attack, k ? 0.35 - k * 0.08 : 1);
        }
        // the same flow is also copied into the graph window
        if (age < 0.7) {
          const u = ease(age / 0.7), tx = b.x + b.w * (0.5 + jitter(q.i, 5) * 0.9), sy = G.fy(0.42 + jitter(q.i, 3) * 0.3);
          this.shape(lerp(G.x0, tx, u), lerp(sy, b.y, u * u), 2.4, c.graph, q.attack, 0.65);
        }
      }
      this.windows = this.windows.filter((q) => now - q.born < WIN_LIFE);
      for (const q of this.windows) this.verdictToken(now - q.born, b.x + b.w, b.y + b.h / 2, q.out, c.graph, G, false);
      this.decoys = this.decoys.filter((q) => now - q.born < DECOY_LIFE);
      for (const q of this.decoys) this.verdictToken(now - q.born, G.x0 + 150, G.yD, q.out, c.decoy, G, true);
    }
    verdictToken(age, x, y, out, color, G, diamond) {
      if (age < 0) return;
      const g = this.g, yo = G.fy(ROWS.find((r) => r.key === out).at);
      let px, py;
      if (age < 1.1) { px = lerp(x, G.xG, ease(age / 1.1)); py = y; }
      else { const u = ease(clamp01((age - 1.1) / 0.8)); px = lerp(G.xG, G.xO + 8, u); py = lerp(y, yo, u); }
      const col = age < 1.1 ? color : this.colorOf(out), r = diamond ? 12 : 10;
      g.save(); g.translate(px, py); if (diamond) g.rotate(Math.PI / 4);
      g.shadowColor = col; g.shadowBlur = 18; g.fillStyle = col; g.fillRect(-r, -r, 2 * r, 2 * r); g.restore();
    }
  }
  window.KronusStage = { Stage, outcomeOf, yFrac, T_END };
})();
