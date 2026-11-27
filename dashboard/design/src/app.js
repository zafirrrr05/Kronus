/* Mockup playback. DATA is genuine recorded server output (see make_mockup.py).
   The real app receives the same messages over SSE. */
(function () {
  const D = window.DATA, $ = (id) => document.getElementById(id);
  const el = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstChild; };
  const esc = (s) => String(s).replace(/[&<>"]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[m]));
  const pct = (v, d = 1) => v === null || v === undefined ? "–" : (v * 100).toFixed(d) + "%";
  const num = (v) => v.toLocaleString("en-US");
  const f3 = (v) => v === null || v === undefined ? "–" : v.toFixed(3);
  const q = new URLSearchParams(location.search);
  const SPEED = 20;
  let paused = q.has("pause"), rate = 1, T = Number(q.get("t") || 0), BT = Number(q.get("bt") || q.get("t") || 0);
  let screen = q.get("screen") || "live";
  if (q.get("theme")) document.documentElement.dataset.theme = q.get("theme");

  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue("--" + n).trim();
  const gtheme = () => ({ graph: css("graph"), line: css("line-strong"), ink: css("ink"), ink2: css("ink-2") });
  const htheme = () => ({ line: css("line-strong"), ink: css("ink"), ink2: css("ink-2"), benign: css("truth-benign"), attack: css("truth-attack"), font: css("font") });

  /* ---------------- live timeline ---------------- */
  const timeline = [];
  (function () {
    let t = 0, end = 0;
    for (const m of D.live) {
      if (m.type === "tick" && m.data.processed < m.data.total) t = m.data.processed / SPEED;
      else if (m.type === "tick" && !end) { t = m.data.total / SPEED; end = t; }
      else if (m.type === "decoy") t = end + 4;
      else if (m.type === "correction") t = end + 9;
      timeline.push({ at: end && m.type === "tick" ? Math.max(t, end) : t, m });
    }
  })();
  const chapters = D.live.filter((m) => m.type === "chapter").map((m) => m.data);
  const started = D.live.find((m) => m.type === "run_started").data;
  const SIZES = { calm: 200, flood: 250, scan: 400, calm2: 200, flood2: 250, mixed: 300, lull: 100 };

  let stage, S, cursor = 0;
  function resetLive() {
    cursor = 0; S = { tick: null, chapter: null, window: null, detail: null, corrected: new Set(), blocksSeen: 0 };
    stage && stage.reset(); renderLive(true);
  }
  function apply(item) {
    const { m, at } = item;
    if (m.type === "tick") {
      S.tick = m.data;
      m.data.flows.forEach((f, k) => stage.addFlow(f, at - (m.data.flows.length - k) / SPEED));
      stage.setActions(m.data.actions);
      if (!S.detail && m.data.flows.some((f) => f.action === "block")) S.detail = D.verdicts.blocked_flood;
    } else if (m.type === "chapter") {
      S.chapter = m.data;
      if (m.data.id === "flood2") S.detail = D.verdicts.blocked_flood;
    } else if (m.type === "window") {
      S.window = m.data; stage.addWindow(m.data, at);
      if (m.data.chapter_id === "scan" && m.data.label === "port_scan") S.detail = D.verdicts.port_scan_window;
    } else if (m.type === "decoy") { stage.addDecoy(m.data, at); S.decoy = m.data; }
    else if (m.type === "correction") S.corrected.add(m.data.target_ip);
  }
  function advance() {
    let changed = false, win = false;
    while (cursor < timeline.length && timeline[cursor].at <= T) { win ||= timeline[cursor].m.type === "window"; apply(timeline[cursor++]); changed = true; }
    if (changed) renderLive(win);
  }

  function scoreBlock(name, color, t, unit, extra) {
    if (!t) return "";
    const cell = (label, v, ok) => `<div class="${v ? (ok ? "ok" : "bad") : ""}"><b>${num(v)}</b><small>${label}</small></div>`;
    return `<div class="score"><div class="scorename"><span class="lanetag" style="--c:${color}">${name}</span><span class="muted">${unit}${extra}</span></div>
      <div class="cm" title="Confusion matrix">${cell("hit", t.tp, true)}${cell("missed", t.fn, false)}${cell("false alarm", t.fp, false)}${cell("quiet", t.tn, true)}</div>
      <div class="metrics"><div><b>${pct(t.precision)}</b><small>precision</small></div><div><b>${pct(t.recall)}</b><small>recall</small></div><div><b>${pct(t.f1)}</b><small>F1</small></div></div></div>`;
  }
  const OUT = { block: ["Blocked", "block"], throttled: ["Throttled", "throttle"], allowlist_exempt: ["Exempt", "exempt"] };
  const outcome = (d) => OUT[d.action] || (d.reason_codes[0] === "gray_zone" ? ["Held for review", "review"] : ["Logged only", "logged"]);
  const TECH = { T1498: "Network denial of service", T1046: "Network service discovery" };
  const FEATURE = { event_rate: "Flows per second", byte_rate: "Bytes per second", dest_port_entropy: "Port variety", unique_dest_count: "Distinct destinations", avg_duration_ms: "Average duration", same_dest_ratio: "Same-destination share" };

  function inspector() {
    const d = S.detail, box = $("inspector");
    if (!d) { box.innerHTML = `<h2>Verdict</h2><p class="soft">The first blocked flow opens here. Click any flow or block to pin it.</p>`; return; }
    const lane = d.tier === "bouncer" ? ["Fast lane verdict", "var(--fast)"] : ["Graph lane verdict", "var(--graph)"];
    const [word, col] = outcome(d.decision);
    let why = "";
    if (d.contributions) {
      const max = Math.max(...Object.values(d.contributions).map(Math.abs));
      why = `<h3>What pushed the score</h3><div class="shap">${Object.entries(d.contributions).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).map(([k, v]) =>
        `<span>${FEATURE[k]} <span class="muted">${+d.features[k].toFixed(2)}</span></span><span class="axis"><i class="${v >= 0 ? "pos" : "neg"}" style="width:${Math.abs(v) / max * 50}%"></i></span><span>${v >= 0 ? "+" : ""}${v.toFixed(2)}</span>`).join("")}</div>
        <p class="narrative" style="display:block">Right of centre pushes toward flood, left toward normal (XGBoost SHAP, log-odds).</p>`;
    } else why = `<p class="soft">The graph model judges the whole window at once, so there are no per-feature bars. The window is drawn below.</p>`;
    box.innerHTML = `<div class="who"><span class="lanetag" style="--c:${lane[1]}">${lane[0]}</span><span class="muted">latest example</span></div>
      <div class="mono">${esc(d.target_ip)}</div>
      <div class="verdictline"><span class="bignum">${pct(d.confidence)}</span><h2>${esc(d.label.replace("_", " "))}</h2><span class="chip" style="--c:var(--${col})">${word}</span></div>
      <div class="meter" style="--c:var(--${col})"><i style="width:${d.confidence * 100}%"></i><em style="left:50%" data-label="review 0.50"></em><em style="left:85%" data-label="block 0.85"></em></div>
      ${why}${d.attck_id ? `<div><b>MITRE ATT&amp;CK ${d.attck_id}</b> <span class="soft">${TECH[d.attck_id] || ""}</span></div>` : ""}
      <p class="narrative">${esc(d.narrative.replace(/^Window [\w-]+: /, "").replace(/^./, (m) => m.toUpperCase()))} <span class="muted">(offline template, no LLM call)</span></p>`;
  }

  function renderLive(newWindow) {
    const t = S.tick;
    $("run-name").textContent = `${started.dataset.name}, ${started.profile.label.toLowerCase()}`;
    const processed = t ? t.processed : 0;
    let before = 0;
    $("track").innerHTML = chapters.map((c) => {
      const n = SIZES[c.id], fill = Math.max(0, Math.min(1, (processed - before) / n)); before += n;
      return `<div class="seg ${S.chapter && S.chapter.id === c.id ? "on" : ""}" style="flex:${n}"><div class="bar"><i style="width:${fill * 100}%"></i></div><span>${c.title}</span></div>`;
    }).join("");
    $("ch-title").textContent = S.chapter ? S.chapter.title : "Ready";
    $("ch-caption").textContent = S.chapter ? S.chapter.caption : "";
    inspector();
    if (!t) { $("scores").innerHTML = ""; $("blocks").innerHTML = ""; $("blocklist").innerHTML = ""; $("log-count").textContent = ""; $("br-text").textContent = ""; $("breaker").innerHTML = ""; $("speed").innerHTML = ""; drawGraph(); return; }
    $("scores").innerHTML = scoreBlock("Fast lane", "var(--fast)", t.bouncer, "flows", "") + scoreBlock("Graph lane", "var(--graph)", t.detective, "windows", `, ${t.windows_mixed} mixed or other not scored`);
    $("log-count").textContent = `${num(t.log_entries)} entries`;
    $("blocks").innerHTML = t.log_tail.slice(-8).map((r) => `<div class="block" title="${r.entry_hash}">${r.entry_hash.slice(0, 8)}<small>${r.entry_type.replace("_", " ")}</small></div>`).join("");
    $("br-text").textContent = `${t.breaker.used} of ${t.breaker.limit} blocks in 60 s`;
    $("breaker").innerHTML = Array.from({ length: t.breaker.limit }, (_, k) => `<i class="${k < t.breaker.used ? "on" : ""}"></i>`).join("");
    $("blocklist").innerHTML = t.blocks.length ? [...t.blocks].reverse().slice(0, 5).map((b) => {
      const m = Math.floor(b.ttl_remaining_s / 60), s = String(Math.floor(b.ttl_remaining_s % 60)).padStart(2, "0");
      return `<li class="${b.reversed ? "released" : ""}"><span class="mono">${b.target_ip}</span><span class="ttl"><i style="width:${b.ttl_remaining_s / 9}%"></i></span><span>${m}:${s}</span><button class="btn">${b.reversed ? "Released" : "Release"}</button></li>`;
    }).join("") : `<li class="muted">Nothing blocked yet</li>`;
    const LAT = { ingest_to_block: "Flow in to block", decoy_to_block: "Honeypot to block", bouncer_infer: "Fast model alone", detective_infer: "Graph model alone", policy_decide: "Policy decision" };
    $("speed").innerHTML = ["ingest_to_block", "decoy_to_block", "policy_decide", "bouncer_infer", "detective_infer"].map((n) => {
      const s = t.latency.find((x) => x.name === n), v = s.p95_ms, target = s.target_ms;
      const val = v === null ? "–" : `${v < 10 ? v.toFixed(1) : v.toFixed(0)} ms`;
      return `<div class="lat"><span>${LAT[n]}</span><b>${val}${target ? ` <span class="muted">of ${target}</span>` : ""}</b>${target ? `<span class="bar"><i class="${v > target ? "over" : ""}" style="width:${v === null ? 0 : Math.min(100, v / (target * 1.25) * 100)}%"></i><em style="left:80%"></em></span>` : ""}</div>`;
    }).join("") + `<p class="muted" style="font-size:var(--t-1)">Replaying ${SPEED} flows/s. The README's 3,000 to 5,000 events/s target is not what this single-process demo does.</p>`;
    if (newWindow) drawGraph();
  }
  function drawGraph() {
    const w = S.window; window.KronusGraph.draw($("graph"), w, gtheme());
    if (!w) { $("g-meta").textContent = ""; $("g-side").innerHTML = `<span class="soft">The first window closes after 2 s of traffic.</span>`; return; }
    $("g-meta").textContent = `#${w.index + 1}: ${w.nodes.length} hosts, ${w.edges.length} links`;
    const hub = window.KronusGraph.topFanOut(w.edges);
    const truth = { benign: "all normal", port_scan: "all port scan", mixed: "mixed traffic, not scored", other: "an attack type the graph model was not taught, not scored" }[w.truth];
    $("g-side").innerHTML = `<div class="probs">${Object.entries(w.probs).map(([k, v]) => `<span>${k.replace("_", " ")}</span><span class="p"><i style="width:${v * 100}%"></i></span><b>${pct(v)}</b>`).join("")}</div>
      <div>Labels in this window: <b>${truth}</b></div>
      ${hub && hub.count >= 5 ? `<div><span class="mono">${hub.id}</span> contacts <b>${hub.count}</b> hosts <span class="muted">(graph count, highlighted)</span></div>` : `<div class="soft">No host contacts more than a few others.</div>`}
      ${!w.evidence.discriminative && w.evidence.tied_edges > w.evidence.k ? `<div class="warn">Model attention is tied across ${w.evidence.tied_edges} of ${w.edges.length} links, so it cannot say which ones mattered.</div>` : ""}`;
  }

  /* ---------------- benchmark ---------------- */
  const benchTicks = D.bench.filter((m) => m.type === "bench_tick"), benchDone = Object.fromEntries(D.bench.filter((m) => m.type === "bench_done").map((m) => [m.data.lane, m.data]));
  const LANES = [["bouncer", "Fast lane", "XGBoost with temperature scaling", "var(--fast)", "flows"], ["detective", "Graph lane", "3-layer graph attention network", "var(--graph)", "windows"]];
  let bcursor = 0, B;
  function resetBench() {
    bcursor = 0; B = {};
    $("lanes").innerHTML = LANES.map(([id, n, sub, c]) => `<div class="lane"><div class="title" style="--c:${c}"><div><h2>${n}</h2><span class="soft">${sub}</span></div><div><b id="n-${id}" style="font-size:var(--t3)">0</b> <span class="muted" id="of-${id}"></span></div></div>
      <div class="hist"><canvas id="h-${id}" role="img" aria-label="Distribution of scores"></canvas></div><div class="result" id="r-${id}"></div><div class="parity" id="p-${id}" style="--c:var(--line-strong)"></div></div>`).join("");
    for (const [id] of LANES) B[id] = { h: window.KronusHist.empty(), tick: null };
    renderBench();
  }
  function renderBench() {
    for (const [id, , , , unit] of LANES) {
      const s = B[id], t = s.tick ? s.tick.tally : null, done = s.tick && s.tick.revealed === s.tick.total ? benchDone[id] : null;
      $(`n-${id}`).textContent = num(s.tick ? s.tick.revealed : 0); $(`of-${id}`).textContent = s.tick ? `of ${num(s.tick.total)} ${unit}` : unit;
      window.KronusHist.draw($(`h-${id}`), s.h, htheme());
      const c = (l, v, ok) => `<div class="${v ? (ok ? "ok" : "bad") : ""}"><b>${num(v)}</b><small>${l}</small></div>`;
      const z = t || { tp: 0, fp: 0, tn: 0, fn: 0 };
      const h = done ? done.headline : null;
      const m = h || t || {};
      $(`r-${id}`).innerHTML = `<div class="cm">${c("attacks caught", z.tp, true)}${c("attacks missed", z.fn, false)}${c("false alarms", z.fp, false)}${c("normal, quiet", z.tn, true)}</div>
        <div class="metrics">${["precision", "recall", "f1", "accuracy"].map((k) => `<div><b>${f3(m[k])}</b><small>${k === "f1" ? "F1" : k}${id === "detective" && done && k !== "accuracy" ? " (macro)" : ""}</small></div>`).join("")}</div>`;
      const p = $(`p-${id}`);
      if (done && done.parity === "match") { p.style.setProperty("--c", "var(--good)"); p.innerHTML = `<b>✓ Matches the committed result</b><span>${esc(done.parity_note)} Committed F1 ${f3(done.committed.f1)}.</span>`; }
      else if (done) { p.style.setProperty("--c", "var(--review)"); p.innerHTML = `<b>Differs</b><span>${esc(done.parity_note)}</span>`; }
      else p.innerHTML = `<span>The comparison with results/experiments appears when every item has been scored.</span>`;
    }
  }
  function advanceBench() {
    const upto = Math.floor(BT * 10) * 2; let ch = false;
    while (bcursor < Math.min(upto, benchTicks.length)) {
      const d = benchTicks[bcursor++].data; B[d.lane].tick = d; window.KronusHist.add(B[d.lane].h, d.items); ch = true;
    }
    if (ch) renderBench();
  }

  /* ---------------- evidence, setup, drawer ---------------- */
  function evidence() {
    const HOST = { real: "Real addresses", reconstructed: "Hosts rebuilt", reconstructed_label_informed: "Hosts rebuilt using labels" };
    const lo = 0.3, x = (v) => `calc((100% - 56px) * ${(v - lo) / (1 - lo)})`;
    const cell = (r, lane) => {
      const l = r[lane];
      if (l.status === "skipped") return `<div class="skip">Not trained on this dataset</div>`;
      const cls = l.status === "below_slo" ? "below" : l.status === "not_reportable" ? "nr" : "";
      const note = l.status === "below_slo" ? "below target" : l.status === "not_reportable" ? "not a valid detection result" : "";
      return `<div class="axis01" title="${esc(l.note || "")}"><span class="slo" style="left:${x(D.evidence.slo_f1)}"></span><span class="dot ${cls}" style="left:${x(l.f1)};--c:var(--${lane === "bouncer" ? "fast" : "graph"})"></span>${note ? `<span class="flag" style="left:${l.status === "not_reportable" ? "55%" : x(l.f1)}">${note}</span>` : ""}<span class="val">${l.status === "not_reportable" ? "n/a" : l.f1.toFixed(3)}</span></div>`;
    };
    $("dotplot").innerHTML = `<div class="row head"><span>Dataset</span><span>Addresses</span><span style="color:var(--fast)">Fast lane F1 (axis 0.3 to 1)</span><span style="color:var(--graph)">Graph lane F1</span></div>` +
      D.evidence.rows.map((r) => `<div class="row"><div class="name"><b>${r.id}. ${esc(r.name)}</b></div><div class="host ${r.hosts === "reconstructed_label_informed" ? "warnhost" : ""}">${HOST[r.hosts]}</div>${cell(r, "bouncer")}${cell(r, "detective")}</div>`).join("");
  }
  function setup() {
    const colors = { normal: "var(--truth-benign)", dos: "var(--truth-attack)", probe: "var(--review)", r2l: "var(--logged)", u2r: "var(--ink-2)" };
    const names = { normal: "normal", dos: "denial of service", probe: "probe", r2l: "remote access", u2r: "privilege escalation" };
    $("datasets").innerHTML = D.catalog.datasets.map((d) => `<div class="choice" aria-checked="true"><b>${esc(d.name)}</b><span>${num(d.rows)} flows</span>
      <div class="cats">${Object.entries(d.categories).map(([k, n]) => `<i style="flex:${n};background:${colors[k]}"></i>`).join("")}</div>
      <div class="legend">${Object.entries(d.categories).map(([k, n]) => `<span style="--c:${colors[k]}">${names[k] || k} ${num(n)}</span>`).join("")}</div></div>`).join("");
    $("modes").innerHTML = `<div class="choice" role="radio" aria-checked="false"><b>Reproduce the benchmark</b><span>Score the whole file and compare with the committed result. About 20 seconds.</span></div><div style="height:8px"></div>
      <div class="choice" role="radio" aria-checked="true"><b>Live defense</b><span>Replay flows through the whole system: both models, honeypot, policy, logbook. About 90 seconds at 20 flows per second.</span></div>
      <div style="height:8px"></div><label class="soft"><input type="radio" checked name="o"> Guided story in chapters</label> &nbsp; <label class="soft"><input type="radio" name="o"> Rows in file order</label>`;
    $("profiles").innerHTML = D.catalog.profiles.map((p) => `<div class="choice" aria-checked="true"><b>${esc(p.label)}</b><span>Trained on ${esc(p.trained_on)}. Both lanes.</span></div>`).join("");
    $("caveats").innerHTML = started.caveats.map((c) => `<p style="margin-bottom:8px">${esc(c)}</p>`).join("");
    const LABEL = { python_packages: "Python packages", opa: "Policy engine (OPA)", bouncer_model: "Fast lane model", detective_model: "Graph lane model", nsl_kdd_test: "NSL-KDD test file", nsl_kdd_train: "NSL-KDD training file", web_build: "Front end build" };
    $("checks").innerHTML = D.health.checks.filter((c) => c.id !== "web_build").map((c) => `<li><span class="${c.ok ? "ok" : "no"}">${c.ok ? "✓" : "✕"}</span><span>${LABEL[c.id] || c.id}<code>${esc(c.detail)}</code></span></li>`).join("");
  }
  function drawer() {
    const d = D.live.find((m) => m.type === "decoy").data;
    $("term").innerHTML = `<span class="out">connection from ${d.source_ip}</span>\n<span class="out">login</span> ${esc(d.credentials.join(", "))}\n${d.commands.map((c) => `$ ${esc(c)}`).join("\n")}\n\n<span class="out">verdict: honeypot interaction, confidence 100%\npolicy: ${outcome(d.decision)[0].toLowerCase()} in ${d.latency_ms.toFixed(0)} ms</span>`;
  }
  function toast(text) { const t = el(`<div class="toast" role="status">${esc(text)}</div>`); document.body.appendChild(t); setTimeout(() => t.remove(), 3500); }

  /* ---------------- wiring ---------------- */
  function show(name) {
    screen = name;
    document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("on", s.id === name));
    document.querySelectorAll("nav button").forEach((b) => b.setAttribute("aria-current", b.dataset.screen === name ? "page" : "false"));
    if (name === "live" && stage && S) { stage.resize(); drawGraph(); stage.draw(T); }
    if (name === "bench" && B) renderBench();
  }
  function seek(to) { resetLive(); T = to; while (cursor < timeline.length && timeline[cursor].at <= T) apply(timeline[cursor++]); renderLive(true); stage.draw(T); }
  document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.screen)));
  $("b-pause").onclick = () => { paused = !paused; $("b-pause").textContent = paused ? "Resume" : "Pause"; };
  $("b-step").onclick = () => { paused = true; $("b-pause").textContent = "Resume"; T += 1 / SPEED; };
  $("b-speed").onchange = (e) => { rate = Number(e.target.value); };
  $("b-theme").onclick = () => { const r = document.documentElement; r.dataset.theme = r.dataset.theme === "projector" ? "" : "projector"; stage.readTheme(); drawGraph(); renderBench(); stage.draw(T); };
  $("b-honey").onclick = () => $("drawer").classList.toggle("open");
  $("b-close").onclick = () => $("drawer").classList.remove("open");
  $("b-sim").onclick = () => { const d = D.live.find((m) => m.type === "decoy").data; stage.addDecoy(d, T); $("drawer").classList.remove("open"); show("live"); };
  $("b-start").onclick = () => { seek(0); show("live"); };
  $("b-rebench").onclick = () => { BT = 0; resetBench(); };
  $("b-verify").onclick = () => toast(`Chain intact: ${num(D.verify.entries)} entries checked in ${D.verify.took_ms.toFixed(0)} ms`);
  $("b-tamper").onclick = () => { const x = D.tamper; const b = $("blocks").children[1]; b && b.classList.add("broken"); toast(`Edited ${x.field} of entry ${x.entry_index} in a copy (${x.before} → ${x.after}). Verification fails at entry ${x.broken_at_index}. The real log is untouched.`); };
  addEventListener("keydown", (e) => {
    if (e.target.tagName === "SELECT" || e.target.tagName === "INPUT") return;
    if (e.code === "Space") { e.preventDefault(); $("b-pause").click(); }
    if (e.key === "ArrowRight") $("b-step").click();
    if (e.key.toLowerCase() === "p") $("b-theme").click();
    if (e.key.toLowerCase() === "h") $("b-honey").click();
    if (e.key === "Escape") $("drawer").classList.remove("open");
  });
  addEventListener("resize", () => { stage.resize(); drawGraph(); renderBench(); stage.draw(T); });

  document.fonts.ready.then(() => {
    show(screen);
    stage = new window.KronusStage.Stage($("stage"));
    resetBench(); evidence(); setup(); drawer(); seek(T); show(screen);
    if (q.has("drawer")) $("drawer").classList.add("open");
    if (screen === "bench") advanceBench();
    let last = performance.now();
    (function frame(now) {
      const dt = Math.min(0.1, (now - last) / 1000); last = now;
      if (!paused) { if (screen === "live") T += dt * rate; if (screen === "bench") BT += dt; }
      if (screen === "live") { advance(); stage.draw(T); }
      if (screen === "bench") advanceBench();
      requestAnimationFrame(frame);
    })(last);
    window.__ready = true;
  });
})();
