/* Window graph: a deterministic cluster layout (no force simulation, no
   jitter). Connected components are packed on a spiral, biggest first; the hub
   of each component sits in the middle with its neighbours on rings. */
(function () {
  function components(nodes, edges) {
    const parent = new Map(nodes.map((n) => [n.id, n.id]));
    const find = (a) => { while (parent.get(a) !== a) { parent.set(a, parent.get(parent.get(a))); a = parent.get(a); } return a; };
    for (const e of edges) parent.set(find(e.src), find(e.dst));
    const degree = new Map(nodes.map((n) => [n.id, 0]));
    for (const e of edges) { degree.set(e.src, degree.get(e.src) + 1); degree.set(e.dst, degree.get(e.dst) + 1); }
    const groups = new Map();
    for (const n of nodes) { const r = find(n.id); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(n.id); }
    return [...groups.values()].map((ids) => ids.sort((a, b) => degree.get(b) - degree.get(a) || a.localeCompare(b)))
      .sort((a, b) => b.length - a.length || a[0].localeCompare(b[0]));
  }
  function localLayout(ids) {
    const pos = new Map([[ids[0], [0, 0]]]);
    if (ids.length === 2) return { pos: new Map([[ids[0], [-5, 0]], [ids[1], [5, 0]]]), r: 9 };
    let ring = 1, i = 1, r = 0;
    while (i < ids.length) {
      const radius = ring * 13, cap = Math.floor((2 * Math.PI * radius) / 8.5), n = Math.min(cap, ids.length - i);
      for (let k = 0; k < n; k++) { const a = (2 * Math.PI * k) / n + ring * 0.4; pos.set(ids[i++], [radius * Math.cos(a), radius * Math.sin(a)]); }
      r = radius; ring += 1;
    }
    return { pos, r: r + 7 };
  }
  function layout(nodes, edges, aspect) {
    const placed = [], out = new Map();
    for (const ids of components(nodes, edges)) {
      const l = localLayout(ids);
      let x = 0, y = 0;
      for (let s = 0; s < 20000; s++) {
        const a = s * 0.35, d = s * 0.22;
        x = d * Math.cos(a) * aspect; y = d * Math.sin(a);
        if (placed.every((q) => (q.x - x) ** 2 + (q.y - y) ** 2 >= (q.r + l.r) ** 2)) break;
      }
      placed.push({ x, y, r: l.r });
      for (const [id, [dx, dy]] of l.pos) out.set(id, [x + dx, y + dy]);
    }
    return out;
  }
  /** The source with the most distinct destinations: a plain graph statistic. */
  function topFanOut(edges) {
    const n = new Map(); for (const e of edges) n.set(e.src, (n.get(e.src) || 0) + 1);
    let best = null; for (const [id, k] of n) if (!best || k > best.count || (k === best.count && id < best.id)) best = { id, count: k };
    return best;
  }
  function draw(canvas, win, theme) {
    const dpr = window.devicePixelRatio || 1, r = canvas.getBoundingClientRect(), g = canvas.getContext("2d");
    canvas.width = r.width * dpr; canvas.height = r.height * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (!win || !r.width) return;
    const pos = layout(win.nodes, win.edges, r.width / r.height);
    const xs = [...pos.values()].map((p) => p[0]), ys = [...pos.values()].map((p) => p[1]);
    const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
    const k = Math.min((r.width - 12) / (x1 - x0 || 1), (r.height - 12) / (y1 - y0 || 1), 3.2);
    const at = (id) => { const p = pos.get(id); return [r.width / 2 + (p[0] - (x0 + x1) / 2) * k, r.height / 2 + (p[1] - (y0 + y1) / 2) * k]; };
    const hub = topFanOut(win.edges), showHub = hub && hub.count >= 5;
    for (const e of win.edges) {
      const strong = (showHub && e.src === hub.id) || (win.evidence.discriminative && e.in_pipeline_evidence);
      const [ax, ay] = at(e.src), [bx, by] = at(e.dst);
      g.strokeStyle = strong ? theme.graph : theme.line; g.globalAlpha = strong ? 0.75 : 1; g.lineWidth = strong ? 1.4 : 1.2;
      g.beginPath(); g.moveTo(ax, ay); g.lineTo(bx, by); g.stroke();
    }
    g.globalAlpha = 1;
    for (const n of win.nodes) {
      const [x, y] = at(n.id), isHub = showHub && n.id === hub.id;
      g.fillStyle = isHub ? theme.graph : theme.ink2;
      g.beginPath(); g.arc(x, y, isHub ? 7 : Math.max(1.6, Math.min(3, k * 1.6)), 0, 7); g.fill();
      if (isHub) { g.strokeStyle = theme.ink; g.lineWidth = 2; g.stroke(); }
    }
  }
  window.KronusGraph = { components, layout, topFanOut, draw };
})();
