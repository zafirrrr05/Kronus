/* Live score histogram for the benchmark: every scored item lands in a bin.
   Square-root count scale (said on the axis) so small bins stay visible. */
(function () {
  const BINS = 40;
  const empty = () => ({ attack: new Array(BINS).fill(0), benign: new Array(BINS).fill(0) });
  const add = (h, items) => { for (const it of items) h[it.truth ? "attack" : "benign"][Math.min(BINS - 1, Math.floor(it.score * BINS))] += 1; };
  function draw(canvas, h, theme) {
    const dpr = window.devicePixelRatio || 1, r = canvas.getBoundingClientRect(), g = canvas.getContext("2d");
    canvas.width = r.width * dpr; canvas.height = r.height * dpr; g.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (!r.width) return;
    const left = 8, bottom = r.height - 24, top = 26, w = (r.width - 2 * left) / BINS;
    const max = Math.max(1, ...h.attack, ...h.benign);
    g.strokeStyle = theme.line; g.lineWidth = 1; g.beginPath(); g.moveTo(left, bottom + 0.5); g.lineTo(r.width - left, bottom + 0.5); g.stroke();
    for (let k = 0; k < BINS; k++) {
      [["benign", theme.benign, 0], ["attack", theme.attack, 1]].forEach(([key, color, side]) => {
        const n = h[key][k]; if (!n) return;
        const bar = Math.max(2, Math.sqrt(n / max) * (bottom - top)), bw = (w - 3) / 2, x = left + k * w + 1 + side * (bw + 1);
        g.fillStyle = color; g.beginPath(); g.roundRect(x, bottom - bar, bw, bar, [Math.min(3, bw / 2), Math.min(3, bw / 2), 0, 0]); g.fill();
      });
    }
    const mid = left + (BINS / 2) * w;
    g.strokeStyle = theme.ink; g.setLineDash([6, 5]); g.beginPath(); g.moveTo(mid, 4); g.lineTo(mid, bottom); g.stroke(); g.setLineDash([]);
    g.font = `500 13px ${theme.font}`; g.fillStyle = theme.ink2; g.textBaseline = "alphabetic";
    g.textAlign = "right"; g.fillText("called normal", mid - 10, 16);
    g.textAlign = "left"; g.fillText("called attack", mid + 10, 16);
    g.textAlign = "left"; g.fillText("score 0", left, r.height - 6);
    g.textAlign = "center"; g.fillText("0.50", mid, r.height - 6);
    g.textAlign = "right"; g.fillText("1  (square-root count scale)", r.width - left, r.height - 6);
  }
  window.KronusHist = { BINS, empty, add, draw };
})();
