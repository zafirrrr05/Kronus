/* Window graph layout (port of design/src/graph.js): deterministic, no force simulation and
   no jitter. Connected components are packed on a spiral, biggest first; the hub of each
   component sits in the middle with its neighbours on rings. */
import type { GraphEdgeView, GraphNodeView } from "../contract";

type Point = [number, number];

/** Connected components, each sorted by degree (then id), largest component first. */
export function components(nodes: GraphNodeView[], edges: GraphEdgeView[]): string[][] {
  const parent = new Map<string, string>(nodes.map((n) => [n.id, n.id]));
  const find = (start: string): string => {
    let a = start;
    while (parent.get(a) !== a) {
      const up = parent.get(parent.get(a)!)!;
      parent.set(a, up);
      a = up;
    }
    return a;
  };
  for (const e of edges) parent.set(find(e.src), find(e.dst));
  const degree = new Map<string, number>(nodes.map((n) => [n.id, 0]));
  for (const e of edges) {
    degree.set(e.src, (degree.get(e.src) ?? 0) + 1);
    degree.set(e.dst, (degree.get(e.dst) ?? 0) + 1);
  }
  const groups = new Map<string, string[]>();
  for (const n of nodes) {
    const root = find(n.id);
    const group = groups.get(root);
    if (group) group.push(n.id);
    else groups.set(root, [n.id]);
  }
  return [...groups.values()]
    .map((ids) => ids.sort((a, b) => (degree.get(b) ?? 0) - (degree.get(a) ?? 0) || a.localeCompare(b)))
    .sort((a, b) => b.length - a.length || a[0]!.localeCompare(b[0]!));
}

function localLayout(ids: string[]): { pos: Map<string, Point>; r: number } {
  if (ids.length === 2) return { pos: new Map<string, Point>([[ids[0]!, [-5, 0]], [ids[1]!, [5, 0]]]), r: 9 };
  const pos = new Map<string, Point>([[ids[0]!, [0, 0]]]);
  let ring = 1;
  let i = 1;
  let r = 0;
  while (i < ids.length) {
    const radius = ring * 13;
    const cap = Math.floor((2 * Math.PI * radius) / 8.5);
    const n = Math.min(cap, ids.length - i);
    for (let k = 0; k < n; k++) {
      const a = (2 * Math.PI * k) / n + ring * 0.4;
      pos.set(ids[i++]!, [radius * Math.cos(a), radius * Math.sin(a)]);
    }
    r = radius;
    ring += 1;
  }
  return { pos, r: r + 7 };
}

/** Positions for every host, in layout units; `aspect` is width over height of the box. */
export function layout(nodes: GraphNodeView[], edges: GraphEdgeView[], aspect: number): Map<string, Point> {
  const placed: { x: number; y: number; r: number }[] = [];
  const out = new Map<string, Point>();
  for (const ids of components(nodes, edges)) {
    const l = localLayout(ids);
    let x = 0;
    let y = 0;
    for (let s = 0; s < 20000; s++) {
      const a = s * 0.35;
      const d = s * 0.22;
      x = d * Math.cos(a) * aspect;
      y = d * Math.sin(a);
      if (placed.every((q) => (q.x - x) ** 2 + (q.y - y) ** 2 >= (q.r + l.r) ** 2)) break;
    }
    placed.push({ x, y, r: l.r });
    for (const [id, [dx, dy]] of l.pos) out.set(id, [x + dx, y + dy]);
  }
  return out;
}

/** The source that contacts the most distinct destinations: a plain graph count, not a model
    output. Ties go to the smaller id. */
export function topFanOut(edges: GraphEdgeView[]): { id: string; count: number } | null {
  const n = new Map<string, number>();
  for (const e of edges) n.set(e.src, (n.get(e.src) ?? 0) + 1);
  let best: { id: string; count: number } | null = null;
  for (const [id, count] of n) if (!best || count > best.count || (count === best.count && id < best.id)) best = { id, count };
  return best;
}
