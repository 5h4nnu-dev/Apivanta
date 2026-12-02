import type { Endpoint } from "../core/models";

/** Compute layout positions for a simple force-directed-ish graph. */
export function layoutGraph(
  endpoints: Endpoint[],
  selectedId: string | null,
): Map<string, { x: number; y: number }> {
  const nodes = endpoints.filter((e) => e.relatedEndpointIds.length > 0 || e.id === selectedId);
  if (!nodes.length) return new Map();

  const pos = new Map<string, { x: number; y: number }>();
  const centerX = 400;
  const centerY = 300;
  const radius = Math.min(180, nodes.length * 25);

  nodes.forEach((n, i) => {
    const angle = (i / nodes.length) * Math.PI * 2;
    pos.set(n.id, {
      x: centerX + Math.cos(angle) * radius,
      y: centerY + Math.sin(angle) * radius,
    });
  });

  // Simple repulsion iterations
  for (let iter = 0; iter < 30; iter++) {
    const forces = new Map<string, { x: number; y: number }>();
    nodes.forEach((a) => {
      let fx = 0, fy = 0;
      const pa = pos.get(a.id)!;
      nodes.forEach((b) => {
        if (a.id === b.id) return;
        const pb = pos.get(b.id)!;
        const dx = pa.x - pb.x;
        const dy = pa.y - pb.y;
        const dist = Math.hypot(dx, dy) || 1;
        const f = 500 / (dist * dist);
        fx += (dx / dist) * f;
        fy += (dy / dist) * f;
      });
      // Attract to related
      a.relatedEndpointIds.forEach((rid: string) => {
        const pb = pos.get(rid);
        if (pb) {
          const dx = pb.x - pa.x;
          const dy = pb.y - pa.y;
          fx += dx * 0.02;
          fy += dy * 0.02;
        }
      });
      forces.set(a.id, { x: fx, y: fy });
    });
    nodes.forEach((n) => {
      const f = forces.get(n.id)!;
      const p = pos.get(n.id)!;
      p.x += f.x * 0.1;
      p.y += f.y * 0.1;
    });
  }

  return pos;
}

/** SVG path for a curved line between two points. */
export function linkPath(
  from: { x: number; y: number },
  to: { x: number; y: number },
): string {
  const mx = (from.x + to.x) / 2;
  const my = (from.y + to.y) / 2;
  return `M ${from.x} ${from.y} Q ${mx} ${my} ${to.x} ${to.y}`;
}