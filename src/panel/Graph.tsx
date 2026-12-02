import type { Endpoint } from "../core/models";
import { layoutGraph, linkPath } from "./graph";

interface EndpointGraphProps {
  endpoints: Endpoint[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export function EndpointGraph({ endpoints, selectedId, onSelect }: EndpointGraphProps) {
  const pos = layoutGraph(endpoints, selectedId);
  if (!pos.size) return <div className="graph-empty">No related endpoints to visualize.</div>;

  const links: { from: string; to: string }[] = [];
  endpoints.forEach((e) => {
    e.relatedEndpointIds.forEach((rid) => {
      if (pos.has(rid) && pos.has(e.id)) links.push({ from: e.id, to: rid });
    });
  });

  return (
    <svg className="graph-svg" viewBox="0 0 800 600" preserveAspectRatio="xMidYMid meet">
      {links.map((l) => {
        const a = pos.get(l.from)!;
        const b = pos.get(l.to)!;
        return <path key={`${l.from}-${l.to}`} d={linkPath(a, b)} className="graph-link" />;
      })}
      {Array.from(pos.entries()).map(([id, p]) => {
        const ep = endpoints.find((e) => e.id === id);
        if (!ep) return null;
        const isSel = id === selectedId;
        return (
          <g
            key={id}
            className={`graph-node ${isSel ? "selected" : ""}`}
            onClick={() => onSelect(id)}
            style={{ transform: `translate(${p.x}, ${p.y})` }}
          >
            <circle r={isSel ? 16 : 12} />
            <text textAnchor="middle" dy={isSel ? 22 : 18} fontSize={isSel ? 11 : 9}>
              {ep.method} {ep.normalizedPath}
            </text>
          </g>
        );
      })}
    </svg>
  );
}