import { describe, expect, it } from "vitest";
import { layoutGraph, linkPath } from "@/panel/graph";
import type { Endpoint } from "@/core/models";

function ep(id: string, related: string[] = []): Endpoint {
  return {
    id,
    method: "GET",
    normalizedPath: `/api/${id}`,
    protocol: "rest",
    paramTypes: {},
    reqSchema: [],
    respSchema: [],
    sensitiveFields: [],
    authPattern: "none",
    sampleTrafficIds: [],
    activity: 1,
    firstSeen: Date.now(),
    lastSeen: Date.now(),
    relatedEndpointIds: related,
  };
}

describe("layoutGraph", () => {
  it("positions nodes in a circle", () => {
    const eps = [ep("a", ["b"]), ep("b", ["a", "c"]), ep("c", ["b"])];
    const pos = layoutGraph(eps, "b");
    expect(pos.size).toBe(3);
    eps.forEach((e) => {
      const p = pos.get(e.id)!;
      expect(p.x).toBeGreaterThan(0);
      expect(p.y).toBeGreaterThan(0);
    });
  });

  it("returns empty for no nodes", () => {
    expect(layoutGraph([], null).size).toBe(0);
  });
});

describe("linkPath", () => {
  it("generates quadratic bezier path", () => {
    const p = linkPath({ x: 0, y: 0 }, { x: 100, y: 100 });
    expect(p).toMatch(/^M 0 0 Q 50 50 100 100$/);
  });
});