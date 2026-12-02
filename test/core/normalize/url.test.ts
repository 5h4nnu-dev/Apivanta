import { describe, expect, it } from "vitest";
import { normalizeUrl, endpointKey } from "@/core/normalize/url";

describe("normalizeUrl", () => {
  it("collapses numeric ids", () => {
    const a = normalizeUrl("https://x.com/api/users/101");
    const b = normalizeUrl("https://x.com/api/users/102");
    expect(a.normalizedPath).toBe(b.normalizedPath);
    expect(a.normalizedPath).toBe("/api/users/{id}");
  });

  it("collapses uuids", () => {
    const r = normalizeUrl("https://x.com/api/orders/550e8400-e29b-41d4-a716-446655440000");
    expect(r.normalizedPath).toBe("/api/orders/{uuid}");
  });

  it("builds stable endpoint keys", () => {
    expect(endpointKey("get", "/api/users/{id}")).toBe("GET /api/users/{id}");
  });
});