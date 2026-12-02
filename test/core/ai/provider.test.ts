import { describe, expect, it } from "vitest";
import { parseAIResponse } from "@/core/ai/provider";

describe("parseAIResponse", () => {
  it("parses a valid findings array", () => {
    const text = 'Here you go: [{"title":"IDOR","endpointId":"GET /api/users/{id}","evidence":["t1"],"severity":"high","confidence":"medium"}]';
    const out = parseAIResponse(text, "GET /api/users/{id}");
    expect(out).toHaveLength(1);
    expect(out[0].title).toBe("IDOR");
    expect(out[0].source).toBe("ai");
  });

  it("drops findings without evidence", () => {
    const text = '[{"title":"NoEvidence","evidence":[]}]';
    expect(parseAIResponse(text, "x")).toHaveLength(0);
  });

  it("returns empty on garbage", () => {
    expect(parseAIResponse("not json", "x")).toHaveLength(0);
  });
});