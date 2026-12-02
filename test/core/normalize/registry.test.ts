import { describe, expect, it } from "vitest";
import { buildRegistry } from "@/core/normalize/registry";
import { runDeterministic } from "@/core/analyze/rules";
import type { TrafficEntry } from "@/core/models";

function entry(partial: Partial<TrafficEntry>): TrafficEntry {
  return {
    id: "t1",
    tabId: 1,
    ts: Date.now(),
    url: "https://x.com/api/users/1",
    method: "GET",
    reqHeaders: {},
    status: 200,
    respHeaders: {},
    kind: "api",
    protocol: "rest",
    auth: { hasCookie: false, hasAuthHeader: false, hasBearer: false, hasApiKey: false },
    ...partial,
  };
}

describe("buildRegistry", () => {
  it("groups dynamic ids into one endpoint", () => {
    const eps = buildRegistry([
      entry({ id: "t1", url: "https://x.com/api/users/1" }),
      entry({ id: "t2", url: "https://x.com/api/users/2" }),
    ]);
    expect(eps).toHaveLength(1);
    expect(eps[0].activity).toBe(2);
    expect(eps[0].normalizedPath).toBe("/api/users/{id}");
  });

  it("ignores non-api traffic", () => {
    const eps = buildRegistry([entry({ kind: "static", url: "https://x.com/a.js" })]);
    expect(eps).toHaveLength(0);
  });

  it("records path parameters so BOLA detection can fire", () => {
    const authed = {
      hasCookie: false,
      hasAuthHeader: true,
      hasBearer: true,
      hasApiKey: false,
    };
    const eps = buildRegistry([
      entry({ id: "t1", url: "https://x.com/api/users/42", auth: authed }),
    ]);

    expect(eps[0].paramTypes).toHaveProperty("id");
    const findings = runDeterministic(eps[0], [
      entry({ id: "t1", url: "https://x.com/api/users/42", auth: authed }),
    ]);
    expect(findings.some((f) => f.ruleId === "bola-indicator")).toBe(true);
  });
});