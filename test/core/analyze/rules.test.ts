import { describe, expect, it } from "vitest";
import { runDeterministic } from "@/core/analyze/rules";
import type { Endpoint, TrafficEntry } from "@/core/models";

function ep(overrides: Partial<Endpoint> = {}): Endpoint {
  return {
    id: "GET /api/test",
    method: "GET",
    normalizedPath: "/api/test",
    protocol: "rest",
    paramTypes: {},
    reqSchema: [],
    respSchema: [],
    sensitiveFields: [],
    authPattern: "none",
    sampleTrafficIds: ["t1"],
    activity: 1,
    firstSeen: Date.now(),
    lastSeen: Date.now(),
    relatedEndpointIds: [],
    ...overrides,
  };
}

function t(overrides: Partial<TrafficEntry> = {}): TrafficEntry {
  return {
    id: "t1",
    tabId: 1,
    ts: Date.now(),
    url: "https://x.com/api/test",
    method: "GET",
    reqHeaders: {},
    reqBody: undefined,
    status: 200,
    respHeaders: {},
    respBody: "{}",
    kind: "api",
    protocol: "rest",
    auth: { hasCookie: false, hasAuthHeader: false, hasBearer: false, hasApiKey: false },
    ...overrides,
  };
}

describe("deterministic rules", () => {
  it("detects BOLA indicator on paramaterized GET with auth", () => {
    const findings = runDeterministic(
      ep({ method: "GET", normalizedPath: "/api/users/{id}", paramTypes: { id: "string" }, authPattern: "bearer" }),
      [t({ auth: { hasBearer: true, hasCookie: false, hasAuthHeader: true, hasApiKey: false } })],
    );
    expect(findings.some((f) => f.ruleId === "bola-indicator")).toBe(true);
  });

  it("detects BFLA on admin DELETE", () => {
    const findings = runDeterministic(
      ep({ method: "DELETE", normalizedPath: "/api/admin/users/{id}", authPattern: "bearer" }),
      [t({ auth: { hasBearer: true, hasCookie: false, hasAuthHeader: true, hasApiKey: false } })],
    );
    expect(findings.some((f) => f.ruleId === "bfla-indicator")).toBe(true);
  });

  it("detects mass assignment on POST with many fields", () => {
    const findings = runDeterministic(
      ep({ method: "POST", normalizedPath: "/api/users" }),
      [t({ method: "POST", reqBody: JSON.stringify({ a: 1, b: 2, c: 3, d: 4, e: 5, f: 6 }) })],
    );
    expect(findings.some((f) => f.ruleId === "mass-assignment")).toBe(true);
  });

  it("detects missing rate limit headers", () => {
    const findings = runDeterministic(
      ep({}),
      [t({ respHeaders: {} })],
    );
    expect(findings.some((f) => f.ruleId === "rate-limiting-absent")).toBe(true);
  });

  it("detects sensitive data in URL", () => {
    const findings = runDeterministic(
      ep({}),
      [t({ url: "https://x.com/api?token=secret123" })],
    );
    expect(findings.some((f) => f.ruleId === "sensitive-in-url")).toBe(true);
  });

  it("detects PII fields in response schema", () => {
    const findings = runDeterministic(
      ep({ respSchema: [{ name: "user.email", type: "string", sensitive: true }] }),
      [t()],
    );
    expect(findings.some((f) => f.ruleId === "pii-exposure")).toBe(true);
  });

  it("detects SQL injection in error response", () => {
    const findings = runDeterministic(
      ep({}),
      [t({ status: 500, respBody: "SELECT * FROM users WHERE id = 1 UNION SELECT * FROM passwords" })],
    );
    expect(findings.some((f) => f.ruleId === "sql-injection-indicator")).toBe(true);
  });

  it("detects debug endpoint", () => {
    const findings = runDeterministic(
      ep({ normalizedPath: "/actuator/health" }),
      [t()],
    );
    expect(findings.some((f) => f.ruleId === "debug-endpoint")).toBe(true);
  });
});