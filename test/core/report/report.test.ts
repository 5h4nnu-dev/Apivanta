import { describe, expect, it } from "vitest";
import { generateHtmlReport, generateJsonReport, buildReport } from "@/core/report/report";
import type { Endpoint, Finding } from "@/core/models";

function ep(id: string): Endpoint {
  return {
    id,
    method: "GET",
    normalizedPath: id,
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
    relatedEndpointIds: [],
  };
}

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "f1",
    title: "Test Finding",
    endpointId: "GET /api/test",
    category: "Test",
    description: "Test description",
    evidence: ["t1"],
    impact: "Test impact",
    severity: "medium",
    confidence: "medium",
    investigationSteps: ["Step 1"],
    remediation: "Fix it",
    verificationStatus: "suspicious",
    source: "deterministic",
    ts: Date.now(),
    ...overrides,
  };
}

describe("report generation", () => {
  it("builds a report", () => {
    const r = buildReport("https://example.com", [ep("GET /api/test")], [finding()]);
    expect(r.target).toBe("https://example.com");
    expect(r.endpoints).toHaveLength(1);
    expect(r.findings).toHaveLength(1);
  });

  it("generates HTML report", () => {
    const r = buildReport("https://example.com", [ep("GET /api/test")], [finding({ severity: "high" })]);
    const html = generateHtmlReport(r);
    expect(html).toContain("Apivanta Security Assessment Report");
    expect(html).toContain("https://example.com");
    expect(html).toContain("Test Finding");
    expect(html).toContain("sev high");
  });

  it("generates JSON report", () => {
    const r = buildReport("https://example.com", [ep("GET /api/test")], [finding()]);
    const json = generateJsonReport(r);
    const parsed = JSON.parse(json);
    expect(parsed.target).toBe("https://example.com");
    expect(parsed.endpoints).toHaveLength(1);
    expect(parsed.findings).toHaveLength(1);
  });

  it("redacts secrets from HTML and JSON exports", () => {
    const e = ep("GET /api/test");
    e.respSchema = [{ name: "password", type: "string", sensitive: true }];
    const f = finding({ aiReasoning: "Header was Authorization: Bearer supersecret.token" });
    const r = buildReport("https://example.com", [e], [f]);

    const html = generateHtmlReport(r);
    expect(html).not.toContain("supersecret.token");

    const json = JSON.parse(generateJsonReport(r));
    expect(json.findings[0].aiReasoning).not.toContain("supersecret.token");
    expect(json.endpoints[0].respSchema[0].type).toBe("[REDACTED]");
  });
});