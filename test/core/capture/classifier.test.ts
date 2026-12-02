import { describe, expect, it } from "vitest";
import { classifyKind, detectProtocol } from "@/core/capture/classifier";

describe("classifyKind", () => {
  it("detects static assets", () => {
    expect(classifyKind("https://x.com/a.png")).toBe("static");
    expect(classifyKind("https://x.com/a.js")).toBe("static");
  });
  it("detects api json", () => {
    expect(classifyKind("https://x.com/api/users", "application/json")).toBe("api");
  });
  it("detects html documents", () => {
    expect(classifyKind("https://x.com/", "text/html")).toBe("document");
  });
});

describe("detectProtocol", () => {
  it("detects graphql", () => {
    expect(detectProtocol("https://x.com/graphql")).toBe("graphql");
  });
  it("detects rest", () => {
    expect(detectProtocol("https://x.com/api/v1/users")).toBe("rest");
  });
});