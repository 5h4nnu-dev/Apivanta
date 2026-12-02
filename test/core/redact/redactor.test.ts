import { describe, expect, it } from "vitest";
import { redact, redactHeaders } from "@/core/redact/redactor";

describe("redact", () => {
  it("strips bearer tokens", () => {
    const r = redact("Authorization: Bearer abc.def.ghi");
    expect(r.text).not.toContain("abc.def.ghi");
    expect(r.redacted).toBe(true);
  });

  it("strips json secrets", () => {
    const r = redact('{"password":"hunter2","user":"bob"}');
    expect(r.text).toContain("[REDACTED]");
    expect(r.text).not.toContain("hunter2");
    expect(r.text).toContain("bob");
  });
});

describe("redactHeaders", () => {
  it("redacts sensitive headers", () => {
    const out = redactHeaders({ Authorization: "Bearer x", Cookie: "a=b", Accept: "json" });
    expect(out.Authorization).toBe("[REDACTED]");
    expect(out.Cookie).toBe("[REDACTED]");
    expect(out.Accept).toBe("json");
  });
});