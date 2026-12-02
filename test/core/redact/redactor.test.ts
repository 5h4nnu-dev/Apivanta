import { describe, expect, it } from "vitest";
import { redact, redactHeaders, redactUrl } from "@/core/redact/redactor";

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

  it("strips camelCase secrets", () => {
    const r = redact('{"privateKey":"abc123","accessToken":"xyz789","user":"bob"}');
    expect(r.text).not.toContain("abc123");
    expect(r.text).not.toContain("xyz789");
    expect(r.text).toContain("bob");
  });

  it("returns redacted headers when supplied", () => {
    const r = redact("hello", { Authorization: "Bearer x", Accept: "json" });
    expect(r.headers?.Authorization).toBe("[REDACTED]");
    expect(r.headers?.Accept).toBe("json");
    expect(r.redacted).toBe(true);
  });
});

describe("redactUrl", () => {
  it("redacts secret query and fragment parameters", () => {
    const out = redactUrl("https://x.com/api?token=abc123&page=2#access_token=zzz999");
    expect(out).not.toContain("abc123");
    expect(out).not.toContain("zzz999");
    expect(out).toContain("token=REDACTED");
    expect(out).toContain("page=2");
  });

  it("leaves plain URLs untouched", () => {
    const url = "https://x.com/api/users/42?page=2";
    expect(redactUrl(url)).toBe(url);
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