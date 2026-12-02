import { describe, expect, it } from "vitest";
import { decodeBase64Body, entryTimestamp } from "@/core/capture/devtools";

describe("entryTimestamp", () => {
  it("uses the HAR startedDateTime, not the request duration", () => {
    const iso = "2024-05-01T12:34:56.789Z";
    expect(entryTimestamp(iso)).toBe(Date.parse(iso));
  });

  it("falls back when startedDateTime is missing or invalid", () => {
    expect(entryTimestamp(undefined, 123)).toBe(123);
    expect(entryTimestamp("not a date", 456)).toBe(456);
  });
});

describe("decodeBase64Body", () => {
  it("decodes base64 content to UTF-8", () => {
    const source = '{"hello":"wörld"}';
    const bytes = new TextEncoder().encode(source);
    const encoded = btoa(String.fromCharCode(...bytes));
    expect(decodeBase64Body(encoded)).toBe(source);
  });
});
